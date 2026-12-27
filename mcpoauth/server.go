// Package mcpoauth provides an OAuth 2.1 authorization server and bearer token
// verification for one MCP server. It validates authorization requests, issues
// authorization codes bound to PKCE, exchanges and rotates tokens, revokes
// connections and verifies access tokens on the protected resource.
//
// The application owns user authentication, the consent screen, rate limits,
// CORS and audit storage. Clients are resolved through a ClientLookup, so an
// application can keep its own registration process. Config.MetadataDocuments
// additionally accepts an HTTPS client_id naming a Client ID Metadata
// Document, and Config.Registration serves RFC 7591 dynamic client
// registration through Server.Register; clients from both are public. The
// package depends on the standard library only.
//
// Tokens are opaque random values. Access tokens live for one hour by default
// and are renewed with a rotating refresh token. A rotated refresh token that
// is presented again revokes that connection only, without a grace period. An
// authorization code that is presented again before it expires revokes the
// connection created from it in the same way.
//
// A client may be granted every scope of Config.Scopes unless its record sets
// Client.RestrictScopes, which limits it to Client.Scopes. Set RestrictScopes
// from the registration's own decision, not from whether the list is empty:
// deriving it from the list's length turns an emptied list into full access.
// An entry that Config.Scopes does not define is not reported as an error and
// grants nothing. A restricted client whose list shares nothing with
// Config.DefaultScopes must always send scope.
//
// Narrowing a client's list revokes each affected connection at its next
// refresh. This is not reversible: restoring the list does not restore the
// connection, so the ClientLookup must return a stable record. Removing a
// scope from Config.Scopes, by contrast, narrows a connection and revokes it
// only when no scope remains. Access tokens already issued keep their scope
// until they expire or the connection is revoked. To cut access at once, the
// application revokes the connections itself.
//
// Deviations and extensions that an integrator should know:
//
//   - redirect_uri is always required in an authorization request, even when
//     the client registered a single URI. This is stricter than OAuth 2.1.
//   - The port of a loopback redirect URI is ignored for the IP literals of
//     RFC 8252 section 7.3 and also for localhost, which matches deployed
//     clients although RFC 8252 section 8.3 discourages localhost.
//   - A refresh request's scope is checked for syntax only. A request beyond
//     the connection's scope is not an error: the issued scope always stays
//     that of the connection and the response's scope member reports it. This
//     differs from RFC 6749 section 6 but never widens access.
//   - A client record that fails Client.Validate, such as a custom scheme
//     redirect URI, a non-ASCII redirect host or more than 16 URIs, yields
//     ErrRecord and a 503 from the token endpoint. Reject such clients with
//     Validate at registration.
//   - Metadata documents and dynamic registration drop redirect URIs that
//     Client.Validate would refuse, such as custom schemes, ignore
//     grant_types and response_types beyond their checks, and always treat
//     the client as public, answering token_endpoint_auth_method "none".
//     A document whose method needs a shared secret is refused, and a
//     client_assertion from such a client is refused at the token endpoint.
//   - A metadata document is fetched without a proxy, only from public
//     addresses, and a NAT64 address is judged by the IPv4 address it
//     embeds.
//   - Config.AllowHTTP accepts the http scheme for the issuer and resource
//     identifiers, which RFC 8414 and RFC 9728 define as https URLs. It is
//     off by default, and a client may refuse an http issuer.
package mcpoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	DefaultAccessTTL   = time.Hour
	DefaultRefreshIdle = 90 * 24 * time.Hour

	// codeTTL is fixed: an authorization code is short-lived by design.
	codeTTL = 60 * time.Second
)

var (
	// ErrInvalid indicates an invalid, expired, consumed or revoked request,
	// code or token.
	ErrInvalid = errors.New("mcpoauth: invalid request, code or token")
	// ErrClient wraps ErrInvalid and reports failed client authentication.
	ErrClient = fmt.Errorf("%w: client authentication failed", ErrInvalid)
	// ErrReused wraps ErrInvalid. A rotated refresh token or a consumed
	// authorization code was presented. When that revoked a connection, it
	// is named in Event.ConnectionID.
	ErrReused = fmt.Errorf("%w: refresh token or authorization code reuse", ErrInvalid)
	// ErrNotFound is returned by ClientLookup for an unregistered client.
	ErrNotFound = errors.New("mcpoauth: client not found")
	// ErrRecord reports an invalid record from the Store or ClientLookup.
	ErrRecord = errors.New("mcpoauth: invalid stored record")
	// ErrCollision indicates a new key was already in use.
	ErrCollision = errors.New("mcpoauth: key collision")
	// ErrCapacity indicates the in-memory store has reached its limit.
	ErrCapacity = errors.New("mcpoauth: memory store is full")

	errUninitialized = errors.New("mcpoauth: uninitialized server")
)

// Config is trusted application configuration for one authorization server
// and the single MCP server it protects.
//
// Issuer and Resource are HTTPS URLs with a lowercase host and no query,
// fragment, user information, trailing slash or percent-encoding. Both enter
// the key derivation of every code and token: changing either spelling,
// including the scheme, invalidates all outstanding codes and tokens. The
// three endpoints are required HTTPS URLs without a query or fragment. With
// AllowHTTP, each of the five URLs, and RegistrationConfig.Endpoint, may use
// the http scheme instead.
//
// A zero AccessTTL or RefreshIdle selects its default. RefreshIdle counts from
// the last refresh, or from issuance. A zero ConnectionAbsolute sets no
// absolute deadline for a connection. Now defaults to time.Now and must be
// concurrency-safe.
type Config struct {
	Issuer   string
	Resource string

	AuthorizationEndpoint string
	TokenEndpoint         string
	RevocationEndpoint    string

	// AllowHTTP also accepts the http scheme for Issuer, Resource, the three
	// endpoints and RegistrationConfig.Endpoint, for a server that is reached without TLS: on a loopback
	// address or inside a private network whose transport is already protected.
	// Each URL keeps its own scheme, and every other rule for them is unchanged.
	// The zero value accepts https only, so a mistyped scheme fails in New.
	AllowHTTP bool

	// Scopes is every scope the application defines. DefaultScopes is the
	// nonempty subset granted when an authorization request omits scope.
	Scopes        []string
	DefaultScopes []string

	AccessTTL          time.Duration
	RefreshIdle        time.Duration
	ConnectionAbsolute time.Duration

	// Metadata adds members to the authorization server metadata, such as
	// registration_endpoint for an application with its own registration. It
	// cannot replace a member this package emits and must encode as JSON.
	// While MetadataDocuments is set it cannot hold
	// client_id_metadata_document_supported, and while Registration is set
	// it cannot hold registration_endpoint.
	Metadata map[string]any

	Now func() time.Time

	// MetadataDocuments enables Client ID Metadata Documents: a client_id
	// that is an HTTPS URL names a document that the server fetches. Nil
	// disables them.
	MetadataDocuments *MetadataDocumentConfig
	// Registration enables RFC 7591 dynamic client registration for public
	// clients through Server.Register. Nil disables it.
	Registration *RegistrationConfig

	// RestrictDynamicScopes limits the scopes of a client resolved from a
	// metadata document or a registration to DynamicScopes. It works like
	// Client.RestrictScopes, except that an authorization request's known
	// scopes outside the list are dropped rather than rejected. When it is
	// false DynamicScopes must be empty, and when it is true DynamicScopes
	// holds 1 to 64 distinct scopes of Scopes.
	RestrictDynamicScopes bool
	DynamicScopes         []string
}

// Server is safe for concurrent use. Construct it with New.
type Server struct {
	clients ClientLookup
	store   Store

	docs         *metadataDocs // nil when metadata documents are disabled
	registration *registration // nil when registration is disabled

	restrictDynamic bool
	dynamicScopes   []string

	issuer, resource           string
	resourceScheme             string
	resourceHost, resourcePath string

	scopes   []string
	defaults []string
	known    map[string]struct{}

	accessTTL, refreshIdle, absolute time.Duration
	now                              func() time.Time

	metadata, resourceMetadata         []byte
	metadataPath, resourceMetadataPath string
	resourceMetadataURL                string
}

// scheme reports whether s is https, or http when allowHTTP is set.
func scheme(s string, allowHTTP bool) bool {
	return s == "https" || (allowHTTP && s == "http")
}

// identifier parses an issuer or resource identifier in its canonical form.
func identifier(raw string, allowHTTP bool) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || !scheme(u.Scheme, allowHTTP) || u.Hostname() == "" || u.Host != strings.ToLower(u.Host) ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(raw, "#\"\\") {
		return nil, false
	}
	if p := u.Path; p != "" && (p[0] != '/' || p == "/" || path.Clean(p) != p || u.EscapedPath() != p) {
		return nil, false
	}
	return u, true
}

func endpoint(raw string, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	return err == nil && scheme(u.Scheme, allowHTTP) && u.Hostname() != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && !strings.Contains(raw, "#")
}

// scopeToken reports whether s is an RFC 6749 scope-token of 1 to 255 bytes.
func scopeToken(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// New validates the configuration. Reuse the server across requests.
func New(cfg Config, clients ClientLookup, store Store) (*Server, error) {
	dynamic := cfg.MetadataDocuments != nil || cfg.Registration != nil
	if (clients == nil && !dynamic) || store == nil {
		return nil, errors.New("mcpoauth: client lookup and store are required")
	}
	if clients == nil {
		clients = func(context.Context, string) (Client, error) { return Client{}, ErrNotFound }
	}
	issuer, validIssuer := identifier(cfg.Issuer, cfg.AllowHTTP)
	resource, validResource := identifier(cfg.Resource, cfg.AllowHTTP)
	if !validIssuer || !validResource {
		return nil, errors.New("mcpoauth: invalid issuer or resource")
	}
	if !endpoint(cfg.AuthorizationEndpoint, cfg.AllowHTTP) || !endpoint(cfg.TokenEndpoint, cfg.AllowHTTP) ||
		!endpoint(cfg.RevocationEndpoint, cfg.AllowHTTP) {
		return nil, errors.New("mcpoauth: invalid endpoint")
	}
	errScopes := errors.New("mcpoauth: invalid scopes")
	if len(cfg.Scopes) == 0 || len(cfg.Scopes) > 64 || len(cfg.DefaultScopes) == 0 {
		return nil, errScopes
	}
	known := make(map[string]struct{}, len(cfg.Scopes))
	for _, scope := range cfg.Scopes {
		if _, duplicate := known[scope]; duplicate || !scopeToken(scope) {
			return nil, errScopes
		}
		known[scope] = struct{}{}
	}
	defaults := make(map[string]struct{}, len(cfg.DefaultScopes))
	for _, scope := range cfg.DefaultScopes {
		_, defined := known[scope]
		if _, duplicate := defaults[scope]; duplicate || !defined {
			return nil, errScopes
		}
		defaults[scope] = struct{}{}
	}
	if cfg.AccessTTL == 0 {
		cfg.AccessTTL = DefaultAccessTTL
	}
	if cfg.RefreshIdle == 0 {
		cfg.RefreshIdle = DefaultRefreshIdle
	}
	if cfg.AccessTTL <= 0 || cfg.RefreshIdle <= 0 || cfg.AccessTTL > cfg.RefreshIdle ||
		cfg.ConnectionAbsolute < 0 || (cfg.ConnectionAbsolute != 0 && cfg.ConnectionAbsolute < cfg.AccessTTL) {
		return nil, errors.New("mcpoauth: invalid lifetimes")
	}
	if cfg.RestrictDynamicScopes != (len(cfg.DynamicScopes) > 0) || len(cfg.DynamicScopes) > maxClientScopes {
		return nil, errScopes
	}
	for i, scope := range cfg.DynamicScopes {
		if _, defined := known[scope]; !defined || slices.Contains(cfg.DynamicScopes[:i], scope) {
			return nil, errScopes
		}
	}
	clock := cfg.Now
	if clock == nil {
		clock = time.Now
	}
	// Round(0) drops the monotonic reading, which stops while the host sleeps.
	cfg.Now = func() time.Time { return clock().Round(0) }
	s := &Server{
		clients: clients, store: store,
		issuer: cfg.Issuer, resource: cfg.Resource,
		resourceScheme: resource.Scheme,
		resourceHost:   resource.Host, resourcePath: resource.Path,
		scopes: slices.Clone(cfg.Scopes), defaults: slices.Clone(cfg.DefaultScopes), known: known,
		accessTTL: cfg.AccessTTL, refreshIdle: cfg.RefreshIdle, absolute: cfg.ConnectionAbsolute,
		now:             cfg.Now,
		restrictDynamic: cfg.RestrictDynamicScopes, dynamicScopes: slices.Clone(cfg.DynamicScopes),
		metadataPath:         "/.well-known/oauth-authorization-server" + issuer.Path,
		resourceMetadataPath: "/.well-known/oauth-protected-resource" + resource.Path,
	}
	s.resourceMetadataURL = resource.Scheme + "://" + resource.Host + s.resourceMetadataPath

	var err error
	methods := []string{"none", "client_secret_basic", "client_secret_post"}
	metadata := map[string]any{
		"issuer":                                         cfg.Issuer,
		"authorization_endpoint":                         cfg.AuthorizationEndpoint,
		"token_endpoint":                                 cfg.TokenEndpoint,
		"revocation_endpoint":                            cfg.RevocationEndpoint,
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          methods,
		"revocation_endpoint_auth_methods_supported":     methods,
		"scopes_supported":                               s.scopes,
		"authorization_response_iss_parameter_supported": true,
	}
	if cfg.Registration != nil {
		if s.registration, err = newRegistration(*cfg.Registration, cfg.AllowHTTP); err != nil {
			return nil, err
		}
		metadata["registration_endpoint"] = cfg.Registration.Endpoint
	}
	if cfg.MetadataDocuments != nil {
		own := []string{cfg.Issuer, cfg.Resource, cfg.AuthorizationEndpoint, cfg.TokenEndpoint, cfg.RevocationEndpoint}
		if cfg.Registration != nil {
			own = append(own, cfg.Registration.Endpoint)
		}
		if s.docs, err = newMetadataDocs(*cfg.MetadataDocuments, own, cfg.Now); err != nil {
			return nil, err
		}
		metadata["client_id_metadata_document_supported"] = true
	}
	errMetadata := errors.New("mcpoauth: invalid metadata")
	for name, value := range cfg.Metadata {
		if _, reserved := metadata[name]; reserved {
			return nil, errMetadata
		}
		metadata[name] = value
	}
	if s.metadata, err = json.Marshal(metadata); err != nil {
		return nil, errMetadata
	}
	s.resourceMetadata, err = json.Marshal(map[string]any{
		"resource":                 cfg.Resource,
		"authorization_servers":    []string{cfg.Issuer},
		"scopes_supported":         s.scopes,
		"bearer_methods_supported": []string{"header"},
	})
	if err != nil {
		return nil, errMetadata
	}
	return s, nil
}

func (s *Server) uninitialized() bool { return s == nil || s.store == nil }

// Key is a domain-separated SHA-256 digest. It is safe to use as a storage
// key and cannot be presented as the code or token it was derived from.
type Key [sha256.Size]byte

// key separates the purposes "code", "access", "selector" and "refresh". The
// issuer and resource bind every code and token to this server's audience: a
// server configured with another issuer or resource cannot find them.
func (s *Server) key(purpose, value string) Key {
	return sha256.Sum256([]byte("authlume-mcpoauth\x00" + purpose + "\x00" + s.issuer + "\x00" + s.resource + "\x00" + value))
}

const (
	selectorSize = 16
	refreshSize  = selectorSize + 32
)

// randomValue returns 32 random bytes as 43 base64url characters. It is used
// for authorization codes, access tokens and connection IDs.
func randomValue() string {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func validValue(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

// refreshToken joins a connection's fixed selector with a fresh verifier.
func refreshToken(selector []byte) string {
	var raw [refreshSize]byte
	copy(raw[:], selector)
	rand.Read(raw[selectorSize:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// refreshSelector returns the encoded selector of a well-formed refresh token.
func refreshSelector(token string) (string, bool) {
	if len(token) != base64.RawURLEncoding.EncodedLen(refreshSize) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != refreshSize {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(raw[:selectorSize]), true
}

// granted keeps the scopes that the current configuration still defines.
func (s *Server) granted(scopes []string) []string {
	kept := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if _, ok := s.known[scope]; ok {
			kept = append(kept, scope)
		}
	}
	return kept
}

// matchResource compares a presented resource indicator with the configured
// resource, ignoring the case of the scheme and host and one trailing slash.
func (s *Server) matchResource(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == s.resourceScheme && strings.ToLower(u.Host) == s.resourceHost &&
		strings.TrimSuffix(u.EscapedPath(), "/") == s.resourcePath && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && !strings.Contains(raw, "#")
}

// MetadataPath is where the application mounts Metadata: the RFC 8414
// well-known prefix followed by the issuer's path.
func (s *Server) MetadataPath() string {
	if s.uninitialized() {
		return ""
	}
	return s.metadataPath
}

// ResourceMetadataPath is where the application mounts ResourceMetadata: the
// RFC 9728 well-known prefix followed by the resource's path. Some clients
// fall back to the root /.well-known/oauth-protected-resource, so a resource
// with a path can mount the same handler at both.
func (s *Server) ResourceMetadataPath() string {
	if s.uninitialized() {
		return ""
	}
	return s.resourceMetadataPath
}

// Metadata serves the RFC 8414 authorization server metadata. It sets no CORS
// headers; a browser-based client needs them from the application.
func (s *Server) Metadata(w http.ResponseWriter, r *http.Request) {
	if s.uninitialized() {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	document(w, r, s.metadata)
}

// ResourceMetadata serves the RFC 9728 protected resource metadata. It sets
// no CORS headers.
func (s *Server) ResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if s.uninitialized() {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	document(w, r, s.resourceMetadata)
}

func document(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}
