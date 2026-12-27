package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	provider "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ExternalID is an exact, case-sensitive pair. Subject is local to its issuer.
type ExternalID struct {
	Issuer  string
	Subject string
}

// Assurance contains signed provider claims. Missing claims have zero values.
// Only application policy can decide whether this issuer's assertions satisfy
// a local requirement for the linked account.
type Assurance struct {
	ACR string
	AMR []string
	// AuthTime can be long before this login: a provider with a live session
	// completes a login without authenticating the user again. Pass it to
	// IssueWithAuthTime of the session package.
	AuthTime time.Time
}

// Identity contains a verified external identifier, the provider's signed
// assurance and the claims of the verified ID token.
type Identity struct {
	ID        ExternalID
	Assurance Assurance
	// Claims holds every claim of the verified ID token, including protocol
	// claims and those this package has already checked. They are the
	// provider's assertions: decide per issuer which ones to trust. They can
	// contain personal data, so read the claims you need and do not log or
	// store the whole map.
	Claims Claims
}

// Claims holds the claims of a verified ID token, keyed by their exact,
// case-sensitive names. Each value is the claim's raw JSON.
type Claims map[string]json.RawMessage

// Text returns the claim's value when it is a JSON string.
func (c Claims) Text(name string) (string, bool) {
	var value *string
	if raw, ok := c[name]; !ok || json.Unmarshal(raw, &value) != nil || value == nil {
		return "", false
	}
	return *value, true
}

// Bool returns the claim's value when it is a JSON boolean.
func (c Claims) Bool(name string) (value, ok bool) {
	var parsed *bool
	if raw, found := c[name]; !found || json.Unmarshal(raw, &parsed) != nil || parsed == nil {
		return false, false
	}
	return *parsed, true
}

// String, GoString and LogValue report only the number of claims, so that
// logging an Identity does not write personal data.
func (c Claims) String() string {
	return "oidc.Claims(" + strconv.Itoa(len(c)) + " claims)"
}

// GoString returns the same text as String.
func (c Claims) GoString() string { return c.String() }

// LogValue returns the same text as String.
func (c Claims) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON encodes the same text as String. A JSON log handler encodes a
// struct that contains Claims without calling LogValue. The claims are lost, so
// an Identity stored as JSON cannot be decoded again.
func (c Claims) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// Config is trusted application configuration for one confidential client.
// RedirectURL must be a dedicated HTTPS callback with no query string, unless
// AllowHTTP permits http. Use a distinct callback URI per issuer. The issuer
// must support client_secret_basic and S256, and must sign ID tokens with
// RS256 unless SigningAlgs says otherwise. Transport defaults to
// http.DefaultTransport.
type Config struct {
	Issuer, ClientID, ClientSecret, RedirectURL string
	Transport                                   http.RoundTripper
	// AllowHTTP also accepts the http scheme for Issuer and RedirectURL, for a
	// provider or an application reached without TLS: on a loopback address or
	// inside a private network whose transport is already protected. The
	// provider's authorization, token and JWKS endpoints may use http only when
	// Issuer does. Every other rule for these URLs is unchanged. With an http
	// RedirectURL the login cookie is issued without Secure and named
	// authlume-oidc-<hash> instead of __Host-authlume-oidc-<hash>. The zero
	// value accepts https only.
	AllowHTTP bool
	// SigningAlgs lists the signature algorithms accepted for ID tokens. When
	// it is empty only RS256 is accepted. An ID token signed with any other
	// algorithm is rejected, including RS256 when the list omits it.
	SigningAlgs []SigningAlg
	// Scopes lists scopes to request in addition to openid, such as "email".
	// openid is always requested and must not be listed. offline_access is
	// refused, because only the ID token is kept.
	Scopes []string
}

// SigningAlg names a JWS signature algorithm for ID tokens.
type SigningAlg string

const (
	RS256 SigningAlg = "RS256" // RSASSA-PKCS1-v1_5 with SHA-256
	PS256 SigningAlg = "PS256" // RSASSA-PSS with SHA-256
	ES256 SigningAlg = "ES256" // ECDSA with P-256 and SHA-256
	EdDSA SigningAlg = "EdDSA" // Ed25519
)

// signingAlgs returns a private copy of the accepted algorithms, or RS256
// when none are listed. It reports false for an unknown or repeated entry.
func signingAlgs(list []SigningAlg) ([]string, bool) {
	if len(list) == 0 {
		return []string{string(RS256)}, true
	}
	algs := make([]string, 0, len(list))
	for _, alg := range list {
		switch alg {
		case RS256, PS256, ES256, EdDSA:
		default:
			return nil, false
		}
		if slices.Contains(algs, string(alg)) {
			return nil, false
		}
		algs = append(algs, string(alg))
	}
	return algs, true
}

const (
	maxScopes      = 32
	maxScopeLength = 255
)

// scopeToken reports whether s is a scope token: one or more printable ASCII
// bytes other than space, double quote and backslash.
func scopeToken(s string) bool {
	if s == "" || len(s) > maxScopeLength {
		return false
	}
	for i := range len(s) {
		if b := s[i]; b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}

// requestedScopes returns openid followed by a private copy of the additional
// scopes. It reports false for a malformed, reserved or repeated entry, or
// for too many entries.
func requestedScopes(list []string) ([]string, bool) {
	if len(list) > maxScopes {
		return nil, false
	}
	scopes := make([]string, 1, 1+len(list))
	scopes[0] = provider.ScopeOpenID
	for _, scope := range list {
		if !scopeToken(scope) || scope == provider.ScopeOfflineAccess || slices.Contains(scopes, scope) {
			return nil, false
		}
		scopes = append(scopes, scope)
	}
	return scopes, true
}

// Client manages browser logins for one configured issuer and client registration.
type Client struct {
	issuer                string
	oauth                 oauth2.Config
	keys                  provider.KeySet
	algs                  []string
	http                  *http.Client
	store                 Store
	cookieName            string
	requireResponseIssuer bool
	// insecureCookie issues the login cookie without Secure for an http RedirectURL.
	insecureCookie bool
}

// validURL accepts an absolute https URL, or an http one when allowHTTP, with
// a host and no userinfo or fragment. A query is accepted only when allowQuery.
func validURL(raw string, allowQuery, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || allowHTTP && u.Scheme == "http") && u.Hostname() != "" && u.User == nil &&
		!strings.Contains(raw, "#") && (allowQuery || u.RawQuery == "" && !u.ForceQuery)
}

// plainHTTP reports whether raw parses as an http URL.
func plainHTTP(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "http"
}

// New discovers a fixed provider over HTTPS, or over http when AllowHTTP and
// Issuer permit it. Reuse the client across requests.
func New(ctx context.Context, cfg Config, store Store) (*Client, error) {
	algs, ok := signingAlgs(cfg.SigningAlgs)
	scopes, scopesOK := requestedScopes(cfg.Scopes)
	if store == nil || !validURL(cfg.Issuer, false, cfg.AllowHTTP) || !validURL(cfg.RedirectURL, false, cfg.AllowHTTP) ||
		cfg.ClientID == "" || cfg.ClientSecret == "" || !ok || !scopesOK {
		return nil, errors.New("oidc: invalid client configuration")
	}
	transport := cfg.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	hc := &http.Client{
		Timeout: 10 * time.Second, Transport: providerTransport{base: transport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	p, err := provider.NewProvider(provider.ClientContext(ctx, hc), cfg.Issuer)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrProviderUnavailable
	}
	var meta struct {
		provider.ProviderConfig
		ResponseIssuer bool `json:"authorization_response_iss_parameter_supported"`
	}
	// Discovered endpoints may use http only when the configured issuer does,
	// so that fetched metadata cannot downgrade an https provider.
	plainIssuer := cfg.AllowHTTP && plainHTTP(cfg.Issuer)
	if err := p.Claims(&meta); err != nil || meta.IssuerURL != cfg.Issuer ||
		!validURL(meta.AuthURL, true, plainIssuer) || !validURL(meta.TokenURL, true, plainIssuer) ||
		!validURL(meta.JWKSURL, true, plainIssuer) {
		return nil, errors.New("oidc: invalid provider metadata")
	}
	endpoint := p.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	namespace, _ := json.Marshal([3]string{cfg.Issuer, cfg.ClientID, cfg.RedirectURL})
	sum := sha256.Sum256(namespace)
	// The login cookie follows the callback's scheme, not AllowHTTP, so an
	// http issuer does not weaken the cookie of an https application.
	insecureCookie := plainHTTP(cfg.RedirectURL)
	cookiePrefix := "__Host-authlume-oidc-"
	if insecureCookie {
		cookiePrefix = "authlume-oidc-"
	}
	return &Client{
		issuer: cfg.Issuer, http: hc, store: store, requireResponseIssuer: meta.ResponseIssuer, algs: algs,
		cookieName: cookiePrefix + base64.RawURLEncoding.EncodeToString(sum[:]), insecureCookie: insecureCookie,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: endpoint, Scopes: scopes,
		},
		// Discovery honors ctx; the shared key cache outlives initialization.
		keys: provider.NewRemoteKeySet(provider.ClientContext(context.Background(), hc), meta.JWKSURL),
	}, nil
}

const lifetime = 10 * time.Minute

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

// Both inputs have a fixed validated length. The client namespace isolates
// multiple clients sharing a database or cookie host.
func (c *Client) key(state, cookie string) Key {
	return sha256.Sum256([]byte(c.cookieName + state + cookie))
}

func (c *Client) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: c.cookieName, Value: value, MaxAge: maxAge, Path: "/",
		Secure: !c.insecureCookie, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func privateResponse(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// Begin starts a login and sends a 303. Mount on a CSRF-protected POST route
// on the same scheme and host as RedirectURL: HTTPS unless AllowHTTP permits
// an http RedirectURL. Starting again supersedes the prior browser attempt.
func (c *Client) Begin(w http.ResponseWriter, r *http.Request) error {
	return c.BeginWithOptions(w, r, AuthorizationOptions{})
}

// BeginWithOptions starts a login with application-selected authorization parameters.
func (c *Client) BeginWithOptions(w http.ResponseWriter, r *http.Request, options AuthorizationOptions) error {
	privateResponse(w)
	if r.Method != http.MethodPost {
		return ErrInvalid
	}
	params, err := options.parameters()
	if err != nil {
		return err
	}
	now := time.Now()
	state, browser := randomValue(), randomValue()
	tx := Transaction{Nonce: randomValue(), Verifier: oauth2.GenerateVerifier(), StartedAt: now, ExpiresAt: now.Add(lifetime)}
	if options.MaxAgeSeconds != nil {
		age := *options.MaxAgeSeconds
		tx.MaxAgeSeconds = &age
	}
	if len(options.AppData) != 0 {
		tx.AppData = bytes.Clone(options.AppData)
	}
	if err := c.store.Create(r.Context(), c.key(state, browser), tx); err != nil {
		return err
	}
	params = append(params, provider.Nonce(tx.Nonce), oauth2.S256ChallengeOption(tx.Verifier))
	dest := c.oauth.AuthCodeURL(state, params...)
	http.SetCookie(w, c.cookie(browser, int(lifetime.Seconds())))
	http.Redirect(w, r, dest, http.StatusSeeOther)
	return nil
}

// browserValue inspects raw Cookie fields because net/http skips malformed
// entries and normalizes quoted values, which can hide ambiguous credentials.
func (c *Client) browserValue(r *http.Request) (string, bool) {
	var value string
	for _, line := range r.Header.Values("Cookie") {
		for part := range strings.SplitSeq(line, ";") {
			name, v, _ := strings.Cut(strings.Trim(part, " \t"), "=")
			if strings.Trim(name, " \t") != c.cookieName {
				continue
			}
			if value != "" || name != c.cookieName || !validValue(v) {
				return "", false
			}
			value = v
		}
	}
	return value, value != ""
}

// Complete consumes the browser-bound transaction before exchanging the code.
// Mount only at the registered GET callback. A successful Identity must pass
// application linking and authentication policy before session issuance.
func (c *Client) Complete(w http.ResponseWriter, r *http.Request) (Identity, error) {
	identity, _, err := c.CompleteWithAppData(w, r)
	return identity, err
}

// CompleteWithAppData is Complete that also returns the AppData given to
// BeginWithOptions. The data is nil unless the login succeeded. It is only as
// trustworthy as the code that stored it, so validate it before use.
func (c *Client) CompleteWithAppData(w http.ResponseWriter, r *http.Request) (Identity, []byte, error) {
	identity, tx, err := c.complete(w, r)
	if err != nil {
		return Identity{}, nil, err
	}
	return identity, tx.AppData, nil
}

func (c *Client) complete(w http.ResponseWriter, r *http.Request) (Identity, Transaction, error) {
	privateResponse(w)
	q, err := url.ParseQuery(r.URL.RawQuery)
	browser, ok := c.browserValue(r)
	if r.Method != http.MethodGet || err != nil || !ok || len(q["state"]) != 1 || !validValue(q.Get("state")) {
		return Identity{}, Transaction{}, ErrInvalid
	}
	// An unmatched or unavailable store may still hold the current browser's
	// pending login. Only clear the cookie after a confirmed consumption.
	tx, err := c.store.Take(r.Context(), c.key(q.Get("state"), browser), time.Now())
	if err != nil {
		return Identity{}, Transaction{}, err
	}
	http.SetCookie(w, c.cookie("", -1))
	if !time.Now().Before(tx.ExpiresAt) || tx.Nonce == "" || tx.Verifier == "" || q.Has("error") ||
		len(q["code"]) != 1 || q.Get("code") == "" ||
		((c.requireResponseIssuer || q.Has("iss")) && (len(q["iss"]) != 1 || q.Get("iss") != c.issuer)) {
		return Identity{}, Transaction{}, ErrInvalid
	}
	ctx := provider.ClientContext(r.Context(), c.http)
	t, err := c.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(tx.Verifier))
	if err != nil {
		return Identity{}, Transaction{}, exchangeError(ctx, err)
	}
	raw, _ := t.Extra("id_token").(string)
	id, err := c.verifyToken(ctx, raw)
	if err != nil {
		return Identity{}, Transaction{}, err
	}
	now := time.Now()
	identity, err := c.identity(id, tx.Nonce, now)
	if err != nil || !tx.acceptsAuthTime(identity.Assurance.AuthTime, now) {
		return Identity{}, Transaction{}, ErrInvalid
	}
	return identity, tx, nil
}

// Go struct unmarshalling folds case. Read the exact JWT claim names from the
// signed payload so provider-specific fields stay distinct from OIDC claims.
func readClaim(claims map[string]json.RawMessage, name string, dst any, required bool) bool {
	raw, ok := claims[name]
	if !ok {
		return !required
	}
	return string(raw) != "null" && json.Unmarshal(raw, dst) == nil
}

func singleAudience(claims map[string]json.RawMessage, client string) bool {
	var one string
	if readClaim(claims, "aud", &one, true) {
		return one == client
	}
	var many []string
	return readClaim(claims, "aud", &many, true) && len(many) == 1 && many[0] == client
}

func (c *Client) identity(token *provider.IDToken, nonce string, now time.Time) (Identity, error) {
	var claims map[string]json.RawMessage
	var id Identity
	var issued, expires, notBefore, authTime int64
	var gotNonce, authorizedParty string
	if token.Claims(&claims) != nil ||
		!readClaim(claims, "iss", &id.ID.Issuer, true) || id.ID.Issuer != c.issuer ||
		!readClaim(claims, "sub", &id.ID.Subject, true) || id.ID.Subject == "" ||
		!readClaim(claims, "nonce", &gotNonce, true) || gotNonce != nonce ||
		!singleAudience(claims, c.oauth.ClientID) ||
		!readClaim(claims, "azp", &authorizedParty, false) || (claims["azp"] != nil && authorizedParty != c.oauth.ClientID) {
		return Identity{}, ErrInvalid
	}
	if !readClaim(claims, "iat", &issued, true) || !readClaim(claims, "exp", &expires, true) ||
		!readClaim(claims, "nbf", &notBefore, false) || issued >= expires || now.Unix() >= expires ||
		issued > now.Add(time.Minute).Unix() || (claims["nbf"] != nil && now.Unix() < notBefore) {
		return Identity{}, ErrInvalid
	}
	if !readClaim(claims, "acr", &id.Assurance.ACR, false) || !readClaim(claims, "amr", &id.Assurance.AMR, false) ||
		slices.Contains(id.Assurance.AMR, "") || !readClaim(claims, "auth_time", &authTime, false) {
		return Identity{}, ErrInvalid
	}
	if claims["auth_time"] != nil {
		id.Assurance.AuthTime = time.Unix(authTime, 0)
		if id.Assurance.AuthTime.After(time.Unix(issued, 0).Add(time.Minute)) || id.Assurance.AuthTime.After(now.Add(time.Minute)) {
			return Identity{}, ErrInvalid
		}
	}
	id.Claims = claims
	return id, nil
}
