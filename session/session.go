// Package session manages server-backed sessions independently of the
// authentication method. Manager carries the session ID in a cookie and
// Bearer carries it in the Authorization header. Applications call Issue only
// after completing their authentication policy, including any required
// additional factors.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	CookieName = "__Host-authlume"
	// SecureCookieName is the default cookie name when Config.Domain is set.
	SecureCookieName = "__Secure-authlume"
	// HTTPCookieName is the default cookie name when Config.AllowHTTP is set.
	HTTPCookieName  = "authlume"
	DefaultIdle     = 24 * time.Hour
	DefaultAbsolute = 7 * 24 * time.Hour
)

var (
	// ErrInvalid indicates a missing, malformed, ambiguous, expired or revoked session.
	ErrInvalid = errors.New("session: invalid session")
	// ErrCookieWellFormed means reset found one syntactically valid cookie.
	// Use Logout to revoke the session and clear the cookie.
	ErrCookieWellFormed = errors.New("session: cookie is well formed")
	// ErrReauthenticationRequired indicates the session's authentication is too old.
	ErrReauthenticationRequired = errors.New("session: fresh authentication required")
	// ErrCollision indicates a new session key was already in use.
	ErrCollision = errors.New("session: session key collision")
)

// Key is the SHA-256 digest of the raw 32-byte session ID. It can be used to
// revoke a session, but cannot be presented as that session's bearer ID.
type Key [sha256.Size]byte

// State is a snapshot. Idle activity never changes AuthenticatedAt or AbsoluteExpiry.
type State struct {
	Key     Key
	Subject string
	// AuthenticatedAt is the time of Issue or the time given to
	// IssueWithAuthTime. It is zero when the authentication time is unknown.
	AuthenticatedAt time.Time
	LastActivity    time.Time
	AbsoluteExpiry  time.Time
	Idle            time.Duration
}

// Expired reports whether either deadline has been reached.
func (s State) Expired(now time.Time) bool {
	return !now.Before(s.AbsoluteExpiry) || !now.Before(s.LastActivity.Add(s.Idle))
}

// Store operations on overlapping keys must be linearizable. Implementations
// own physical cleanup of expired records. Backend errors must be distinct
// from ErrInvalid so the caller can report an unavailable service.
//
// Persist State as given. AuthenticatedAt can be earlier or later than the
// insertion, or zero. Never replace the zero time with a default such as the
// current time, because RequireFresh would then accept the session.
type Store interface {
	// Replace atomically inserts next and removes previous, if present. An
	// unknown previous key is allowed. A collision must leave previous intact.
	// The time of the insertion is next.LastActivity, not next.AuthenticatedAt.
	Replace(ctx context.Context, previous *Key, next State) error
	// Use atomically validates both deadlines and returns ErrInvalid if the
	// record is missing or expired. If touch, advance LastActivity to the
	// later of now and LastActivity. Never recreate a missing record.
	Use(ctx context.Context, key Key, now time.Time, touch bool) (State, error)
	// Delete is idempotent, including when the record is already gone.
	Delete(ctx context.Context, key Key) error
}

// idLength is the length of an encoded session ID.
var idLength = base64.RawURLEncoding.EncodedLen(32)

// core is the transport-independent layer: lifetimes, rotation and the store.
type core struct {
	store    Store
	idle     time.Duration
	absolute time.Duration
	now      func() time.Time
}

func newCore(store Store, idle, absolute time.Duration, now func() time.Time) (core, error) {
	if store == nil {
		return core{}, errors.New("session: store is required")
	}
	if idle == 0 {
		idle = DefaultIdle
	}
	if absolute == 0 {
		absolute = DefaultAbsolute
	}
	if idle <= 0 || absolute <= 0 || idle > absolute {
		return core{}, errors.New("session: require 0 < idle <= absolute lifetime")
	}
	if now == nil {
		now = time.Now
	}
	// Round(0) drops the monotonic reading, which stops while the host sleeps.
	clock := func() time.Time { return now().Round(0) }
	return core{store: store, idle: idle, absolute: absolute, now: clock}, nil
}

// parseID accepts only the canonical encoding of a 32-byte session ID and
// returns its digest.
func parseID(value string) (Key, bool) {
	if len(value) != idLength {
		return Key{}, false
	}
	var raw [32]byte
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(value))
	if err != nil || n != len(raw) {
		return Key{}, false
	}
	return Key(sha256.Sum256(raw[:])), true
}

// issue starts a session that replaces previous, if present, and returns
// the encoded ID to send to the client. A nil authTime means the current time.
func (c core) issue(ctx context.Context, previous *Key, subject string, authTime *time.Time) (string, State, error) {
	if subject == "" {
		return "", State{}, errors.New("session: subject is required")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", State{}, err
	}
	now := c.now()
	authenticatedAt := now
	if authTime != nil {
		authenticatedAt = authTime.Round(0)
	}
	next := State{
		Key: Key(sha256.Sum256(raw[:])), Subject: subject, AuthenticatedAt: authenticatedAt,
		LastActivity: now, AbsoluteExpiry: now.Add(c.absolute), Idle: c.idle,
	}
	if previous != nil && *previous == next.Key {
		return "", State{}, ErrCollision
	}
	if err := c.store.Replace(ctx, previous, next); err != nil {
		return "", State{}, err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), next, nil
}

func (c core) use(ctx context.Context, key *Key, now time.Time, touch bool) (State, error) {
	if key == nil {
		return State{}, ErrInvalid
	}
	return c.store.Use(ctx, *key, now, touch)
}

func (c core) requireFresh(ctx context.Context, key *Key, maxAge time.Duration) (State, error) {
	now := c.now()
	state, err := c.use(ctx, key, now, false)
	if err != nil {
		return State{}, err
	}
	// A zero AuthenticatedAt is older than any maxAge.
	if maxAge <= 0 || now.Before(state.AuthenticatedAt) || !now.Before(state.AuthenticatedAt.Add(maxAge)) {
		return State{}, ErrReauthenticationRequired
	}
	return state, nil
}

func (c core) revoke(ctx context.Context, key Key) error {
	return c.store.Delete(ctx, key)
}

// Config selects the cookie and server-side lifetimes. A zero duration selects the OSS
// default for that field. Now defaults to time.Now and must be concurrency-safe.
type Config struct {
	// CookieName defaults to __Host-authlume. A custom name must start with
	// __Host-, be longer than that prefix, be a valid cookie name and fit the
	// 4096-byte name-plus-value limit. With Domain it defaults to
	// SecureCookieName, and a custom name must start with __Secure- instead.
	// With AllowHTTP it defaults to HTTPCookieName, and a custom name must be a
	// valid cookie name that does not start with "__" and fits the same limit.
	CookieName string
	// AllowHTTP issues the cookie without the Secure attribute, so that a
	// browser keeps it for an origin served over plain HTTP: a loopback address
	// or a host inside a private network whose transport is already protected.
	// The cookie keeps Path=/ and HttpOnly, and its Domain and SameSite follow
	// this configuration. SameSite None and Partitioned are rejected.
	// CookieName then defaults to HTTPCookieName, and a custom name must not
	// start with "__": browsers reserve such names for cookie prefixes, which
	// they match without regard to case, and drop a cookie with a __Host- or
	// __Secure- prefix that lacks Secure. Every name that starts with "__" is
	// therefore rejected. The zero value keeps the __Host- cookie.
	AllowHTTP bool
	// Domain sets the cookie's Domain attribute so that every host under it
	// receives the cookie. Empty (the default) keeps a host-only cookie. The
	// value is lowercased. A leading or trailing dot, a single label and an IP
	// address are rejected. Whether it is a public suffix is not checked.
	Domain string
	// SameSite defaults to Lax. Strict and None are accepted. None requires
	// Secure, so it cannot be combined with AllowHTTP.
	SameSite http.SameSite
	// Partitioned adds the Partitioned attribute (CHIPS). Use it with
	// SameSite None. It requires Secure, so it cannot be combined with AllowHTTP.
	Partitioned bool
	Idle        time.Duration
	Absolute    time.Duration
	Now         func() time.Time
}

// Manager carries the session ID in a cookie.
type Manager struct {
	core core
	cfg  Config
}

func New(store Store, cfg Config) (*Manager, error) {
	if store == nil {
		return nil, errors.New("session: store is required")
	}
	cfg.Domain = strings.ToLower(cfg.Domain)
	if cfg.CookieName == "" {
		switch {
		case cfg.AllowHTTP:
			cfg.CookieName = HTTPCookieName
		case cfg.Domain != "":
			cfg.CookieName = SecureCookieName
		default:
			cfg.CookieName = CookieName
		}
	}
	prefix := "__Host-"
	if cfg.Domain != "" {
		prefix = "__Secure-"
	}
	validPrefix := strings.HasPrefix(cfg.CookieName, prefix) && len(cfg.CookieName) != len(prefix)
	if cfg.AllowHTTP {
		validPrefix = !strings.HasPrefix(cfg.CookieName, "__")
	}
	if !validPrefix ||
		len(cfg.CookieName) > 4096-idLength ||
		(&http.Cookie{Name: cfg.CookieName}).Valid() != nil {
		return nil, errors.New("session: invalid cookie name")
	}
	if cfg.Domain != "" && !validDomain(cfg.Domain) {
		return nil, errors.New("session: invalid cookie domain")
	}
	switch cfg.SameSite {
	case 0:
		cfg.SameSite = http.SameSiteLaxMode
	case http.SameSiteLaxMode, http.SameSiteStrictMode, http.SameSiteNoneMode:
	default:
		return nil, errors.New("session: invalid SameSite mode")
	}
	if cfg.SameSite == http.SameSiteNoneMode && cfg.AllowHTTP {
		return nil, errors.New("session: SameSite=None requires Secure")
	}
	if cfg.Partitioned && cfg.AllowHTTP {
		return nil, errors.New("session: Partitioned requires Secure")
	}
	c, err := newCore(store, cfg.Idle, cfg.Absolute, cfg.Now)
	if err != nil {
		return nil, err
	}
	return &Manager{core: c, cfg: cfg}, nil
}

// validDomain accepts a lowercase domain name with at least two labels.
func validDomain(domain string) bool {
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		!strings.Contains(domain, ".") || strings.Contains(domain, "[") {
		return false
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return false
	}
	return (&http.Cookie{Name: "a", Value: "a", Domain: domain}).Valid() == nil
}

// cookieKey inspects the wire values since net/http's cookie accessors skip
// malformed cookies and remove quotes. Only this manager's cookie is relevant.
func (m *Manager) cookieKey(r *http.Request) (*Key, error) {
	var key *Key
	for _, line := range r.Header.Values("Cookie") {
		for part := range strings.SplitSeq(line, ";") {
			name, value, found := strings.Cut(strings.Trim(part, " \t"), "=")
			if strings.Trim(name, " \t") != m.cfg.CookieName {
				continue
			}
			if key != nil || name != m.cfg.CookieName || !found {
				return nil, ErrInvalid
			}
			digest, ok := parseID(value)
			if !ok {
				return nil, ErrInvalid
			}
			key = &digest
		}
	}
	return key, nil
}

func (m *Manager) cookie(value string, expires time.Time) *http.Cookie {
	// HTTP dates only carry whole seconds. Round up so the browser retains
	// the cookie until the server's precise deadline, including subsecond TTLs.
	if ns := expires.Nanosecond(); ns != 0 {
		expires = expires.Add(time.Second - time.Duration(ns))
	}
	return &http.Cookie{
		Name: m.cfg.CookieName, Value: value, Expires: expires.UTC(), Path: "/", Domain: m.cfg.Domain,
		Secure: !m.cfg.AllowHTTP, HttpOnly: true, SameSite: m.cfg.SameSite, Partitioned: m.cfg.Partitioned,
	}
}

// Issue starts a new authentication lifetime and atomically replaces any
// presented session. Call before writing a response. For reauthentication,
// the application must first verify the intended subject under current policy.
//
// Issue records the current time as the authentication time. After a login at
// another system, such as an OpenID Connect provider, use IssueWithAuthTime.
func (m *Manager) Issue(w http.ResponseWriter, r *http.Request, subject string) error {
	return m.issue(w, r, subject, nil)
}

// IssueWithAuthTime is Issue for a user who authenticated at authTime, which
// can be long before this call: a provider with a live single sign-on session
// completes a login without authenticating the user again. RequireFresh
// measures from authTime, and does not accept a time ahead of the clock. The
// idle and absolute lifetimes start now.
//
// Pass the zero time when the authentication time is unknown. The session is
// valid, and RequireFresh always returns ErrReauthenticationRequired for it.
func (m *Manager) IssueWithAuthTime(w http.ResponseWriter, r *http.Request, subject string, authTime time.Time) error {
	return m.issue(w, r, subject, &authTime)
}

func (m *Manager) issue(w http.ResponseWriter, r *http.Request, subject string, authTime *time.Time) error {
	previous, err := m.cookieKey(r)
	if err != nil {
		return err
	}
	raw, state, err := m.core.issue(r.Context(), previous, subject, authTime)
	if err != nil {
		return err
	}
	http.SetCookie(w, m.cookie(raw, state.AbsoluteExpiry))
	return nil
}

func (m *Manager) use(r *http.Request, touch bool) (State, error) {
	key, err := m.cookieKey(r)
	if err != nil {
		return State{}, ErrInvalid
	}
	return m.core.use(r.Context(), key, m.core.now(), touch)
}

// Read validates a session without extending its idle deadline.
func (m *Manager) Read(r *http.Request) (State, error) {
	return m.use(r, false)
}

// Touch validates and records an interactive action. Call only when the
// application has classified the activity as user-initiated.
func (m *Manager) Touch(r *http.Request) (State, error) {
	return m.use(r, true)
}

// RequireFresh passively validates a session and requires authentication
// within maxAge. At equality it requires reauthentication. A session with a
// zero AuthenticatedAt always requires it.
func (m *Manager) RequireFresh(r *http.Request, maxAge time.Duration) (State, error) {
	key, err := m.cookieKey(r)
	if err != nil {
		return State{}, ErrInvalid
	}
	return m.core.requireFresh(r.Context(), key, maxAge)
}

// Logout revokes the session before instructing the browser to clear its cookie.
func (m *Manager) Logout(w http.ResponseWriter, r *http.Request) error {
	key, err := m.cookieKey(r)
	if err != nil {
		return err
	}
	if key != nil {
		if err := m.Revoke(r.Context(), *key); err != nil {
			return err
		}
	}
	m.clearCookie(w)
	return nil
}

// ResetInvalidCookie clears a malformed or duplicate cookie for this manager
// without accessing the store. An absent cookie needs no action. A single
// well-formed cookie requires normal Logout, even if the record has expired.
// The cleared cookie has this manager's Domain, so it does not remove a
// cookie of the same name set for another domain or path.
// Protect this browser action against CSRF as for other state changes.
func (m *Manager) ResetInvalidCookie(w http.ResponseWriter, r *http.Request) error {
	key, err := m.cookieKey(r)
	if errors.Is(err, ErrInvalid) {
		m.clearCookie(w)
		return nil
	}
	if err != nil {
		return err
	}
	if key != nil {
		return ErrCookieWellFormed
	}
	return nil
}

func (m *Manager) clearCookie(w http.ResponseWriter) {
	expired := m.cookie("", time.Unix(1, 0))
	expired.MaxAge = -1
	http.SetCookie(w, expired)
}

// Revoke idempotently terminates a session by its stored digest.
func (m *Manager) Revoke(ctx context.Context, key Key) error {
	return m.core.revoke(ctx, key)
}
