package session

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// BearerConfig selects server-side lifetimes for sessions carried in the
// Authorization header. A zero duration selects the default for that field.
// Now defaults to time.Now and must be concurrency-safe.
type BearerConfig struct {
	Idle     time.Duration
	Absolute time.Duration
	Now      func() time.Time
}

// Token is a session ID for the application to return to its client, for
// example in a JSON response body. Value is the bearer credential.
type Token struct {
	Value   string    // 43-character unpadded base64url
	Expires time.Time // the session's absolute expiry, State.AbsoluteExpiry
}

// Bearer reads session IDs from the Authorization header with the Bearer
// scheme (RFC 6750). It never reads or writes cookies.
//
// Session IDs have the same format and Key for Manager and Bearer, so a
// Manager and a Bearer that share a Store accept each other's sessions. The
// lifetimes of a session are those of the side that issued it.
type Bearer struct{ core core }

// NewBearer returns a Bearer. It rejects a nil store and invalid lifetimes
// with the same errors as New.
func NewBearer(store Store, cfg BearerConfig) (*Bearer, error) {
	c, err := newCore(store, cfg.Idle, cfg.Absolute, cfg.Now)
	if err != nil {
		return nil, err
	}
	return &Bearer{core: c}, nil
}

// bearerKey returns nil without error when the request presents no bearer
// token: no Authorization header, or one with another scheme. A request that
// uses the Bearer scheme must carry exactly one well-formed session ID.
func bearerKey(r *http.Request) (*Key, error) {
	values := r.Header.Values("Authorization")
	switch len(values) {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, ErrInvalid
	}
	v := values[0]
	const scheme = "Bearer"
	if len(v) < len(scheme) || !strings.EqualFold(v[:len(scheme)], scheme) {
		return nil, nil
	}
	rest := v[len(scheme):]
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return nil, nil
	}
	token := strings.TrimLeft(rest, " ")
	if len(token) == len(rest) {
		return nil, ErrInvalid
	}
	key, ok := parseID(token)
	if !ok {
		return nil, ErrInvalid
	}
	return &key, nil
}

// Issue starts a new authentication lifetime and atomically replaces the
// presented session, if any. A request with no bearer token or another
// scheme starts a session without replacing one. It writes nothing to the
// response: return the token to the client, for example in a JSON body. For
// reauthentication, the application must first verify the intended subject
// under current policy.
//
// Issue records the current time as the authentication time. After a login at
// another system, such as an OpenID Connect provider, use IssueWithAuthTime.
func (b *Bearer) Issue(r *http.Request, subject string) (Token, error) {
	return b.issue(r, subject, nil)
}

// IssueWithAuthTime is Issue for a user who authenticated at authTime, with
// the rules of Manager.IssueWithAuthTime.
func (b *Bearer) IssueWithAuthTime(r *http.Request, subject string, authTime time.Time) (Token, error) {
	return b.issue(r, subject, &authTime)
}

func (b *Bearer) issue(r *http.Request, subject string, authTime *time.Time) (Token, error) {
	previous, err := bearerKey(r)
	if err != nil {
		return Token{}, err
	}
	raw, state, err := b.core.issue(r.Context(), previous, subject, authTime)
	if err != nil {
		return Token{}, err
	}
	return Token{Value: raw, Expires: state.AbsoluteExpiry}, nil
}

func (b *Bearer) use(r *http.Request, touch bool) (State, error) {
	key, err := bearerKey(r)
	if err != nil {
		return State{}, ErrInvalid
	}
	return b.core.use(r.Context(), key, b.core.now(), touch)
}

// Read validates a session without extending its idle deadline.
func (b *Bearer) Read(r *http.Request) (State, error) {
	return b.use(r, false)
}

// Touch validates and records an interactive action. Call only when the
// application has classified the activity as user-initiated.
func (b *Bearer) Touch(r *http.Request) (State, error) {
	return b.use(r, true)
}

// RequireFresh passively validates a session and requires authentication
// within maxAge. At equality it requires reauthentication. A session with a
// zero AuthenticatedAt always requires it.
func (b *Bearer) RequireFresh(r *http.Request, maxAge time.Duration) (State, error) {
	key, err := bearerKey(r)
	if err != nil {
		return State{}, ErrInvalid
	}
	return b.core.requireFresh(r.Context(), key, maxAge)
}

// Logout revokes the presented session. A request with no bearer token
// needs no action. The client discards its copy of the token.
func (b *Bearer) Logout(r *http.Request) error {
	key, err := bearerKey(r)
	if err != nil {
		return err
	}
	if key == nil {
		return nil
	}
	return b.Revoke(r.Context(), *key)
}

// Revoke idempotently terminates a session by its stored digest.
func (b *Bearer) Revoke(ctx context.Context, key Key) error {
	return b.core.revoke(ctx, key)
}
