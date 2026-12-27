package session

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func bearer(t *testing.T, store Store, cfg BearerConfig) *Bearer {
	t.Helper()
	b, err := NewBearer(store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// bearerRequest builds a request whose Authorization header lines are exactly values.
func bearerRequest(values ...string) *http.Request {
	r := httptest.NewRequest("GET", "https://api.example.org/", nil)
	for _, v := range values {
		r.Header.Add("Authorization", v)
	}
	return r
}

func issueToken(t *testing.T, b *Bearer, r *http.Request) Token {
	t.Helper()
	token, err := b.Issue(r, "user")
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestNewBearer(t *testing.T) {
	for _, cfg := range []BearerConfig{{Idle: -1, Absolute: 1}, {Absolute: -1}, {Absolute: 1}, {Idle: 2, Absolute: 1}} {
		if _, err := NewBearer(NewMemoryStore(), cfg); err == nil || err.Error() != "session: require 0 < idle <= absolute lifetime" {
			t.Fatalf("config %+v: %v", cfg, err)
		}
	}
	if _, err := NewBearer(nil, BearerConfig{}); err == nil || err.Error() != "session: store is required" {
		t.Fatalf("nil store: %v", err)
	}
	b := bearer(t, NewMemoryStore(), BearerConfig{})
	token := issueToken(t, b, bearerRequest())
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(token.Value) {
		t.Fatalf("token %q", token.Value)
	}
	state, err := b.Read(bearerRequest("Bearer " + token.Value))
	if err != nil {
		t.Fatal(err)
	}
	if state.Subject != "user" || state.Idle != DefaultIdle || state.AbsoluteExpiry.Sub(state.AuthenticatedAt) != DefaultAbsolute ||
		!token.Expires.Equal(state.AbsoluteExpiry) {
		t.Fatalf("state %+v, token %+v", state, token)
	}
	if _, err := b.Issue(bearerRequest(), ""); err == nil || err.Error() != "session: subject is required" {
		t.Fatalf("empty subject: %v", err)
	}
}

func TestBearerDeadlinesAndFreshness(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	b := bearer(t, NewMemoryStore(), BearerConfig{Idle: time.Hour, Absolute: 2 * time.Hour, Now: func() time.Time { return now }})
	passive := bearerRequest("Bearer " + issueToken(t, b, bearerRequest()).Value)
	active := bearerRequest("Bearer " + issueToken(t, b, bearerRequest()).Value)
	now = start.Add(45 * time.Minute)
	if s, err := b.Read(passive); err != nil || s.LastActivity != start {
		t.Fatalf("passive read = %+v, %v", s, err)
	}
	if _, err := b.RequireFresh(active, time.Hour); err != nil {
		t.Fatal(err)
	}
	if s, err := b.Touch(active); err != nil || s.LastActivity != now {
		t.Fatal("interactive touch failed")
	}
	now = start.Add(time.Hour)
	if _, err := b.Read(passive); !errors.Is(err, ErrInvalid) {
		t.Fatalf("session at idle deadline: %v", err)
	}
	if _, err := b.RequireFresh(active, time.Hour); !errors.Is(err, ErrReauthenticationRequired) {
		t.Fatalf("authentication at max age: %v", err)
	}
	now = start.Add(90 * time.Minute)
	if _, err := b.Touch(active); err != nil {
		t.Fatal(err)
	}
	now = start.Add(2 * time.Hour)
	if _, err := b.Read(active); !errors.Is(err, ErrInvalid) {
		t.Fatalf("session at absolute deadline: %v", err)
	}
}

// A Bearer records the given time like a Manager, and an unknown time is never
// fresh.
func TestBearerIssueWithAuthTime(t *testing.T) {
	start := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		authTime time.Time
		maxAge   time.Duration
		wantErr  error
	}{
		{"within the maximum age", start.Add(-10 * time.Minute), 10*time.Minute + time.Nanosecond, nil},
		{"at the maximum age", start.Add(-10 * time.Minute), 10 * time.Minute, ErrReauthenticationRequired},
		{"unknown", time.Time{}, math.MaxInt64, ErrReauthenticationRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := bearer(t, NewMemoryStore(), BearerConfig{Now: func() time.Time { return start }})
			previous := bearerRequest("Bearer " + issueToken(t, b, bearerRequest()).Value)
			token, err := b.IssueWithAuthTime(previous, "user", tc.authTime)
			if err != nil {
				t.Fatal(err)
			}
			r := bearerRequest("Bearer " + token.Value)
			s, err := b.Read(r)
			if err != nil || s.Subject != "user" || !s.AuthenticatedAt.Equal(tc.authTime) || !s.LastActivity.Equal(start) ||
				!s.AbsoluteExpiry.Equal(start.Add(DefaultAbsolute)) || !token.Expires.Equal(s.AbsoluteExpiry) {
				t.Fatalf("state %+v, token %+v, err %v", s, token, err)
			}
			if _, err := b.RequireFresh(r, tc.maxAge); !errors.Is(err, tc.wantErr) {
				t.Fatalf("require fresh: got %v, want %v", err, tc.wantErr)
			}
			if _, err := b.Read(previous); !errors.Is(err, ErrInvalid) {
				t.Fatalf("old session survived rotation: %v", err)
			}
		})
	}
}

func TestBearerRotationAndLogout(t *testing.T) {
	b := bearer(t, NewMemoryStore(), BearerConfig{})
	a := issueToken(t, b, bearerRequest())
	next := issueToken(t, b, bearerRequest("Bearer "+a.Value))
	if a.Value == next.Value {
		t.Fatal("session ID was reused")
	}
	if _, err := b.Read(bearerRequest("Bearer " + a.Value)); !errors.Is(err, ErrInvalid) {
		t.Fatal("old session survived rotation")
	}
	if _, err := b.Read(bearerRequest("Bearer " + next.Value)); err != nil {
		t.Fatal(err)
	}
	if err := b.Logout(bearerRequest()); err != nil {
		t.Fatalf("logout without a token: %v", err)
	}
	for range 2 {
		if err := b.Logout(bearerRequest("Bearer " + next.Value)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Read(bearerRequest("Bearer " + next.Value)); !errors.Is(err, ErrInvalid) {
		t.Fatal("logged-out session still active")
	}
	if err := b.Logout(bearerRequest("Bearer x")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed logout: %v", err)
	}
	s, err := b.Read(bearerRequest("Bearer " + issueToken(t, b, bearerRequest()).Value))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Revoke(context.Background(), s.Key); err != nil {
		t.Fatal(err)
	}
}

func TestBearerHeaderValidation(t *testing.T) {
	b := bearer(t, NewMemoryStore(), BearerConfig{})
	tok := issueToken(t, b, bearerRequest()).Value
	for _, values := range [][]string{
		{"Bearer"}, {"Bearer "}, {"Bearer " + tok + " "}, {"Bearer\t" + tok}, {"Bearer " + tok + "x"},
		{"Bearer " + tok[:42]}, {"Bearer " + tok + "A"}, {"Bearer " + strings.Repeat("A", 42) + "B"},
		{"Bearer " + tok, "Bearer " + tok}, {"Bearer " + tok, "Basic eDp5"},
		{"Bearer " + tok[:20] + " " + tok[20:]},
	} {
		r := bearerRequest(values...)
		for _, op := range []func() error{
			func() error { _, err := b.Read(r); return err },
			func() error { _, err := b.Touch(r); return err },
			func() error { _, err := b.RequireFresh(r, time.Hour); return err },
			func() error { _, err := b.Issue(r, "user"); return err },
			func() error { _, err := b.IssueWithAuthTime(r, "user", time.Now()); return err },
			func() error { return b.Logout(r) },
		} {
			if err := op(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("header %q: %v", values, err)
			}
		}
		if _, err := b.Read(bearerRequest("Bearer " + tok)); err != nil {
			t.Fatalf("header %q changed the existing session", values)
		}
	}
	for _, v := range []string{"Bearer  " + tok, "bearer " + tok, "BEARER " + tok, "bEaReR " + tok} {
		if _, err := b.Read(bearerRequest(v)); err != nil {
			t.Fatalf("header %q: %v", v, err)
		}
	}
}

func TestBearerOtherSchemes(t *testing.T) {
	store := NewMemoryStore()
	b := bearer(t, store, BearerConfig{})
	tok := issueToken(t, b, bearerRequest()).Value
	for _, v := range []string{"Basic eDp5", "Bearerx " + tok, "", "Bear " + tok, "Token " + tok} {
		r := bearerRequest(v)
		if _, err := b.Read(r); !errors.Is(err, ErrInvalid) {
			t.Fatalf("header %q: read %v", v, err)
		}
		if _, err := b.Touch(r); !errors.Is(err, ErrInvalid) {
			t.Fatalf("header %q: touch %v", v, err)
		}
		if _, err := b.RequireFresh(r, time.Hour); !errors.Is(err, ErrInvalid) {
			t.Fatalf("header %q: require fresh %v", v, err)
		}
		if err := b.Logout(r); err != nil {
			t.Fatalf("header %q: logout %v", v, err)
		}
		issued := issueToken(t, b, r)
		if _, err := b.Read(bearerRequest("Bearer " + issued.Value)); err != nil {
			t.Fatalf("header %q: issued token %v", v, err)
		}
	}
	if _, err := b.Read(bearerRequest("Bearer " + tok)); err != nil {
		t.Fatal("another scheme replaced or revoked the session")
	}
}

func TestBearerIgnoresCookies(t *testing.T) {
	store := NewMemoryStore()
	m := manager(t, store, Config{})
	b := bearer(t, store, BearerConfig{})
	c := issue(t, m, request())
	if _, err := b.Read(request(c)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bearer read a cookie: %v", err)
	}
	tok := issueToken(t, b, bearerRequest())
	if _, err := m.Read(bearerRequest("Bearer " + tok.Value)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("manager read a bearer token: %v", err)
	}
	// A malformed cookie does not affect the bearer token, nor the reverse.
	r := bearerRequest("Bearer " + tok.Value)
	r.Header.Add("Cookie", CookieName+"=bad")
	if _, err := b.Read(r); err != nil {
		t.Fatal(err)
	}
	r = request(c)
	r.Header.Add("Authorization", "Bearer bad")
	if _, err := m.Read(r); err != nil {
		t.Fatal(err)
	}
}

func TestBearerSharesStoreWithManager(t *testing.T) {
	store := NewMemoryStore()
	m := manager(t, store, Config{})
	b := bearer(t, store, BearerConfig{})
	c := issue(t, m, request())
	if s, err := b.Read(bearerRequest("Bearer " + c.Value)); err != nil || s.Subject != "user" {
		t.Fatalf("bearer read of a cookie session: %+v, %v", s, err)
	}
	tok := issueToken(t, b, bearerRequest())
	if s, err := m.Read(request(&http.Cookie{Name: CookieName, Value: tok.Value})); err != nil || s.Subject != "user" {
		t.Fatalf("manager read of a bearer session: %+v, %v", s, err)
	}
	if err := b.Logout(bearerRequest("Bearer " + c.Value)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Read(request(c)); !errors.Is(err, ErrInvalid) {
		t.Fatal("cookie session survived bearer logout")
	}
}

func TestBearerStorageErrors(t *testing.T) {
	b := bearer(t, NewMemoryStore(), BearerConfig{})
	tok := issueToken(t, b, bearerRequest())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := bearerRequest("Bearer " + tok.Value).WithContext(ctx)
	for _, op := range []func() error{
		func() error { _, err := b.Read(r); return err },
		func() error { _, err := b.Touch(r); return err },
		func() error { _, err := b.RequireFresh(r, time.Hour); return err },
		func() error { _, err := b.Issue(r, "user"); return err },
		func() error { _, err := b.IssueWithAuthTime(r, "user", time.Now()); return err },
		func() error { return b.Logout(r) },
	} {
		if err := op(); !errors.Is(err, context.Canceled) || errors.Is(err, ErrInvalid) {
			t.Fatalf("backend error: %v", err)
		}
	}
	if _, err := b.Read(bearerRequest("Bearer " + tok.Value)); err != nil {
		t.Fatal("failed operations changed session")
	}
}
