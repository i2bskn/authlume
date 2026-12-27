package session

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func manager(t *testing.T, store Store, cfg Config) *Manager {
	t.Helper()
	m, err := New(store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func request(cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "https://example.org/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func issue(t *testing.T, m *Manager, r *http.Request) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	if err := m.Issue(w, r, "user"); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0]
}

func TestConfigAndDefaults(t *testing.T) {
	for _, cfg := range []Config{{Idle: -1, Absolute: 1}, {Absolute: -1}, {Absolute: 1}, {Idle: 2, Absolute: 1}} {
		if _, err := New(NewMemoryStore(), cfg); err == nil {
			t.Fatalf("accepted config %+v", cfg)
		}
	}
	for _, tc := range []struct {
		cfg            Config
		idle, absolute time.Duration
	}{
		{Config{Idle: time.Hour}, time.Hour, DefaultAbsolute},
		{Config{Absolute: 30 * 24 * time.Hour}, DefaultIdle, 30 * 24 * time.Hour},
	} {
		m := manager(t, NewMemoryStore(), tc.cfg)
		s, err := m.Read(request(issue(t, m, request())))
		if err != nil || s.Idle != tc.idle || s.AbsoluteExpiry.Sub(s.AuthenticatedAt) != tc.absolute {
			t.Fatalf("single configured timeout: state %+v, err %v", s, err)
		}
	}
	if _, err := New(nil, Config{}); err == nil {
		t.Fatal("accepted nil store")
	}
	m := manager(t, NewMemoryStore(), Config{})
	w := httptest.NewRecorder()
	if err := m.Issue(w, request(), ""); err == nil || len(w.Header()) != 0 {
		t.Fatal("issued session for empty subject")
	}
	if err := m.IssueWithAuthTime(w, request(), "", time.Now()); err == nil || len(w.Header()) != 0 {
		t.Fatal("issued session with an authentication time for empty subject")
	}
	for _, op := range []func(*http.Request) (State, error){m.Read, m.Touch} {
		if _, err := op(request()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("missing cookie: %v", err)
		}
	}
	c := issue(t, m, request())
	if c.Name != CookieName || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatal("unexpected cookie attributes")
	}
	state, err := m.Read(request(c))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c.Value)
	if err != nil || len(raw) != 32 || state.Key != Key(sha256.Sum256(raw)) {
		t.Fatal("invalid ID or digest")
	}
	if state.Subject != "user" || state.Idle != 24*time.Hour || state.AbsoluteExpiry.Sub(state.AuthenticatedAt) != 7*24*time.Hour || c.Expires.Before(state.AbsoluteExpiry) || c.Expires.Sub(state.AbsoluteExpiry) >= time.Second {
		t.Fatal("wrong default lifetimes or subject")
	}
}

func TestCookieExpiryRoundsUpWhileServerKeepsPreciseDeadline(t *testing.T) {
	base := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, ttl := range []time.Duration{100 * time.Millisecond, time.Second} {
		now := base
		m := manager(t, NewMemoryStore(), Config{Idle: ttl, Absolute: ttl, Now: func() time.Time { return now }})
		c := issue(t, m, request())
		if !c.Expires.Equal(base.Add(time.Second)) {
			t.Fatalf("ttl %v: browser expiry %s", ttl, c.Expires)
		}
		now = base.Add(ttl - time.Nanosecond)
		if _, err := m.Read(request(c)); err != nil {
			t.Fatalf("ttl %v: session expired early: %v", ttl, err)
		}
		now = base.Add(ttl)
		if _, err := m.Read(request(c)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ttl %v: server deadline not enforced: %v", ttl, err)
		}
	}
}

func TestDeadlinesAndFreshness(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	m := manager(t, NewMemoryStore(), Config{Idle: time.Hour, Absolute: 2 * time.Hour, Now: func() time.Time { return now }})
	passive := request(issue(t, m, request()))
	active := request(issue(t, m, request()))
	now = start.Add(45 * time.Minute)
	if s, err := m.Read(passive); err != nil || s.LastActivity != start {
		t.Fatalf("passive read = %+v, %v", s, err)
	}
	if _, err := m.RequireFresh(active, time.Hour); err != nil {
		t.Fatal(err)
	}
	if s, err := m.Touch(active); err != nil || s.LastActivity != now {
		t.Fatal("interactive touch failed")
	}
	now = start.Add(40 * time.Minute)
	if s, err := m.Touch(active); err != nil || !s.LastActivity.Equal(start.Add(45*time.Minute)) {
		t.Fatal("last activity moved backwards")
	}
	now = start.Add(time.Hour)
	if _, err := m.Touch(passive); !errors.Is(err, ErrInvalid) {
		t.Fatalf("session at idle deadline: %v", err)
	}
	if _, err := m.RequireFresh(active, time.Hour); !errors.Is(err, ErrReauthenticationRequired) {
		t.Fatalf("authentication at max age: %v", err)
	}
	now = start.Add(90 * time.Minute)
	if _, err := m.Touch(active); err != nil {
		t.Fatal(err)
	}
	now = start.Add(2 * time.Hour)
	if _, err := m.Touch(active); !errors.Is(err, ErrInvalid) {
		t.Fatalf("session at absolute deadline: %v", err)
	}
	now = start
	if _, err := m.Read(active); !errors.Is(err, ErrInvalid) {
		t.Fatal("expired session reappeared")
	}
}

// RequireFresh measures from the given time, and an unknown time is never
// fresh. The lifetimes still start when the session is issued.
func TestIssueWithAuthTime(t *testing.T) {
	start := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		authTime time.Time
		maxAge   time.Duration
		wantErr  error
	}{
		{"within the maximum age", start.Add(-10 * time.Minute), 10*time.Minute + time.Nanosecond, nil},
		{"at the maximum age", start.Add(-10 * time.Minute), 10 * time.Minute, ErrReauthenticationRequired},
		{"older than the absolute lifetime", start.Add(-30 * 24 * time.Hour), 15 * time.Minute, ErrReauthenticationRequired},
		{"unknown", time.Time{}, math.MaxInt64, ErrReauthenticationRequired},
		{"ahead of the clock", start.Add(time.Second), time.Hour, ErrReauthenticationRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := manager(t, NewMemoryStore(), Config{Now: func() time.Time { return start }})
			previous := issue(t, m, request())
			w := httptest.NewRecorder()
			if err := m.IssueWithAuthTime(w, request(previous), "user", tc.authTime); err != nil {
				t.Fatal(err)
			}
			r := request(w.Result().Cookies()[0])
			s, err := m.Read(r)
			if err != nil || s.Subject != "user" || !s.AuthenticatedAt.Equal(tc.authTime) || !s.LastActivity.Equal(start) ||
				!s.AbsoluteExpiry.Equal(start.Add(DefaultAbsolute)) {
				t.Fatalf("state %+v, err %v", s, err)
			}
			if _, err := m.RequireFresh(r, tc.maxAge); !errors.Is(err, tc.wantErr) {
				t.Fatalf("require fresh: got %v, want %v", err, tc.wantErr)
			}
			if _, err := m.Read(request(previous)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("old session survived rotation: %v", err)
			}
		})
	}
}

func TestRotationRevocationAndLogout(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{})
	first := issue(t, m, request())
	second := issue(t, m, request(first))
	if first.Value == second.Value {
		t.Fatal("session ID was reused")
	}
	if _, err := m.Read(request(first)); !errors.Is(err, ErrInvalid) {
		t.Fatal("old session survived rotation")
	}
	s, err := m.Read(request(second))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(context.Background(), s.Key); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Touch(request(second)); !errors.Is(err, ErrInvalid) {
		t.Fatal("revoked session still active")
	}
	third := issue(t, m, request(second)) // Independently authenticated with a stale cookie.
	for _, r := range []*http.Request{request(third), request(third), request()} {
		w := httptest.NewRecorder()
		if err := m.Logout(w, r); err != nil {
			t.Fatal(err)
		}
		c := w.Result().Cookies()[0]
		if c.Name != CookieName || !c.Secure || !c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode || c.Domain != "" || c.MaxAge >= 0 || c.Value != "" || !c.Expires.Before(time.Now()) {
			t.Fatal("incorrect logout cookie")
		}
	}
	if _, err := m.Read(request(third)); !errors.Is(err, ErrInvalid) {
		t.Fatal("logged-out session still active")
	}
}

func TestCookieValidation(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{CookieName: "__Host-custom"})
	c := issue(t, m, request())
	valid := c.Name + "=" + c.Value
	for _, lines := range [][]string{
		{valid + "; " + valid}, {valid, valid}, {c.Name + "="},
		{c.Name + "=\"" + c.Value + "\""}, {valid + "="},
		{valid, c.Name + "=bad"}, {c.Name + " =" + c.Value},
		{c.Name + "=" + strings.Repeat("A", 42) + "B"}, // nonzero unused base64 bits
	} {
		r := request()
		for _, line := range lines {
			r.Header.Add("Cookie", line)
		}
		w := httptest.NewRecorder()
		for _, op := range []func() error{
			func() error { _, err := m.Read(r); return err },
			func() error { _, err := m.Touch(r); return err },
			func() error { _, err := m.RequireFresh(r, time.Hour); return err },
			func() error { return m.Issue(w, r, "user") },
			func() error { return m.IssueWithAuthTime(w, r, "user", time.Now()) },
			func() error { return m.Logout(w, r) },
		} {
			if err := op(); !errors.Is(err, ErrInvalid) || len(w.Header()) != 0 {
				t.Fatalf("cookie validation: %v", err)
			}
		}
		if _, err := m.Read(request(c)); err != nil {
			t.Fatal("cookie validation changed existing session")
		}
	}
}

func TestStorageErrors(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{})
	c := issue(t, m, request())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := request(c).WithContext(ctx)
	w := httptest.NewRecorder()
	for _, op := range []func() error{
		func() error { _, err := m.Read(r); return err },
		func() error { _, err := m.Touch(r); return err },
		func() error { return m.Issue(w, r, "user") },
		func() error { return m.IssueWithAuthTime(w, r, "user", time.Now()) },
		func() error { return m.Logout(w, r) },
	} {
		if err := op(); !errors.Is(err, context.Canceled) || len(w.Header()) != 0 {
			t.Fatalf("backend error: %v", err)
		}
	}
	if _, err := m.Read(request(c)); err != nil {
		t.Fatal("failed operations changed session")
	}
}

func TestCookieNameConfiguration(t *testing.T) {
	const prefix = "__Host-"
	longest := prefix + strings.Repeat("x", 4096-43-len(prefix))
	for _, name := range []string{"app", "__Secure-app", "__host-app", prefix, prefix + "a b", prefix + "a=b", prefix + "a;b", prefix + "ü", longest + "x"} {
		if _, err := New(NewMemoryStore(), Config{CookieName: name}); err == nil {
			t.Fatalf("accepted invalid cookie name (%d bytes): %.24q", len(name), name)
		}
	}
	m := manager(t, NewMemoryStore(), Config{CookieName: longest})
	c := issue(t, m, request())
	if c.Name != longest || len(c.Name)+len(c.Value) != 4096 {
		t.Fatal("failed to issue the longest supported cookie name")
	}
}

func TestIndependentManagersOnSameHost(t *testing.T) {
	first := manager(t, NewMemoryStore(), Config{CookieName: "__Host-App"})
	second := manager(t, NewMemoryStore(), Config{CookieName: "__Host-app"})
	a := issue(t, first, request())
	b := issue(t, second, request(a))
	if a.Name != "__Host-App" || b.Name != "__Host-app" {
		t.Fatal("cookies did not preserve configured names")
	}
	for _, check := range []struct {
		m          *Manager
		own, other *http.Cookie
	}{
		{first, a, b}, {second, b, a},
	} {
		r := request(check.other, check.own)
		own, err := check.m.Read(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []func(*http.Request) (State, error){
			check.m.Touch, func(r *http.Request) (State, error) { return check.m.RequireFresh(r, time.Hour) },
		} {
			if state, err := op(r); err != nil || state.Key != own.Key {
				t.Fatal("activity or reauthentication read the wrong cookie")
			}
		}
		if _, err := check.m.Read(request(check.other)); !errors.Is(err, ErrInvalid) {
			t.Fatal("read another app's cookie")
		}
	}
	newA := issue(t, first, request(a, b))
	if _, err := first.Read(request(a)); !errors.Is(err, ErrInvalid) {
		t.Fatal("rotation retained previous session")
	}
	w := httptest.NewRecorder()
	if err := first.Logout(w, request(b, newA)); err != nil {
		t.Fatal(err)
	}
	checkExpiredCookie(t, w, a.Name)
	if _, err := first.Read(request(newA)); !errors.Is(err, ErrInvalid) {
		t.Fatal("custom-named session survived logout")
	}
	if _, err := second.Read(request(b)); err != nil {
		t.Fatal("another app lost its session")
	}
}

func checkExpiredCookie(t *testing.T, w *httptest.ResponseRecorder, name string) {
	t.Helper()
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want one", len(cookies))
	}
	c := cookies[0]
	if c.Name != name || !c.Secure || !c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode || c.Domain != "" || c.MaxAge >= 0 || c.Value != "" || !c.Expires.Before(time.Now()) {
		t.Fatal("incorrect expired cookie attributes")
	}
}

func TestResetInvalidCookie(t *testing.T) {
	const name = "__Host-example"
	m := manager(t, NewMemoryStore(), Config{CookieName: name})
	live := issue(t, m, request())
	// The nil embedded Store makes any backend call fail the test immediately.
	recovery := manager(t, struct{ Store }{}, Config{CookieName: name})
	malformed := &http.Cookie{Name: name, Value: "incomplete"}
	other := &http.Cookie{Name: CookieName, Value: "unrelated"}
	for _, tc := range []struct {
		label   string
		r       *http.Request
		wantErr error
		clear   bool
	}{
		{"malformed", request(other, malformed), nil, true},
		{"ambiguous", request(live, other, live), nil, true},
		{"missing", request(other), nil, false},
		{"well formed", request(other, live), ErrCookieWellFormed, false},
		{"unknown but well formed", request(&http.Cookie{Name: name, Value: strings.Repeat("A", 43)}), ErrCookieWellFormed, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			w := httptest.NewRecorder()
			if err := recovery.ResetInvalidCookie(w, tc.r); !errors.Is(err, tc.wantErr) {
				t.Fatalf("reset: got %v, want %v", err, tc.wantErr)
			}
			if tc.clear {
				checkExpiredCookie(t, w, name)
			} else if len(w.Header()) != 0 {
				t.Fatal("unnecessary cookie mutation")
			}
		})
	}
	// A real manager handling duplicate credentials only clears the browser scope.
	if err := m.ResetInvalidCookie(httptest.NewRecorder(), request(live, live)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Read(request(live)); err != nil {
		t.Fatal("reset changed stored session")
	}
}

func TestAllowHTTPCookie(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{AllowHTTP: true})
	w := httptest.NewRecorder()
	if err := m.Issue(w, request(), "user"); err != nil {
		t.Fatal(err)
	}
	if header := w.Header().Get("Set-Cookie"); strings.Contains(header, "Secure") || strings.Contains(header, "Domain") {
		t.Fatalf("Set-Cookie %q", header)
	}
	c := w.Result().Cookies()[0]
	if HTTPCookieName != "authlume" {
		t.Fatalf("default name %q", HTTPCookieName)
	}
	if c.Name != HTTPCookieName || c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("unexpected cookie attributes: %+v", c)
	}
	state, err := m.Read(request(c))
	if err != nil || state.Subject != "user" {
		t.Fatalf("round trip: state %+v, err %v", state, err)
	}
	if _, err := m.Touch(request(c)); err != nil {
		t.Fatal(err)
	}
	// The cookie of the default configuration is another cookie.
	if _, err := m.Read(request(&http.Cookie{Name: CookieName, Value: c.Value})); !errors.Is(err, ErrInvalid) {
		t.Fatalf("read the __Host- cookie: %v", err)
	}
}

func TestAllowHTTPClearsCookie(t *testing.T) {
	checkExpired := func(t *testing.T, w *httptest.ResponseRecorder, name string) {
		t.Helper()
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("got %d cookies, want one", len(cookies))
		}
		c := cookies[0]
		if c.Name != name || c.Secure || !c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode || c.Domain != "" || c.MaxAge >= 0 || c.Value != "" || !c.Expires.Before(time.Now()) {
			t.Fatalf("incorrect expired cookie attributes: %+v", c)
		}
	}
	for _, tc := range []struct {
		label string
		cfg   Config
		name  string
	}{
		{"default name", Config{AllowHTTP: true}, HTTPCookieName},
		{"custom name", Config{AllowHTTP: true, CookieName: "inventory"}, "inventory"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			m := manager(t, NewMemoryStore(), tc.cfg)
			c := issue(t, m, request())
			if c.Name != tc.name {
				t.Fatalf("issued cookie %q, want %q", c.Name, tc.name)
			}
			w := httptest.NewRecorder()
			if err := m.Logout(w, request(c)); err != nil {
				t.Fatal(err)
			}
			checkExpired(t, w, tc.name)
			if _, err := m.Read(request(c)); !errors.Is(err, ErrInvalid) {
				t.Fatal("logged-out session still active")
			}
			w = httptest.NewRecorder()
			if err := m.ResetInvalidCookie(w, request(&http.Cookie{Name: tc.name, Value: "incomplete"})); err != nil {
				t.Fatal(err)
			}
			checkExpired(t, w, tc.name)
		})
	}
}

func TestAllowHTTPCookieName(t *testing.T) {
	longest := strings.Repeat("x", 4096-43)
	for _, name := range []string{"__Host-app", "__Secure-app", "__app", "__", "a b", "a=b", "a;b", "ü", longest + "x"} {
		if _, err := New(NewMemoryStore(), Config{AllowHTTP: true, CookieName: name}); err == nil || err.Error() != "session: invalid cookie name" {
			t.Fatalf("invalid cookie name (%d bytes) %.24q: %v", len(name), name, err)
		}
	}
	for _, name := range []string{"app", "_app", longest} {
		m := manager(t, NewMemoryStore(), Config{AllowHTTP: true, CookieName: name})
		c := issue(t, m, request())
		if c.Name != name || c.Secure {
			t.Fatalf("issued cookie %.24q", c.Name)
		}
	}
	m := manager(t, NewMemoryStore(), Config{AllowHTTP: true, CookieName: longest})
	if c := issue(t, m, request()); len(c.Name)+len(c.Value) != 4096 {
		t.Fatal("failed to issue the longest supported cookie name")
	}
}

// The Set-Cookie lines of the default configurations, as recorded before
// Domain, SameSite and Partitioned existed. Only the value and date vary.
func TestDefaultSetCookieUnchanged(t *testing.T) {
	const (
		value   = `[A-Za-z0-9_-]{43}`
		date    = `[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT`
		cleared = `Expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0`
	)
	for _, tc := range []struct {
		label         string
		cfg           Config
		issued, clear string
	}{
		{"default", Config{},
			`^__Host-authlume=` + value + `; Path=/; Expires=` + date + `; HttpOnly; Secure; SameSite=Lax$`,
			`^__Host-authlume=; Path=/; ` + cleared + `; HttpOnly; Secure; SameSite=Lax$`},
		{"AllowHTTP", Config{AllowHTTP: true},
			`^authlume=` + value + `; Path=/; Expires=` + date + `; HttpOnly; SameSite=Lax$`,
			`^authlume=; Path=/; ` + cleared + `; HttpOnly; SameSite=Lax$`},
	} {
		t.Run(tc.label, func(t *testing.T) {
			m := manager(t, NewMemoryStore(), tc.cfg)
			check := func(w *httptest.ResponseRecorder, pattern string) {
				t.Helper()
				lines := w.Header().Values("Set-Cookie")
				if len(lines) != 1 || !regexp.MustCompile(pattern).MatchString(lines[0]) {
					t.Fatalf("Set-Cookie %q, want %s", lines, pattern)
				}
			}
			w := httptest.NewRecorder()
			if err := m.Issue(w, request(), "user"); err != nil {
				t.Fatal(err)
			}
			check(w, tc.issued)
			c := w.Result().Cookies()[0]
			w = httptest.NewRecorder()
			if err := m.Logout(w, request(c)); err != nil {
				t.Fatal(err)
			}
			check(w, tc.clear)
			w = httptest.NewRecorder()
			if err := m.ResetInvalidCookie(w, request(&http.Cookie{Name: c.Name, Value: "incomplete"})); err != nil {
				t.Fatal(err)
			}
			check(w, tc.clear)
		})
	}
}

// clearedCookies runs Logout and ResetInvalidCookie for c and returns the two
// cookies they set.
func clearedCookies(t *testing.T, m *Manager, c *http.Cookie) []*http.Cookie {
	t.Helper()
	var cleared []*http.Cookie
	w := httptest.NewRecorder()
	if err := m.Logout(w, request(c)); err != nil {
		t.Fatal(err)
	}
	cleared = append(cleared, w.Result().Cookies()...)
	w = httptest.NewRecorder()
	if err := m.ResetInvalidCookie(w, request(&http.Cookie{Name: c.Name, Value: "incomplete"})); err != nil {
		t.Fatal(err)
	}
	cleared = append(cleared, w.Result().Cookies()...)
	if len(cleared) != 2 {
		t.Fatalf("got %d cleared cookies, want two", len(cleared))
	}
	for _, e := range cleared {
		if e.Name != c.Name || e.Value != "" || e.MaxAge >= 0 || e.Path != "/" || !e.HttpOnly {
			t.Fatalf("incorrect cleared cookie %+v", e)
		}
	}
	return cleared
}

func issueLine(t *testing.T, m *Manager) (*http.Cookie, string) {
	t.Helper()
	w := httptest.NewRecorder()
	if err := m.Issue(w, request(), "user"); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0], w.Header().Get("Set-Cookie")
}

func TestDomainCookie(t *testing.T) {
	if SecureCookieName != "__Secure-authlume" {
		t.Fatalf("default name %q", SecureCookieName)
	}
	m := manager(t, NewMemoryStore(), Config{Domain: "Example.com"})
	c, line := issueLine(t, m)
	if c.Name != SecureCookieName || c.Domain != "example.com" || !c.Secure || !c.HttpOnly || c.Path != "/" ||
		c.SameSite != http.SameSiteLaxMode || !strings.Contains(line, "; Domain=example.com;") {
		t.Fatalf("unexpected cookie %q", line)
	}
	for _, e := range clearedCookies(t, m, c) {
		if e.Domain != "example.com" || !e.Secure || e.SameSite != http.SameSiteLaxMode {
			t.Fatalf("cleared cookie without the same attributes: %+v", e)
		}
	}
}

func TestDomainCookieName(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{Domain: "example.com", CookieName: "__Secure-app"})
	if c, _ := issueLine(t, m); c.Name != "__Secure-app" || c.Domain != "example.com" {
		t.Fatalf("issued %+v", c)
	}
	for _, name := range []string{"__Host-app", "app", "__Secure-", "__secure-app"} {
		if _, err := New(NewMemoryStore(), Config{Domain: "example.com", CookieName: name}); err == nil || err.Error() != "session: invalid cookie name" {
			t.Fatalf("name %q: %v", name, err)
		}
	}
}

func TestDomainWithAllowHTTP(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{Domain: "example.com", AllowHTTP: true})
	c, line := issueLine(t, m)
	if c.Name != HTTPCookieName || c.Secure || c.Domain != "example.com" || strings.Contains(line, "Secure") {
		t.Fatalf("unexpected cookie %q", line)
	}
	for _, e := range clearedCookies(t, m, c) {
		if e.Domain != "example.com" || e.Secure {
			t.Fatalf("cleared cookie without the same attributes: %+v", e)
		}
	}
	if _, err := New(NewMemoryStore(), Config{Domain: "example.com", AllowHTTP: true, CookieName: "__Secure-app"}); err == nil || err.Error() != "session: invalid cookie name" {
		t.Fatalf("accepted __Secure- name without Secure: %v", err)
	}
}

func TestInvalidDomain(t *testing.T) {
	for _, domain := range []string{".example.com", "example.com.", "localhost", "127.0.0.1", "[::1]", "::1", "exa mple.com", "example..com"} {
		if _, err := New(NewMemoryStore(), Config{Domain: domain}); err == nil || err.Error() != "session: invalid cookie domain" {
			t.Errorf("domain %q: %v", domain, err)
		}
	}
}

func TestDomainCookieLifecycle(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{Domain: "example.com"})
	first := issue(t, m, request())
	if _, err := m.Read(request(first)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Touch(request(first)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RequireFresh(request(first), time.Hour); err != nil {
		t.Fatal(err)
	}
	second := issue(t, m, request(first))
	if _, err := m.Read(request(first)); !errors.Is(err, ErrInvalid) {
		t.Fatal("old session survived rotation")
	}
	if second.Domain != "example.com" {
		t.Fatalf("rotated cookie %+v", second)
	}
	w := httptest.NewRecorder()
	if err := m.Logout(w, request(second)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Read(request(second)); !errors.Is(err, ErrInvalid) {
		t.Fatal("logged-out session still active")
	}
}

func TestConfigErrors(t *testing.T) {
	store := NewMemoryStore()
	for _, tc := range []struct {
		label string
		store Store
		cfg   Config
		want  string
	}{
		{"nil store", nil, Config{}, "session: store is required"},
		{"name", store, Config{CookieName: "app"}, "session: invalid cookie name"},
		{"domain", store, Config{Domain: "localhost"}, "session: invalid cookie domain"},
		{"SameSite", store, Config{SameSite: http.SameSiteDefaultMode}, "session: invalid SameSite mode"},
		{"SameSite None over HTTP", store, Config{SameSite: http.SameSiteNoneMode, AllowHTTP: true}, "session: SameSite=None requires Secure"},
		{"Partitioned over HTTP", store, Config{Partitioned: true, AllowHTTP: true}, "session: Partitioned requires Secure"},
		{"lifetime", store, Config{Idle: 2, Absolute: 1}, "session: require 0 < idle <= absolute lifetime"},
		// The checks run in a fixed order.
		{"nil store and name", nil, Config{CookieName: "app"}, "session: store is required"},
		{"name and lifetime", store, Config{CookieName: "app", Idle: 2, Absolute: 1}, "session: invalid cookie name"},
		{"name and domain", store, Config{CookieName: "app", Domain: "localhost"}, "session: invalid cookie name"},
		{"domain and SameSite", store, Config{Domain: "localhost", SameSite: 99}, "session: invalid cookie domain"},
		{"SameSite and Partitioned", store, Config{SameSite: 99, Partitioned: true, AllowHTTP: true}, "session: invalid SameSite mode"},
		{"Partitioned and lifetime", store, Config{Partitioned: true, AllowHTTP: true, Idle: 2, Absolute: 1}, "session: Partitioned requires Secure"},
	} {
		if _, err := New(tc.store, tc.cfg); err == nil || err.Error() != tc.want {
			t.Errorf("%s: got %v, want %q", tc.label, err, tc.want)
		}
	}
}

func TestSameSite(t *testing.T) {
	for _, tc := range []struct {
		mode http.SameSite
		want http.SameSite
		attr string
	}{
		{0, http.SameSiteLaxMode, "SameSite=Lax"},
		{http.SameSiteLaxMode, http.SameSiteLaxMode, "SameSite=Lax"},
		{http.SameSiteStrictMode, http.SameSiteStrictMode, "SameSite=Strict"},
		{http.SameSiteNoneMode, http.SameSiteNoneMode, "SameSite=None"},
	} {
		m := manager(t, NewMemoryStore(), Config{SameSite: tc.mode})
		c, line := issueLine(t, m)
		if c.SameSite != tc.want || !c.Secure || !strings.HasSuffix(line, "; Secure; "+tc.attr) {
			t.Fatalf("mode %d: Set-Cookie %q", tc.mode, line)
		}
		if _, err := m.Read(request(c)); err != nil {
			t.Fatal(err)
		}
		for _, e := range clearedCookies(t, m, c) {
			if e.SameSite != tc.want {
				t.Fatalf("mode %d: cleared cookie %+v", tc.mode, e)
			}
		}
	}
	for _, mode := range []http.SameSite{http.SameSiteDefaultMode, http.SameSite(99)} {
		if _, err := New(NewMemoryStore(), Config{SameSite: mode}); err == nil {
			t.Fatalf("accepted SameSite %d", mode)
		}
	}
	if _, err := New(NewMemoryStore(), Config{SameSite: http.SameSiteNoneMode, AllowHTTP: true}); err == nil {
		t.Fatal("accepted SameSite None without Secure")
	}
	for _, mode := range []http.SameSite{http.SameSiteLaxMode, http.SameSiteStrictMode} {
		manager(t, NewMemoryStore(), Config{SameSite: mode, AllowHTTP: true})
	}
}

func TestPartitioned(t *testing.T) {
	for _, tc := range []struct {
		label string
		cfg   Config
	}{
		{"host-only", Config{Partitioned: true}},
		{"Domain and SameSite None", Config{Partitioned: true, Domain: "example.com", SameSite: http.SameSiteNoneMode}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			m := manager(t, NewMemoryStore(), tc.cfg)
			c, line := issueLine(t, m)
			if !c.Partitioned || !c.Secure || !strings.Contains(line, "; Partitioned") {
				t.Fatalf("Set-Cookie %q", line)
			}
			if tc.cfg.Domain == "" && (c.Name != CookieName || c.Domain != "") {
				t.Fatalf("Set-Cookie %q", line)
			}
			if tc.cfg.Domain != "" && (c.Name != SecureCookieName || c.Domain != tc.cfg.Domain || c.SameSite != http.SameSiteNoneMode) {
				t.Fatalf("Set-Cookie %q", line)
			}
			if _, err := m.Read(request(c)); err != nil {
				t.Fatal(err)
			}
			for _, e := range clearedCookies(t, m, c) {
				if !e.Partitioned || e.Domain != c.Domain || e.SameSite != c.SameSite {
					t.Fatalf("cleared cookie %+v", e)
				}
			}
		})
	}
	if _, err := New(NewMemoryStore(), Config{Partitioned: true, AllowHTTP: true}); err == nil {
		t.Fatal("accepted Partitioned without Secure")
	}
}

// A host under the same registrable domain can set a cookie whose name is this
// one after a Unicode space: browsers strip only spaces and tabs from a name,
// so the prefix rules do not apply to it. It must not affect the session.
func TestLookalikeCookieIsIgnored(t *testing.T) {
	m := manager(t, NewMemoryStore(), Config{})
	c := issue(t, m, request())
	for _, space := range []string{"\u0085", "\u00a0", "\u2000", "\u3000"} {
		r := request()
		r.Header.Set("Cookie", space+c.Name+"=x; "+c.Name+"="+c.Value+"; "+c.Name+space+"=x")
		if _, err := m.Read(r); err != nil {
			t.Errorf("read next to %q: %v", space+c.Name, err)
		}
	}
}

// A monotonic reading stops while the host sleeps, and comparing two times that
// both have one ignores the wall clock.
func TestClockHasNoMonotonicReading(t *testing.T) {
	for name, now := range map[string]func() time.Time{"default": nil, "time.Now": time.Now} {
		m := manager(t, NewMemoryStore(), Config{Now: now})
		if got := m.core.now().String(); strings.Contains(got, " m=") {
			t.Errorf("%s clock: got %s", name, got)
		}
		w := httptest.NewRecorder()
		if err := m.IssueWithAuthTime(w, request(), "user", time.Now()); err != nil {
			t.Fatal(err)
		}
		s, err := m.Read(request(w.Result().Cookies()[0]))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.AuthenticatedAt.String(); strings.Contains(got, " m=") {
			t.Errorf("%s clock: authentication time %s", name, got)
		}
	}
}
