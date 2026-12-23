package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/i2bskn/authlume/session"
)

// Run the same handler as the command over real HTTPS, without a cookie jar.
func newServer(t *testing.T, requireMFA bool) *httptest.Server {
	t.Helper()
	tokens, err := session.NewBearer(session.NewMemoryStore(), session.BearerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := demoAuthenticator("test password", requireMFA)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler(auth, tokens))
	t.Cleanup(server.Close)
	return server
}

type reply struct {
	*http.Response
	body string
}

func send(t *testing.T, s *httptest.Server, method, path, body string, header http.Header, want int) reply {
	t.Helper()
	req, err := http.NewRequest(method, s.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != want {
		t.Fatalf("%s %s: got %d, want %d (%q)", method, path, response.StatusCode, want, data)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: missing Cache-Control: no-store", method, path)
	}
	return reply{Response: response, body: string(data)}
}

func bearer(token string) http.Header {
	return http.Header{"Authorization": {"Bearer " + token}}
}

const credentials = `{"username": "demo", "password": "test password"}`

func login(t *testing.T, s *httptest.Server, header http.Header) loginResponse {
	t.Helper()
	r := send(t, s, "POST", "/login", credentials, header, http.StatusOK)
	var out loginResponse
	if err := json.Unmarshal([]byte(r.body), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Token) != 43 {
		t.Fatalf("token %q is not a 43-character session ID", out.Token)
	}
	expires, err := time.Parse(time.RFC3339, out.ExpiresAt)
	if err != nil || !expires.After(time.Now()) {
		t.Fatalf("expires_at %q is not a future RFC 3339 time", out.ExpiresAt)
	}
	if len(r.Cookies()) != 0 {
		t.Fatal("login must not set a cookie")
	}
	return out
}

func me(t *testing.T, s *httptest.Server, header http.Header, want int) reply {
	t.Helper()
	r := send(t, s, "GET", "/me", "", header, want)
	if want == http.StatusUnauthorized && r.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("401 from /me must carry WWW-Authenticate: Bearer")
	}
	return r
}

func TestLoginRotateLogout(t *testing.T) {
	s := newServer(t, false)
	me(t, s, nil, http.StatusUnauthorized)
	first := login(t, s, nil)
	r := me(t, s, bearer(first.Token), http.StatusOK)
	var who meResponse
	if err := json.Unmarshal([]byte(r.body), &who); err != nil || who.Subject != "demo" {
		t.Fatalf("unexpected /me body %q", r.body)
	}

	// Logging in again with the current token replaces it.
	second := login(t, s, bearer(first.Token))
	if second.Token == first.Token {
		t.Fatal("login must rotate the session ID")
	}
	me(t, s, bearer(first.Token), http.StatusUnauthorized)
	me(t, s, bearer(second.Token), http.StatusOK)

	send(t, s, "POST", "/logout", "", bearer(second.Token), http.StatusNoContent)
	me(t, s, bearer(second.Token), http.StatusUnauthorized)
	// A repeated logout and one without a token need no action.
	send(t, s, "POST", "/logout", "", bearer(second.Token), http.StatusNoContent)
	send(t, s, "POST", "/logout", "", nil, http.StatusNoContent)
}

func TestMalformedAuthorization(t *testing.T) {
	s := newServer(t, false)
	token := login(t, s, nil).Token
	for _, header := range []http.Header{
		{"Authorization": {"Bearer"}},
		{"Authorization": {"Bearer " + token[:42]}},
		{"Authorization": {"Bearer " + token + "x"}},
		{"Authorization": {"Bearer\t" + token}},
		{"Authorization": {"Bearer " + token, "Bearer " + token}},
	} {
		me(t, s, header, http.StatusUnauthorized)
		send(t, s, "POST", "/logout", "", header, http.StatusUnauthorized)
		send(t, s, "POST", "/login", credentials, header, http.StatusUnauthorized)
	}
	// The malformed requests changed nothing.
	me(t, s, bearer(token), http.StatusOK)
}

func TestCookieIsIgnored(t *testing.T) {
	s := newServer(t, false)
	token := login(t, s, nil).Token
	me(t, s, http.Header{"Cookie": {session.CookieName + "=" + token}}, http.StatusUnauthorized)
}

func TestRejectedLogin(t *testing.T) {
	s := newServer(t, false)
	send(t, s, "POST", "/login", `{"username": "demo", "password": "wrong"}`, nil, http.StatusUnauthorized)
	send(t, s, "POST", "/login", `{"username": "other", "password": "test password"}`, nil, http.StatusUnauthorized)
	send(t, s, "POST", "/login", `not json`, nil, http.StatusBadRequest)
	send(t, s, "POST", "/login", `{"username": "demo", "password": "`+strings.Repeat("a", 32<<10)+`"}`, nil, http.StatusBadRequest)
}

func TestSecondFactorRequired(t *testing.T) {
	s := newServer(t, true)
	r := send(t, s, "POST", "/login", credentials, nil, http.StatusUnauthorized)
	if strings.Contains(r.body, "token") {
		t.Fatal("an incomplete login must not return a token")
	}
}
