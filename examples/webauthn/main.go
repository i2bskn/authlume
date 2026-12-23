// Command webauthn serves a single-account, single-process demonstration over
// HTTPS or, with -http, over plain HTTP on localhost for local development.
package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/i2bskn/authlume/password"
	"github.com/i2bskn/authlume/session"
	"github.com/i2bskn/authlume/webauthn"
)

const (
	origin      = "https://localhost:8445"
	demoSubject = "local-demo-user"
	flowCookie  = "__Host-authlume-webauthn-flow"
)

// deployment holds the settings that the -http flag changes.
type deployment struct {
	origin        string
	addr          string
	flowCookie    string
	sessionCookie string
	plainHTTP     bool
}

// newDeployment returns the HTTPS settings, or with plainHTTP the settings for
// a browser on this machine without TLS. Cookies without Secure cannot use the
// __Host- prefix.
func newDeployment(plainHTTP bool) deployment {
	if plainHTTP {
		return deployment{
			origin: "http://localhost:8445", addr: "127.0.0.1:8445",
			flowCookie: "authlume-webauthn-flow", sessionCookie: "authlume-webauthn", plainHTTP: true,
		}
	}
	return deployment{
		origin: origin, addr: "127.0.0.1:8445",
		flowCookie: flowCookie, sessionCookie: "__Host-authlume-webauthn",
	}
}

//go:embed index.html
var page string

func main() {
	cert := flag.String("cert", "", "localhost TLS certificate")
	key := flag.String("key", "", "localhost TLS private key")
	plainHTTP := flag.Bool("http", false, "serve http://localhost:8445 without TLS")
	flag.Parse()
	d := newDeployment(*plainHTTP)
	h, err := newDemo(d, os.Getenv("AUTHLUME_PASSWORD"), os.Getenv("AUTHLUME_ENROLLMENT_CODE"), new(demoStore), nil)
	if err != nil {
		log.Fatal(err)
	}
	srv := http.Server{Addr: d.addr, Handler: h, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute}
	if d.plainHTTP {
		log.Fatal(srv.ListenAndServe())
	}
	log.Fatal(srv.ListenAndServeTLS(*cert, *key))
}

type app struct {
	d        deployment
	auth     *password.Authenticator
	keys     *webauthn.Verifier
	sessions *session.Manager
	store    *demoStore
	code     string
	mu       sync.Mutex
	reset    time.Time
	attempts int
}

// demo builds the HTTPS handler. now replaces the session clock in tests; nil
// means time.Now.
func demo(secret, code string, store *demoStore, now func() time.Time) (http.Handler, error) {
	return newDemo(newDeployment(false), secret, code, store, now)
}

// newDemo builds the handler for d.
func newDemo(d deployment, secret, code string, store *demoStore, now func() time.Time) (http.Handler, error) {
	hash, err := password.Hash(secret)
	if err != nil {
		return nil, errors.New("set AUTHLUME_PASSWORD to a demo password of 1–1024 bytes")
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(code); err != nil || len(b) != 32 {
		return nil, errors.New("set AUTHLUME_ENROLLMENT_CODE using openssl rand -base64 32")
	}
	auth, err := password.New(func(_ context.Context, username string) (password.Credential, error) {
		if username != "demo" {
			return password.Credential{}, password.ErrNotFound
		}
		return password.Credential{Subject: demoSubject, Hash: hash}, nil
	}, func(context.Context, string) (password.Decision, error) { return password.RequireMFA, nil })
	if err != nil {
		return nil, err
	}
	keys, err := webauthn.NewWithConfig(webauthn.Config{
		Origins: []string{d.origin}, DisplayName: "Authlume demo", AllowHTTP: d.plainHTTP,
	}, store, webauthn.NewMemoryCeremonyStore())
	if err != nil {
		return nil, err
	}
	sessions, err := session.New(session.NewMemoryStore(), session.Config{
		CookieName: d.sessionCookie, AllowHTTP: d.plainHTTP, Now: now,
	})
	if err != nil {
		return nil, err
	}
	a := &app{d: d, auth: auth, keys: keys, sessions: sessions, store: store, code: code}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
	})
	for _, action := range []string{"register", "login"} {
		mux.HandleFunc("POST /"+action+"/begin", func(w http.ResponseWriter, r *http.Request) { a.begin(w, r, action) })
		mux.HandleFunc("POST /"+action+"/finish", func(w http.ResponseWriter, r *http.Request) { a.finish(w, r, action) })
	}
	mux.HandleFunc("POST /passkey/register/begin", a.beginPasskeyRegistration)
	mux.HandleFunc("POST /passkey/register/finish", a.finishPasskeyRegistration)
	mux.HandleFunc("POST /passkey/login/begin", a.beginPasskeyLogin)
	mux.HandleFunc("POST /passkey/login/finish", a.finishPasskeyLogin)
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		err := sessions.Logout(w, r)
		if errors.Is(err, session.ErrInvalid) {
			deny(w)
			return
		}
		if err != nil {
			http.Error(w, "Session unavailable.", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /protected", func(w http.ResponseWriter, r *http.Request) {
		if _, err := sessions.Read(r); err != nil {
			deny(w)
			return
		}
		io.WriteString(w, "You are signed in.\n")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		if r.Method == http.MethodPost && r.Header.Get("Origin") != d.origin {
			http.Error(w, "Invalid origin.", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func deny(w http.ResponseWriter) { http.Error(w, "Authentication failed.", http.StatusUnauthorized) }

// allow is a demo limit. Everyone shares one budget, consumed before the
// password check. In production, limit per account and per client.
func (a *app) allow(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.reset) {
		a.reset = now.Add(time.Minute)
		a.attempts = 0
	}
	if a.attempts >= 5 {
		return false
	}
	a.attempts++
	return true
}

func (a *app) begin(w http.ResponseWriter, r *http.Request, action string) {
	if !a.allow(time.Now()) {
		http.Error(w, "Try again later.", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		deny(w)
		return
	}
	user, err := a.auth.Authenticate(r.Context(), r.PostForm.Get("username"), r.PostForm.Get("password"))
	if err != nil || user.Decision != password.RequireMFA {
		deny(w)
		return
	}
	var options json.RawMessage
	var handle string
	if action == "register" {
		if subtle.ConstantTimeCompare([]byte(a.code), []byte(r.PostForm.Get("code"))) != 1 || a.store.enrolled() {
			deny(w)
			return
		}
		options, handle, err = a.keys.BeginRegistration(r.Context(), user.Subject, "demo")
	} else {
		options, handle, err = a.keys.BeginVerification(r.Context(), user.Subject)
	}
	if err != nil {
		deny(w)
		return
	}
	// The new cookie replaces any earlier handle. Its ceremony expires unused.
	a.setFlowCookie(w, handle, 300)
	w.Header().Set("Content-Type", "application/json")
	w.Write(options)
}

func (a *app) setFlowCookie(w http.ResponseWriter, handle string, age int) {
	http.SetCookie(w, &http.Cookie{Name: a.d.flowCookie, Value: handle, Path: "/", Secure: !a.d.plainHTTP,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (a *app) finish(w http.ResponseWriter, r *http.Request, action string) {
	cookies := r.CookiesNamed(a.d.flowCookie)
	if len(cookies) != 1 {
		deny(w)
		return
	}
	// Finish consumes the ceremony even when it fails, so the handle is spent.
	a.setFlowCookie(w, "", -1)
	response, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
	if err != nil {
		deny(w)
		return
	}
	if action == "register" {
		if _, err := a.keys.FinishRegistration(r.Context(), cookies[0].Value, response); err != nil {
			deny(w)
			return
		}
	} else {
		subject, err := a.keys.FinishVerification(r.Context(), cookies[0].Value, response)
		if err != nil {
			deny(w)
			return
		}
		if err := a.sessions.Issue(w, r, subject); err != nil {
			http.Error(w, "Session unavailable.", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// reauthWindow is how recently the user must have signed in to add a passkey.
const reauthWindow = 5 * time.Minute

// beginPasskeyRegistration is authorized by a fresh session, so it does not
// consume the shared begin budget.
func (a *app) beginPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	state, err := a.sessions.RequireFresh(r, reauthWindow)
	if err != nil {
		deny(w)
		return
	}
	options, handle, err := a.keys.BeginPasskeyRegistration(r.Context(), state.Subject, "demo")
	if err != nil {
		deny(w)
		return
	}
	a.setFlowCookie(w, handle, 300)
	w.Header().Set("Content-Type", "application/json")
	w.Write(options)
}

func (a *app) finishPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	cookies := r.CookiesNamed(a.d.flowCookie)
	if len(cookies) != 1 {
		deny(w)
		return
	}
	a.setFlowCookie(w, "", -1)
	// Recheck the session at finish. On failure the ceremony expires unused.
	state, err := a.sessions.RequireFresh(r, reauthWindow)
	if err != nil {
		deny(w)
		return
	}
	response, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
	if err != nil {
		deny(w)
		return
	}
	// An application with several accounts checks the enrollment authorization
	// as an Insert precondition in the same transaction.
	subject, err := a.keys.FinishPasskeyRegistration(r.Context(), cookies[0].Value, response)
	if err != nil || subject != state.Subject {
		deny(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// beginPasskeyLogin is open to unauthenticated clients, so it consumes the
// shared begin budget.
func (a *app) beginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if !a.allow(time.Now()) {
		http.Error(w, "Try again later.", http.StatusTooManyRequests)
		return
	}
	options, handle, err := a.keys.BeginPasskeyLogin(r.Context())
	if err != nil {
		deny(w)
		return
	}
	a.setFlowCookie(w, handle, 300)
	w.Header().Set("Content-Type", "application/json")
	w.Write(options)
}

func (a *app) finishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	cookies := r.CookiesNamed(a.d.flowCookie)
	if len(cookies) != 1 {
		deny(w)
		return
	}
	a.setFlowCookie(w, "", -1)
	response, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
	if err != nil {
		deny(w)
		return
	}
	subject, err := a.keys.FinishPasskeyLogin(r.Context(), cookies[0].Value, response)
	if err != nil {
		deny(w)
		return
	}
	// Passkey sign-in has no first-factor step. Check here that the account is
	// active (not suspended or locked) before issuing a session. The single
	// demo account is always active.
	if err := a.sessions.Issue(w, r, subject); err != nil {
		http.Error(w, "Session unavailable.", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
