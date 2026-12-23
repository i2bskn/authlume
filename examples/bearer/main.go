// Command bearer runs a single-account, loopback-only HTTPS API that returns
// the session ID as a bearer token in a JSON body and reads it from the
// Authorization header.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/i2bskn/authlume/password"
	"github.com/i2bskn/authlume/session"
)

func main() {
	cert := flag.String("cert", "", "TLS certificate PEM file")
	key := flag.String("key", "", "TLS private key PEM file")
	requireMFA := flag.Bool("require-mfa", false, "require another authentication factor for the demo account")
	idle := flag.Duration("idle", session.DefaultIdle, "session idle timeout")
	absolute := flag.Duration("absolute", session.DefaultAbsolute, "absolute session lifetime")
	flag.Parse()
	if *cert == "" || *key == "" {
		log.Fatal("supply -cert and -key for the local HTTPS server")
	}
	auth, err := demoAuthenticator(os.Getenv("AUTHLUME_PASSWORD"), *requireMFA)
	if err != nil {
		log.Fatal(err)
	}
	tokens, err := session.NewBearer(session.NewMemoryStore(), session.BearerConfig{Idle: *idle, Absolute: *absolute})
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              "127.0.0.1:8447",
		Handler:           handler(auth, tokens),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       time.Minute,
	}
	log.Printf("POST credentials for demo to https://%s/login", server.Addr)
	log.Fatal(server.ListenAndServeTLS(*cert, *key))
}

func demoAuthenticator(secret string, requireMFA bool) (*password.Authenticator, error) {
	if secret == "" {
		return nil, errors.New("set AUTHLUME_PASSWORD to the demo account password")
	}
	hash, err := password.Hash(secret)
	if err != nil {
		return nil, fmt.Errorf("initialize demo password: %w", err)
	}
	lookup := func(_ context.Context, name string) (password.Credential, error) {
		if name != "demo" {
			return password.Credential{}, password.ErrNotFound
		}
		return password.Credential{Subject: "demo", Hash: hash}, nil
	}
	if requireMFA {
		return password.New(lookup, func(context.Context, string) (password.Decision, error) {
			return password.RequireMFA, nil
		})
	}
	return password.New(lookup, nil)
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

type meResponse struct {
	Subject string `json:"subject"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write response: %v", err)
	}
}

// unauthorized asks the client for a bearer token. Bearer does not tell a
// missing token from an invalid one, so the challenge carries no error code.
func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "Sign in to continue.", http.StatusUnauthorized)
}

// The API keeps no cookie, so a browser never attaches its credential to a
// cross-site request on its own and the routes need no CSRF protection. A
// browser frontend on another origin also needs CORS headers, which this
// sample does not send.
func handler(auth *password.Authenticator, tokens *session.Bearer) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var req loginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request body.", http.StatusBadRequest)
			return
		}
		result, err := auth.Authenticate(r.Context(), req.Username, req.Password)
		if errors.Is(err, password.ErrCredentials) {
			http.Error(w, "Invalid credentials.", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "Sign-in service unavailable.", http.StatusServiceUnavailable)
			return
		}
		// This sample handles no second factor, so a login that needs one
		// does not finish here.
		if result.Decision != password.PasswordOnly {
			http.Error(w, "Another factor is required to finish signing in.", http.StatusUnauthorized)
			return
		}
		// A well-formed bearer token on this request is replaced by the new one.
		token, err := tokens.Issue(r, result.Subject)
		if errors.Is(err, session.ErrInvalid) {
			unauthorized(w)
			return
		}
		if err != nil {
			http.Error(w, "Session service unavailable.", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, loginResponse{Token: token.Value, ExpiresAt: token.Expires.UTC().Format(time.RFC3339)})
	})
	// Read does not extend the idle deadline. Call Touch only on routes that
	// represent an intentional user action.
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		state, err := tokens.Read(r)
		if errors.Is(err, session.ErrInvalid) {
			unauthorized(w)
			return
		}
		if err != nil {
			http.Error(w, "Session service unavailable.", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, meResponse{Subject: state.Subject})
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		err := tokens.Logout(r)
		if errors.Is(err, session.ErrInvalid) {
			http.Error(w, "Invalid bearer token.", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "Session service unavailable.", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}
