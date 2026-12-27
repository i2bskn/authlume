package webauthn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/i2bskn/authlume/internal/webauthntest"
)

const (
	testOrigin = "https://auth.example"
	testRPID   = "auth.example"
	present    = byte(protocol.FlagUserPresent)
	// verified is a security key with a PIN or biometric check. synced adds the
	// backup flags of a synced passkey.
	verified = present | byte(protocol.FlagUserVerified)
	synced   = verified | byte(protocol.FlagBackupEligible) | byte(protocol.FlagBackupState)
)

type storedKey struct {
	subject string
	record  Record
}

// testStore holds credentials for any number of subjects, keyed by credential ID.
type testStore struct {
	mu            sync.Mutex
	keys          map[string]storedKey
	fail          error
	loadErr       error
	ignoreVersion bool
	loads         int
	updates       int
}

func newTestStore() *testStore { return &testStore{keys: map[string]storedKey{}} }

func (s *testStore) Load(_ context.Context, subject string) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	var records []Record
	for _, k := range s.keys {
		if k.subject == subject {
			records = append(records, k.record)
		}
	}
	return records, nil
}
func (s *testStore) Insert(_ context.Context, subject string, key Credential, passkey bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	if _, ok := s.keys[string(key.ID)]; ok {
		return ErrInvalid
	}
	s.keys[string(key.ID)] = storedKey{subject, Record{key, rand.Text(), passkey}}
	return nil
}
func (s *testStore) Update(_ context.Context, subject, version string, key Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	old, ok := s.keys[string(key.ID)]
	if !ok || old.subject != subject || (!s.ignoreVersion && old.record.Version != version) {
		return ErrInvalid
	}
	s.keys[string(key.ID)] = storedKey{subject, Record{key, rand.Text(), old.record.Passkey}}
	s.updates++
	return nil
}
func (s *testStore) get(id []byte) Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys[string(id)].record
}
func (s *testStore) set(id []byte, r Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.keys[string(id)]
	k.record = r
	s.keys[string(id)] = k
}
func (s *testStore) remove(id []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, string(id))
}

// testCeremonies records created ceremonies and can alter or fail Take.
type testCeremonies struct {
	*MemoryCeremonyStore
	mu        sync.Mutex
	createErr error
	takeErr   error
	mutate    func([]byte) []byte
	records   [][]byte
	takes     int
}

func newTestCeremonies() *testCeremonies {
	return &testCeremonies{MemoryCeremonyStore: NewMemoryCeremonyStore()}
}
func (c *testCeremonies) Create(ctx context.Context, key Key, subject string, record []byte, expiresAt time.Time) error {
	c.mu.Lock()
	if c.createErr != nil {
		c.mu.Unlock()
		return c.createErr
	}
	c.records = append(c.records, bytes.Clone(record))
	c.mu.Unlock()
	return c.MemoryCeremonyStore.Create(ctx, key, subject, record, expiresAt)
}
func (c *testCeremonies) Take(ctx context.Context, key Key, now time.Time) ([]byte, error) {
	c.mu.Lock()
	c.takes++
	takeErr, mutate := c.takeErr, c.mutate
	c.mu.Unlock()
	record, err := c.MemoryCeremonyStore.Take(ctx, key, now)
	if takeErr != nil {
		return nil, takeErr
	}
	if err != nil || mutate == nil {
		return record, err
	}
	return mutate(record), nil
}
func (c *testCeremonies) last(t *testing.T) ceremonyRecord {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var rec ceremonyRecord
	if err := json.Unmarshal(c.records[len(c.records)-1], &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func setup(t *testing.T) (*Verifier, *testStore, *testCeremonies, webauthntest.Key) {
	t.Helper()
	store, ceremonies := newTestStore(), newTestCeremonies()
	v, err := New(testOrigin, "Test", store, ceremonies)
	if err != nil {
		t.Fatal(err)
	}
	return v, store, ceremonies, webauthntest.New(t)
}

func creation(t *testing.T, options json.RawMessage) protocol.CredentialCreation {
	t.Helper()
	var c protocol.CredentialCreation
	if err := json.Unmarshal(options, &c); err != nil {
		t.Fatal(err)
	}
	return c
}
func assertionOptions(t *testing.T, options json.RawMessage) protocol.CredentialAssertion {
	t.Helper()
	var a protocol.CredentialAssertion
	if err := json.Unmarshal(options, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// beginRegistration returns the challenge and handle of a new registration.
func beginRegistration(t *testing.T, v *Verifier, subject string) (string, string) {
	t.Helper()
	options, handle, err := v.BeginRegistration(t.Context(), subject, "Test account")
	if err != nil {
		t.Fatal(err)
	}
	return creation(t, options).Response.Challenge.String(), handle
}
func register(t *testing.T, v *Verifier, k webauthntest.Key, subject string) error {
	t.Helper()
	challenge, handle := beginRegistration(t, v, subject)
	got, err := v.FinishRegistration(t.Context(), handle, k.Registration(t, challenge, testOrigin, testRPID, present))
	if err == nil && got != subject {
		t.Fatalf("registered %q for %q", got, subject)
	}
	if err != nil && got != "" {
		t.Fatalf("returned subject %q with %v", got, err)
	}
	return err
}

// start returns the challenge and handle of a new verification.
func start(t *testing.T, v *Verifier, subject string) (string, string) {
	t.Helper()
	options, handle, err := v.BeginVerification(t.Context(), subject)
	if err != nil {
		t.Fatal(err)
	}
	if len(assertionOptions(t, options).Response.AllowedCredentials) == 0 {
		t.Fatal("expected allowed keys")
	}
	return assertionOptions(t, options).Response.Challenge.String(), handle
}
func validAssertion(challenge, subject string, count uint32) webauthntest.Assertion {
	return webauthntest.Assertion{
		Client: protocol.CollectedClientData{Type: protocol.AssertCeremony, Origin: testOrigin, Challenge: challenge},
		RPID:   testRPID, UserHandle: subject, Flags: present, Count: count,
	}
}

// wantFailure checks that a failed finish returns no subject.
func wantFailure(t *testing.T, subject string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	if subject != "" {
		t.Fatalf("returned subject %q on failure", subject)
	}
}

func TestRegisterAndVerify(t *testing.T) {
	v, store, _, k := setup(t)
	if _, _, err := v.BeginVerification(t.Context(), "alice"); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty allow list accepted")
	}
	if err := register(t, v, k, "alice"); err != nil {
		t.Fatal(err)
	}
	options, _, err := v.BeginRegistration(t.Context(), "alice", "Alice")
	if err != nil || len(creation(t, options).Response.CredentialExcludeList) != 1 {
		t.Fatal("missing exclusion list", err)
	}
	selection := creation(t, options).Response.AuthenticatorSelection
	if selection.AuthenticatorAttachment != "" || selection.ResidentKey != protocol.ResidentKeyRequirementPreferred || selection.UserVerification != protocol.VerificationPreferred {
		t.Fatalf("expected both platform passkeys and roaming presence-only keys: %+v", selection)
	}
	if err := register(t, v, k, "bob"); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate ID accepted across users", err)
	}
	if _, _, err := v.BeginVerification(t.Context(), "bob"); err == nil {
		t.Fatal("wrong account permitted")
	}
	for _, count := range []uint32{0, 0, 1} {
		challenge, handle := start(t, v, "alice")
		subject, err := v.FinishVerification(t.Context(), handle, k.Sign(t, validAssertion(challenge, "alice", count)))
		if err != nil || subject != "alice" {
			t.Fatal(subject, err)
		}
	}
	if store.get(k.ID).Credential.Authenticator.SignCount != 1 {
		t.Fatal("counter not persisted")
	}
	for _, count := range []uint32{1, 0} {
		challenge, handle := start(t, v, "alice")
		subject, err := v.FinishVerification(t.Context(), handle, k.Sign(t, validAssertion(challenge, "alice", count)))
		wantFailure(t, subject, err, ErrCloned)
		if !errors.Is(err, ErrInvalid) {
			t.Fatal("ErrCloned must wrap ErrInvalid")
		}
	}
}

func TestSubjects(t *testing.T) {
	v, _, _, alice := setup(t)
	bob := webauthntest.New(t)
	if err := register(t, v, alice, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := register(t, v, bob, "bob"); err != nil {
		t.Fatal(err)
	}
	ac, ah := start(t, v, "alice")
	bc, bh := start(t, v, "bob")
	if subject, err := v.FinishVerification(t.Context(), bh, bob.Sign(t, validAssertion(bc, "bob", 1))); err != nil || subject != "bob" {
		t.Fatal(subject, err)
	}
	if subject, err := v.FinishVerification(t.Context(), ah, alice.Sign(t, validAssertion(ac, "alice", 1))); err != nil || subject != "alice" {
		t.Fatal(subject, err)
	}
}

func TestAssertionRejection(t *testing.T) {
	v, _, _, key := setup(t)
	if err := register(t, v, key, "alice"); err != nil {
		t.Fatal(err)
	}
	other := webauthntest.New(t)
	for name, change := range map[string]func(*webauthntest.Assertion, *webauthntest.Key){
		"origin path":        func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Origin = testOrigin + "/path" },
		"origin":             func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Origin = "https://other.example" },
		"cross-origin":       func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.CrossOrigin = true },
		"challenge":          func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Challenge = "wrong" },
		"type":               func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Type = protocol.CreateCeremony },
		"rp":                 func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.RPID = "other.example" },
		"presence":           func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Flags = 0 },
		"backup eligibility": func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Flags |= byte(protocol.FlagBackupEligible) },
		"user handle":        func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.UserHandle = "bob" },
		"signature":          func(_ *webauthntest.Assertion, k *webauthntest.Key) { k.Private = other.Private },
		"unknown credential": func(_ *webauthntest.Assertion, k *webauthntest.Key) { *k = other },
		"id and rawId": func(_ *webauthntest.Assertion, k *webauthntest.Key) {
			k.ResponseID = "Zm9v"
		},
		"empty response": nil,
	} {
		t.Run(name, func(t *testing.T) {
			challenge, handle := start(t, v, "alice")
			response := []byte("{}")
			if change != nil {
				a, k := validAssertion(challenge, "alice", 1), key
				change(&a, &k)
				response = k.Sign(t, a)
			}
			subject, err := v.FinishVerification(t.Context(), handle, response)
			wantFailure(t, subject, err, ErrInvalid)
			subject, err = v.FinishVerification(t.Context(), handle, key.Sign(t, validAssertion(challenge, "alice", 1)))
			wantFailure(t, subject, err, ErrInvalid)
		})
	}
}

func TestCeremonyBinding(t *testing.T) {
	v, store, ceremonies, key := setup(t)
	// Another RP shares the ceremony store and resolves the same handles to different keys.
	otherRP, err := New("https://other.example", "Other", store, ceremonies)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"purpose", "rp", "handle", "response", "origin", "challenge", "rp hash", "presence", "backup state", "id and rawId"} {
		t.Run(name, func(t *testing.T) {
			challenge, handle := beginRegistration(t, v, "alice")
			response := key.Registration(t, challenge, testOrigin, testRPID, present)
			var subject string
			switch name {
			case "purpose":
				subject, err = v.FinishVerification(t.Context(), handle, response)
			case "rp":
				subject, err = otherRP.FinishRegistration(t.Context(), handle, response)
				wantFailure(t, subject, err, ErrInvalid)
				// The other RP cannot consume this RP's ceremony. Discard it here.
				subject, err = v.FinishRegistration(t.Context(), handle, []byte("{}"))
			case "handle":
				before := ceremonies.takes
				for _, bad := range []string{"", "short", handle + "A", strings.Repeat("!", 43)} {
					subject, err = v.FinishRegistration(t.Context(), bad, response)
					wantFailure(t, subject, err, ErrInvalid)
				}
				if ceremonies.takes != before {
					t.Fatal("malformed handle reached the store")
				}
				subject, err = v.FinishRegistration(t.Context(), handle, []byte("{}"))
			case "response":
				subject, err = v.FinishRegistration(t.Context(), handle, []byte("{}"))
			case "origin":
				subject, err = v.FinishRegistration(t.Context(), handle, key.Registration(t, challenge, testOrigin+"/path", testRPID, present))
			case "challenge":
				subject, err = v.FinishRegistration(t.Context(), handle, key.Registration(t, "wrong", testOrigin, testRPID, present))
			case "rp hash":
				subject, err = v.FinishRegistration(t.Context(), handle, key.Registration(t, challenge, testOrigin, "other.example", present))
			case "presence":
				subject, err = v.FinishRegistration(t.Context(), handle, key.Registration(t, challenge, testOrigin, testRPID, 0))
			case "backup state":
				subject, err = v.FinishRegistration(t.Context(), handle, key.Registration(t, challenge, testOrigin, testRPID, present|byte(protocol.FlagBackupState)))
			case "id and rawId":
				k := key
				k.ResponseID, k.ResponseRawID = "Zm9v", []byte("foo")
				subject, err = v.FinishRegistration(t.Context(), handle, k.Registration(t, challenge, testOrigin, testRPID, present))
			}
			wantFailure(t, subject, err, ErrInvalid)
			subject, err = v.FinishRegistration(t.Context(), handle, response)
			wantFailure(t, subject, err, ErrInvalid)
		})
	}
	if len(store.keys) != 0 {
		t.Fatal("rejected registration stored a key")
	}
}

// edit rewrites the stored ceremony as Take returns it.
func edit(t *testing.T, change func(*ceremonyRecord)) func([]byte) []byte {
	return func(b []byte) []byte {
		var rec ceremonyRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Error(err)
		}
		change(&rec)
		out, err := json.Marshal(rec)
		if err != nil {
			t.Error(err)
		}
		return out
	}
}

func TestCeremonyRecord(t *testing.T) {
	v, _, ceremonies, key := setup(t)
	if err := register(t, v, key, "alice"); err != nil {
		t.Fatal(err)
	}
	offline := errors.New("ceremony store offline")
	for name, tc := range map[string]struct {
		mutate       func([]byte) []byte
		takeErr      error
		registration bool
		// blank signs the response for an empty challenge.
		blank bool
		want  error
	}{
		"json":            {mutate: func([]byte) []byte { return []byte("{") }, want: ErrRecord},
		"format":          {mutate: edit(t, func(r *ceremonyRecord) { r.Format = 2 }), want: ErrRecord},
		"take error":      {takeErr: offline, want: offline},
		"empty subject":   {mutate: edit(t, func(r *ceremonyRecord) { r.Subject, r.Session.UserID = "", nil }), registration: true, want: ErrInvalid},
		"long subject":    {mutate: edit(t, func(r *ceremonyRecord) { r.Subject = strings.Repeat("x", 65); r.Session.UserID = []byte(r.Subject) }), registration: true, want: ErrInvalid},
		"purpose":         {mutate: edit(t, func(r *ceremonyRecord) { r.Purpose = registration }), want: ErrInvalid},
		"user ID":         {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserID = []byte("bob") }), want: ErrInvalid},
		"no user ID":      {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserID = nil }), want: ErrInvalid},
		"no user ID reg":  {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserID = nil }), registration: true, want: ErrInvalid},
		"RP ID":           {mutate: edit(t, func(r *ceremonyRecord) { r.Session.RelyingPartyID = "other.example" }), want: ErrInvalid},
		"empty challenge": {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Challenge = "" }), blank: true, want: ErrInvalid},
		"empty allow":     {mutate: edit(t, func(r *ceremonyRecord) { r.Session.AllowedCredentialIDs = nil }), want: ErrInvalid},
		"expired":         {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Expires = time.Now().Add(-time.Second) }), want: ErrInvalid},
		"no expiry":       {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Expires = time.Time{} }), want: ErrInvalid},
		"mediation":       {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Mediation = protocol.MediationOptional }), want: ErrInvalid},
		"verification":    {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserVerification = protocol.VerificationDiscouraged }), want: ErrInvalid},
		"extensions":      {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Extensions.Extra = map[string]any{"x": true} }), want: ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			ceremonies.mutate, ceremonies.takeErr = tc.mutate, tc.takeErr
			defer func() { ceremonies.mutate, ceremonies.takeErr = nil, nil }()
			var subject string
			var err error
			if tc.registration {
				challenge, handle := beginRegistration(t, v, "carol")
				if tc.blank {
					challenge = ""
				}
				subject, err = v.FinishRegistration(t.Context(), handle, webauthntest.New(t).Registration(t, challenge, testOrigin, testRPID, present))
			} else {
				challenge, handle := start(t, v, "alice")
				if tc.blank {
					challenge = ""
				}
				subject, err = v.FinishVerification(t.Context(), handle, key.Sign(t, validAssertion(challenge, "alice", 1)))
			}
			wantFailure(t, subject, err, tc.want)
			if tc.want != ErrInvalid && errors.Is(err, ErrInvalid) {
				t.Fatal("backend or record failure reported as ErrInvalid", err)
			}
		})
	}
}

func TestSessionEncoding(t *testing.T) {
	v, _, ceremonies, key := setup(t)
	if err := register(t, v, key, "alice"); err != nil {
		t.Fatal(err)
	}
	beginRegistration(t, v, "alice")
	reg := ceremonies.last(t)
	start(t, v, "alice")
	login := ceremonies.last(t)
	for _, rec := range []ceremonyRecord{reg, login} {
		first, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		var again ceremonyRecord
		if err := json.Unmarshal(first, &again); err != nil {
			t.Fatal(err)
		}
		second, err := json.Marshal(again)
		if err != nil || !bytes.Equal(first, second) {
			t.Fatalf("session does not round-trip: %s\n%s", first, second)
		}
		s := rec.Session
		if s.Challenge == "" || s.RelyingPartyID != testRPID || string(s.UserID) != "alice" || s.Expires.IsZero() || s.UserVerification == "" {
			t.Fatalf("incomplete session: %+v", s)
		}
	}
	if reg.Purpose != registration || len(reg.Session.CredParams) == 0 {
		t.Fatalf("incomplete registration session: %+v", reg)
	}
	if login.Purpose != verification || len(login.Session.AllowedCredentialIDs) != 1 {
		t.Fatalf("incomplete verification session: %+v", login)
	}
}

func TestSharedStores(t *testing.T) {
	v, store, ceremonies, key := setup(t)
	other, err := New(testOrigin, "Test", store, ceremonies)
	if err != nil {
		t.Fatal(err)
	}
	challenge, handle := beginRegistration(t, v, "alice")
	if subject, err := other.FinishRegistration(t.Context(), handle, key.Registration(t, challenge, testOrigin, testRPID, present)); err != nil || subject != "alice" {
		t.Fatal(subject, err)
	}
	challenge, handle = start(t, other, "alice")
	if subject, err := v.FinishVerification(t.Context(), handle, key.Sign(t, validAssertion(challenge, "alice", 1))); err != nil || subject != "alice" {
		t.Fatal(subject, err)
	}
}

func TestRevoke(t *testing.T) {
	v, _, ceremonies, alice := setup(t)
	bob := webauthntest.New(t)
	for subject, k := range map[string]webauthntest.Key{"alice": alice, "bob": bob} {
		if err := register(t, v, k, subject); err != nil {
			t.Fatal(err)
		}
	}
	ac, ah := start(t, v, "alice")
	bc, bh := start(t, v, "bob")
	if err := ceremonies.Revoke(t.Context(), "alice"); err != nil {
		t.Fatal(err)
	}
	subject, err := v.FinishVerification(t.Context(), ah, alice.Sign(t, validAssertion(ac, "alice", 1)))
	wantFailure(t, subject, err, ErrInvalid)
	if subject, err := v.FinishVerification(t.Context(), bh, bob.Sign(t, validAssertion(bc, "bob", 1))); err != nil || subject != "bob" {
		t.Fatal(subject, err)
	}
}

func TestConcurrentCompletion(t *testing.T) {
	v, store, _, k := setup(t)
	if err := register(t, v, k, "alice"); err != nil {
		t.Fatal(err)
	}
	// Without the ceremony store, nothing else rejects the second completion.
	store.ignoreVersion = true
	challenge, handle := start(t, v, "alice")
	response := k.Sign(t, validAssertion(challenge, "alice", 0))
	ready := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-ready
			_, err := v.FinishVerification(context.Background(), handle, response)
			results <- err
		}()
	}
	close(ready)
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("want exactly one success: %v, %v", first, second)
	}
	if store.updates != 1 {
		t.Fatalf("got %d updates", store.updates)
	}
}

func TestCredentialWrites(t *testing.T) {
	v, store, _, k := setup(t)
	offline := errors.New("storage offline")
	store.fail = offline
	if err := register(t, v, k, "alice"); !errors.Is(err, offline) || errors.Is(err, ErrInvalid) {
		t.Fatal("insert failure", err)
	}
	store.fail = nil
	if err := register(t, v, k, "alice"); err != nil {
		t.Fatal(err)
	}
	t.Run("propagates the store's insert rejection", func(t *testing.T) {
		store.fail = ErrInvalid
		defer func() { store.fail = nil }()
		if err := register(t, v, webauthntest.New(t), "alice"); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("reloads credentials", func(t *testing.T) {
		challenge, handle := start(t, v, "alice")
		// Another login rotates the version after this ceremony began.
		r := store.get(k.ID)
		r.Version = rand.Text()
		store.set(k.ID, r)
		subject, err := v.FinishVerification(t.Context(), handle, k.Sign(t, validAssertion(challenge, "alice", 1)))
		if err != nil || subject != "alice" {
			t.Fatal(subject, err)
		}
	})
	for _, failure := range []string{"revocation", "update error", "update rejection"} {
		t.Run(failure, func(t *testing.T) {
			saved := store.keys[string(k.ID)]
			old := saved.record
			defer func() { store.keys[string(k.ID)] = saved; store.fail = nil }()
			challenge, handle := start(t, v, "alice")
			want := ErrInvalid
			switch failure {
			case "revocation":
				store.remove(k.ID)
			case "update error":
				store.fail = offline
				want = offline
			case "update rejection":
				store.fail = ErrInvalid
			}
			subject, err := v.FinishVerification(t.Context(), handle, k.Sign(t, validAssertion(challenge, "alice", old.Credential.Authenticator.SignCount+1)))
			wantFailure(t, subject, err, want)
		})
	}
}

// fixedStore returns fixed records or a load error.
type fixedStore struct {
	records []Record
	err     error
}

func (s fixedStore) Load(context.Context, string) ([]Record, error)       { return s.records, s.err }
func (fixedStore) Insert(context.Context, string, Credential, bool) error { return ErrInvalid }
func (fixedStore) Update(context.Context, string, string, Credential) error {
	return ErrInvalid
}

func TestLoad(t *testing.T) {
	valid := func(id string) Record {
		return Record{Credential: Credential{ID: []byte(id), PublicKey: []byte("key")}, Version: "1"}
	}
	for name, records := range map[string][]Record{
		"empty ID":       {{Credential: Credential{PublicKey: []byte("key")}, Version: "1"}},
		"empty version":  {{Credential: Credential{ID: []byte("a"), PublicKey: []byte("key")}}},
		"duplicate ID":   {valid("a"), valid("a")},
		"empty key":      {{Credential: Credential{ID: []byte("a")}, Version: "1"}},
		"one bad record": {valid("a"), {Credential: Credential{ID: []byte("b")}, Version: "1"}},
	} {
		t.Run(name, func(t *testing.T) {
			v, err := New(testOrigin, "Test", fixedStore{records: records}, NewMemoryCeremonyStore())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := v.BeginVerification(t.Context(), "alice"); !errors.Is(err, ErrRecord) || errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
			if _, _, err := v.BeginRegistration(t.Context(), "alice", "Alice"); !errors.Is(err, ErrRecord) {
				t.Fatal(err)
			}
		})
	}
	offline := errors.New("storage offline")
	v, err := New(testOrigin, "Test", fixedStore{err: offline}, NewMemoryCeremonyStore())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.BeginVerification(t.Context(), "alice"); !errors.Is(err, offline) || errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestBeginStoreFailure(t *testing.T) {
	v, _, ceremonies, k := setup(t)
	if err := register(t, v, k, "alice"); err != nil {
		t.Fatal(err)
	}
	offline := errors.New("ceremony store offline")
	ceremonies.createErr = offline
	options, handle, err := v.BeginRegistration(t.Context(), "alice", "Alice")
	if !errors.Is(err, offline) || options != nil || handle != "" {
		t.Fatal("registration", err)
	}
	options, handle, err = v.BeginVerification(t.Context(), "alice")
	if !errors.Is(err, offline) || options != nil || handle != "" {
		t.Fatal("verification", err)
	}
}

func TestConfigurationAndSubject(t *testing.T) {
	v, s, c, _ := setup(t)
	for _, origin := range []string{"", "http://auth.example", "https://", "https://user@auth.example", "https://auth.example/path", "https://auth.example?x=1", "https://auth.example#here"} {
		if _, err := New(origin, "Test", s, c); err == nil {
			t.Errorf("accepted origin %q", origin)
		}
	}
	if _, err := New(testOrigin, "Test", nil, c); err == nil {
		t.Error("accepted nil credential store")
	}
	if _, err := New(testOrigin, "Test", s, nil); err == nil {
		t.Error("accepted nil ceremony store")
	}
	if _, err := New(testOrigin, "", s, c); err == nil {
		t.Error("accepted empty display name")
	}
	canonical, err := New("https://AUTH.EXAMPLE:443", "Test", s, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := register(t, canonical, webauthntest.New(t), "alice"); err != nil {
		t.Fatal("canonical origin", err)
	}
	const portOrigin = "https://auth.example:8443"
	port, err := New(portOrigin, "Test", s, c)
	if err != nil {
		t.Fatal(err)
	}
	challenge, handle := beginRegistration(t, port, "bob")
	if subject, err := port.FinishRegistration(t.Context(), handle, webauthntest.New(t).Registration(t, challenge, portOrigin, testRPID, present)); err != nil || subject != "bob" {
		t.Fatal("nondefault port", subject, err)
	}
	for _, subject := range []string{"", strings.Repeat("x", 65)} {
		if _, _, err := v.BeginRegistration(t.Context(), subject, "User"); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted invalid subject")
		}
		if _, _, err := v.BeginVerification(t.Context(), subject); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted invalid subject")
		}
	}
	if _, _, err := v.BeginRegistration(t.Context(), "alice", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted empty name")
	}
}

// beginPasskeyRegistration returns the challenge and handle of a new passkey registration.
func beginPasskeyRegistration(t *testing.T, v *Verifier, subject string) (string, string) {
	t.Helper()
	options, handle, err := v.BeginPasskeyRegistration(t.Context(), subject, "Test account")
	if err != nil {
		t.Fatal(err)
	}
	return creation(t, options).Response.Challenge.String(), handle
}
func registerPasskey(t *testing.T, v *Verifier, k webauthntest.Key, subject string, flags byte) error {
	t.Helper()
	challenge, handle := beginPasskeyRegistration(t, v, subject)
	got, err := v.FinishPasskeyRegistration(t.Context(), handle, k.Registration(t, challenge, testOrigin, testRPID, flags))
	if err == nil && got != subject {
		t.Fatalf("registered %q for %q", got, subject)
	}
	if err != nil && got != "" {
		t.Fatalf("returned subject %q with %v", got, err)
	}
	return err
}

// startPasskey returns the challenge and handle of a new passkey login.
func startPasskey(t *testing.T, v *Verifier) (string, string) {
	t.Helper()
	options, handle, err := v.BeginPasskeyLogin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a := assertionOptions(t, options)
	if len(a.Response.AllowedCredentials) != 0 || a.Response.UserVerification != protocol.VerificationRequired || a.Mediation != "" {
		t.Fatalf("expected a discoverable login with user verification: %s", options)
	}
	return a.Response.Challenge.String(), handle
}
func passkeyAssertion(challenge, subject string, flags byte, count uint32) webauthntest.Assertion {
	a := validAssertion(challenge, subject, count)
	a.Flags = flags
	return a
}

func TestPasskeyRegisterAndLogin(t *testing.T) {
	for name, flags := range map[string]byte{"security key": verified, "synced passkey": synced} {
		t.Run(name, func(t *testing.T) {
			v, store, ceremonies, k := setup(t)
			second := webauthntest.New(t)
			if err := register(t, v, second, "alice"); err != nil {
				t.Fatal(err)
			}
			options, _, err := v.BeginPasskeyRegistration(t.Context(), "alice", "Alice")
			if err != nil {
				t.Fatal(err)
			}
			c := creation(t, options).Response
			selection := c.AuthenticatorSelection
			if selection.AuthenticatorAttachment != "" || selection.ResidentKey != protocol.ResidentKeyRequirementRequired ||
				selection.RequireResidentKey == nil || !*selection.RequireResidentKey || selection.UserVerification != protocol.VerificationRequired {
				t.Fatalf("expected a discoverable, user-verifying key on any authenticator: %+v", selection)
			}
			if len(c.CredentialExcludeList) != 1 || !bytes.Equal(c.CredentialExcludeList[0].CredentialID, second.ID) {
				t.Fatal("missing exclusion list")
			}
			if rec := ceremonies.last(t); rec.Purpose != passkeyRegistration || rec.Subject != "alice" || rec.Session.UserVerification != protocol.VerificationRequired {
				t.Fatalf("unexpected registration ceremony: %+v", rec)
			}
			if err := registerPasskey(t, v, k, "alice", flags); err != nil {
				t.Fatal(err)
			}
			if !store.get(k.ID).Passkey || store.get(second.ID).Passkey {
				t.Fatal("passkey marker not stored at insert")
			}
			if options, _, err = v.BeginPasskeyRegistration(t.Context(), "alice", "Alice"); err != nil || len(creation(t, options).Response.CredentialExcludeList) != 2 {
				t.Fatal("exclusions must list every credential", err)
			}
			challenge, handle := startPasskey(t, v)
			if rec := ceremonies.last(t); rec.Purpose != passkeyLogin || rec.Subject != "" || len(rec.Session.UserID) != 0 || len(rec.Session.AllowedCredentialIDs) != 0 {
				t.Fatalf("unexpected login ceremony: %+v", rec)
			}
			subject, err := v.FinishPasskeyLogin(t.Context(), handle, k.Sign(t, passkeyAssertion(challenge, "alice", flags, 1)))
			if err != nil || subject != "alice" {
				t.Fatal(subject, err)
			}
			if r := store.get(k.ID); store.updates != 1 || !r.Passkey || r.Credential.Authenticator.SignCount != 1 {
				t.Fatalf("got %d updates, record %+v", store.updates, r)
			}
			// The passkey still serves as a second factor, with or without user verification.
			challenge, handle = start(t, v, "alice")
			second2 := passkeyAssertion(challenge, "alice", flags&^byte(protocol.FlagUserVerified), 2)
			if subject, err := v.FinishVerification(t.Context(), handle, k.Sign(t, second2)); err != nil || subject != "alice" {
				t.Fatal(subject, err)
			}
			if !store.get(k.ID).Passkey {
				t.Fatal("update dropped the passkey marker")
			}
			challenge, handle = startPasskey(t, v)
			subject, err = v.FinishPasskeyLogin(t.Context(), handle, k.Sign(t, passkeyAssertion(challenge, "alice", flags, 2)))
			wantFailure(t, subject, err, ErrCloned)
			if !errors.Is(err, ErrInvalid) {
				t.Fatal("ErrCloned must wrap ErrInvalid")
			}
		})
	}
}

func TestPasskeyNoPromotion(t *testing.T) {
	v, store, _, second := setup(t)
	passkey, lone := webauthntest.New(t), webauthntest.New(t)
	if err := register(t, v, second, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := registerPasskey(t, v, passkey, "alice", verified); err != nil {
		t.Fatal(err)
	}
	if err := register(t, v, lone, "bob"); err != nil {
		t.Fatal(err)
	}
	// A second-factor key never signs in alone, even when it is discoverable
	// and the user is verified.
	for subject, k := range map[string]webauthntest.Key{"alice": second, "bob": lone} {
		challenge, handle := startPasskey(t, v)
		got, err := v.FinishPasskeyLogin(t.Context(), handle, k.Sign(t, passkeyAssertion(challenge, subject, verified, 1)))
		wantFailure(t, got, err, ErrInvalid)
	}
	if store.updates != 0 || store.get(second.ID).Passkey {
		t.Fatal("rejected login changed a credential")
	}
	challenge, handle := startPasskey(t, v)
	if subject, err := v.FinishPasskeyLogin(t.Context(), handle, passkey.Sign(t, passkeyAssertion(challenge, "alice", verified, 1))); err != nil || subject != "alice" {
		t.Fatal(subject, err)
	}
}

func TestPasskeyLoginRejection(t *testing.T) {
	v, store, _, key := setup(t)
	if err := registerPasskey(t, v, key, "alice", verified); err != nil {
		t.Fatal(err)
	}
	bob, other := webauthntest.New(t), webauthntest.New(t)
	if err := registerPasskey(t, v, bob, "bob", verified); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(*webauthntest.Assertion, *webauthntest.Key)
		// noLoad means the user handle must be rejected before the store sees it.
		noLoad bool
	}{
		"origin path":        {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Origin = testOrigin + "/path" }},
		"origin":             {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Origin = "https://other.example" }},
		"challenge":          {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Challenge = "wrong" }},
		"type":               {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Client.Type = protocol.CreateCeremony }},
		"rp":                 {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.RPID = "other.example" }},
		"presence":           {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Flags = 0 }},
		"user verification":  {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Flags = present }},
		"backup eligibility": {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.Flags |= byte(protocol.FlagBackupEligible) }},
		"signature":          {change: func(_ *webauthntest.Assertion, k *webauthntest.Key) { k.Private = other.Private }},
		"unknown credential": {change: func(_ *webauthntest.Assertion, k *webauthntest.Key) { *k = other }},
		"id and rawId":       {change: func(_ *webauthntest.Assertion, k *webauthntest.Key) { k.ResponseID = "Zm9v" }},
		"empty user handle":  {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.UserHandle = "" }, noLoad: true},
		"long user handle": {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) {
			a.UserHandle = strings.Repeat("x", 65)
		}, noLoad: true},
		"user handle encoding": {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.UserHandle = "alice\xff" }, noLoad: true},
		"unknown subject":      {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.UserHandle = "nobody" }},
		"another subject":      {change: func(a *webauthntest.Assertion, _ *webauthntest.Key) { a.UserHandle = "bob" }},
		"another subject's key": {change: func(_ *webauthntest.Assertion, k *webauthntest.Key) {
			*k = bob
		}},
		"empty response": {},
	} {
		t.Run(name, func(t *testing.T) {
			challenge, handle := startPasskey(t, v)
			response := []byte("{}")
			if tc.change != nil {
				a, k := passkeyAssertion(challenge, "alice", verified, 1), key
				tc.change(&a, &k)
				response = k.Sign(t, a)
			}
			loads := store.loads
			subject, err := v.FinishPasskeyLogin(t.Context(), handle, response)
			wantFailure(t, subject, err, ErrInvalid)
			if tc.noLoad && store.loads != loads {
				t.Fatal("invalid user handle reached the store")
			}
			subject, err = v.FinishPasskeyLogin(t.Context(), handle, key.Sign(t, passkeyAssertion(challenge, "alice", verified, 1)))
			wantFailure(t, subject, err, ErrInvalid)
		})
	}
	if store.updates != 0 {
		t.Fatal("rejected login updated a credential")
	}
}

func TestPasskeyRegistrationRejection(t *testing.T) {
	v, store, _, key := setup(t)
	for _, subject := range []string{"", strings.Repeat("x", 65), "alice\xff"} {
		if _, _, err := v.BeginPasskeyRegistration(t.Context(), subject, "User"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid subject %q", subject)
		}
	}
	if _, _, err := v.BeginPasskeyRegistration(t.Context(), "alice", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted empty name")
	}
	if store.loads != 0 {
		t.Fatalf("got %d loads: an invalid subject or name must not reach the store", store.loads)
	}
	for name, response := range map[string]func(challenge string) []byte{
		"user verification": func(c string) []byte { return key.Registration(t, c, testOrigin, testRPID, present) },
		"presence": func(c string) []byte {
			return key.Registration(t, c, testOrigin, testRPID, byte(protocol.FlagUserVerified))
		},
		"backup state": func(c string) []byte {
			return key.Registration(t, c, testOrigin, testRPID, verified|byte(protocol.FlagBackupState))
		},
		"origin":    func(c string) []byte { return key.Registration(t, c, testOrigin+"/path", testRPID, verified) },
		"challenge": func(string) []byte { return key.Registration(t, "wrong", testOrigin, testRPID, verified) },
		"rp hash":   func(c string) []byte { return key.Registration(t, c, testOrigin, "other.example", verified) },
		"id and rawId": func(c string) []byte {
			k := key
			k.ResponseID, k.ResponseRawID = "Zm9v", []byte("foo")
			return k.Registration(t, c, testOrigin, testRPID, verified)
		},
		"response": func(string) []byte { return []byte("{}") },
	} {
		t.Run(name, func(t *testing.T) {
			challenge, handle := beginPasskeyRegistration(t, v, "alice")
			subject, err := v.FinishPasskeyRegistration(t.Context(), handle, response(challenge))
			wantFailure(t, subject, err, ErrInvalid)
			subject, err = v.FinishPasskeyRegistration(t.Context(), handle, key.Registration(t, challenge, testOrigin, testRPID, verified))
			wantFailure(t, subject, err, ErrInvalid)
		})
	}
	if len(store.keys) != 0 {
		t.Fatal("rejected registration stored a key")
	}
}

// Each ceremony completes only through the Finish method of its own purpose.
// A mismatched Finish consumes it.
func TestPasskeyPurposeMixups(t *testing.T) {
	v, store, _, second := setup(t)
	passkey := webauthntest.New(t)
	if err := register(t, v, second, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := registerPasskey(t, v, passkey, "alice", verified); err != nil {
		t.Fatal(err)
	}
	t.Run("verification as passkey login", func(t *testing.T) {
		challenge, handle := start(t, v, "alice")
		response := passkey.Sign(t, passkeyAssertion(challenge, "alice", verified, 1))
		subject, err := v.FinishPasskeyLogin(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
		subject, err = v.FinishVerification(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
	})
	t.Run("passkey login as verification", func(t *testing.T) {
		challenge, handle := startPasskey(t, v)
		response := passkey.Sign(t, passkeyAssertion(challenge, "alice", verified, 1))
		subject, err := v.FinishVerification(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
		subject, err = v.FinishPasskeyLogin(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
	})
	t.Run("registration as passkey registration", func(t *testing.T) {
		challenge, handle := beginRegistration(t, v, "alice")
		response := webauthntest.New(t).Registration(t, challenge, testOrigin, testRPID, verified)
		subject, err := v.FinishPasskeyRegistration(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
		subject, err = v.FinishRegistration(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
	})
	t.Run("passkey registration as registration", func(t *testing.T) {
		challenge, handle := beginPasskeyRegistration(t, v, "alice")
		response := webauthntest.New(t).Registration(t, challenge, testOrigin, testRPID, verified)
		subject, err := v.FinishRegistration(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
		subject, err = v.FinishPasskeyRegistration(t.Context(), handle, response)
		wantFailure(t, subject, err, ErrInvalid)
	})
	if len(store.keys) != 2 || store.updates != 0 {
		t.Fatal("mismatched ceremony changed the credentials")
	}
}

func TestPasskeyCeremonyRecord(t *testing.T) {
	v, store, ceremonies, key := setup(t)
	if err := registerPasskey(t, v, key, "alice", verified); err != nil {
		t.Fatal(err)
	}
	offline := errors.New("ceremony store offline")
	for name, tc := range map[string]struct {
		mutate       func([]byte) []byte
		takeErr      error
		registration bool
		want         error
	}{
		"json":       {mutate: func([]byte) []byte { return []byte("{") }, want: ErrRecord},
		"format":     {mutate: edit(t, func(r *ceremonyRecord) { r.Format = 2 }), want: ErrRecord},
		"take error": {takeErr: offline, want: offline},
		"purpose":    {mutate: edit(t, func(r *ceremonyRecord) { r.Purpose = passkeyRegistration }), want: ErrInvalid},
		"subject":    {mutate: edit(t, func(r *ceremonyRecord) { r.Subject = "alice" }), want: ErrInvalid},
		"user ID":    {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserID = []byte("alice") }), want: ErrInvalid},
		"subject and user ID": {mutate: edit(t, func(r *ceremonyRecord) {
			r.Subject, r.Session.UserID = "alice", []byte("alice")
		}), want: ErrInvalid},
		"allowed credentials": {mutate: edit(t, func(r *ceremonyRecord) { r.Session.AllowedCredentialIDs = [][]byte{key.ID} }), want: ErrInvalid},
		"verification":        {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserVerification = protocol.VerificationPreferred }), want: ErrInvalid},
		"RP ID":               {mutate: edit(t, func(r *ceremonyRecord) { r.Session.RelyingPartyID = "other.example" }), want: ErrInvalid},
		"expired":             {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Expires = time.Now().Add(-time.Second) }), want: ErrInvalid},
		"mediation":           {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Mediation = protocol.MediationOptional }), want: ErrInvalid},
		"extensions":          {mutate: edit(t, func(r *ceremonyRecord) { r.Session.Extensions.Extra = map[string]any{"x": true} }), want: ErrInvalid},
		"verification reg":    {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserVerification = protocol.VerificationPreferred }), registration: true, want: ErrInvalid},
		"purpose reg":         {mutate: edit(t, func(r *ceremonyRecord) { r.Purpose = registration }), registration: true, want: ErrInvalid},
		"empty subject reg":   {mutate: edit(t, func(r *ceremonyRecord) { r.Subject, r.Session.UserID = "", nil }), registration: true, want: ErrInvalid},
		"user ID reg":         {mutate: edit(t, func(r *ceremonyRecord) { r.Session.UserID = []byte("bob") }), registration: true, want: ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			ceremonies.mutate, ceremonies.takeErr = tc.mutate, tc.takeErr
			defer func() { ceremonies.mutate, ceremonies.takeErr = nil, nil }()
			var subject string
			var err error
			if tc.registration {
				challenge, handle := beginPasskeyRegistration(t, v, "carol")
				subject, err = v.FinishPasskeyRegistration(t.Context(), handle, webauthntest.New(t).Registration(t, challenge, testOrigin, testRPID, verified))
			} else {
				challenge, handle := startPasskey(t, v)
				subject, err = v.FinishPasskeyLogin(t.Context(), handle, key.Sign(t, passkeyAssertion(challenge, "alice", verified, 1)))
			}
			wantFailure(t, subject, err, tc.want)
			if tc.want != ErrInvalid && errors.Is(err, ErrInvalid) {
				t.Fatal("backend or record failure reported as ErrInvalid", err)
			}
		})
	}
	if len(store.keys) != 1 || store.updates != 0 {
		t.Fatal("altered ceremony changed the credentials")
	}
}

func TestPasskeyStoreFailures(t *testing.T) {
	v, store, ceremonies, k := setup(t)
	offline := errors.New("storage offline")
	store.fail = offline
	if err := registerPasskey(t, v, k, "alice", verified); !errors.Is(err, offline) || errors.Is(err, ErrInvalid) {
		t.Fatal("insert failure", err)
	}
	store.fail = ErrInvalid
	if err := registerPasskey(t, v, k, "alice", verified); !errors.Is(err, ErrInvalid) {
		t.Fatal("insert rejection", err)
	}
	store.fail = nil
	if err := registerPasskey(t, v, k, "alice", verified); err != nil {
		t.Fatal(err)
	}
	for _, failure := range []string{"revocation", "load error", "update error", "update rejection", "stale version"} {
		t.Run(failure, func(t *testing.T) {
			saved := store.keys[string(k.ID)]
			defer func() {
				store.keys[string(k.ID)] = saved
				store.fail, store.loadErr, store.ignoreVersion = nil, nil, false
			}()
			challenge, handle := startPasskey(t, v)
			want := ErrInvalid
			switch failure {
			case "revocation":
				// The key is deleted after Begin. Finish reloads and rejects it.
				store.remove(k.ID)
			case "load error":
				store.loadErr = offline
				want = offline
			case "update error":
				store.fail = offline
				want = offline
			case "update rejection":
				store.fail = ErrInvalid
			}
			subject, err := v.FinishPasskeyLogin(t.Context(), handle, k.Sign(t, passkeyAssertion(challenge, "alice", verified, 1)))
			if failure == "stale version" {
				// Another login rotating the version before Finish does not matter: Finish reloads.
				if err != nil || subject != "alice" {
					t.Fatal(subject, err)
				}
				return
			}
			wantFailure(t, subject, err, want)
			if want != ErrInvalid && errors.Is(err, ErrInvalid) {
				t.Fatal("backend failure reported as ErrInvalid", err)
			}
		})
	}
	ceremonies.createErr = offline
	options, handle, err := v.BeginPasskeyRegistration(t.Context(), "alice", "Alice")
	if !errors.Is(err, offline) || errors.Is(err, ErrInvalid) || options != nil || handle != "" {
		t.Fatal("registration", err)
	}
	options, handle, err = v.BeginPasskeyLogin(t.Context())
	if !errors.Is(err, offline) || errors.Is(err, ErrInvalid) || options != nil || handle != "" {
		t.Fatal("login", err)
	}
	ceremonies.createErr, store.loadErr = nil, offline
	if _, _, err := v.BeginPasskeyRegistration(t.Context(), "alice", "Alice"); !errors.Is(err, offline) || errors.Is(err, ErrInvalid) {
		t.Fatal("load", err)
	}
}

func TestPasskeyConcurrentCompletion(t *testing.T) {
	v, store, _, k := setup(t)
	if err := registerPasskey(t, v, k, "alice", verified); err != nil {
		t.Fatal(err)
	}
	t.Run("one ceremony", func(t *testing.T) {
		// Without the ceremony store, nothing else rejects the second completion.
		store.ignoreVersion = true
		defer func() { store.ignoreVersion = false }()
		challenge, handle := startPasskey(t, v)
		response := k.Sign(t, passkeyAssertion(challenge, "alice", verified, 0))
		ready := make(chan struct{})
		results := make(chan error, 2)
		for range 2 {
			go func() {
				<-ready
				_, err := v.FinishPasskeyLogin(context.Background(), handle, response)
				results <- err
			}()
		}
		close(ready)
		first, second := <-results, <-results
		if (first == nil) == (second == nil) {
			t.Fatalf("want exactly one success: %v, %v", first, second)
		}
		if store.updates != 1 {
			t.Fatalf("got %d updates", store.updates)
		}
	})
	t.Run("stale version", func(t *testing.T) {
		// The store rejects an update against a version another login replaced.
		r := store.get(k.ID)
		if err := store.Update(t.Context(), "alice", "stale", r.Credential); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	})
}

func TestPasskeySharedStoresAndRevoke(t *testing.T) {
	v, store, ceremonies, k := setup(t)
	other, err := New(testOrigin, "Test", store, ceremonies)
	if err != nil {
		t.Fatal(err)
	}
	challenge, handle := beginPasskeyRegistration(t, v, "alice")
	if subject, err := other.FinishPasskeyRegistration(t.Context(), handle, k.Registration(t, challenge, testOrigin, testRPID, verified)); err != nil || subject != "alice" {
		t.Fatal(subject, err)
	}
	challenge, handle = startPasskey(t, other)
	// Subject-wide revocation leaves the anonymous login ceremony in place.
	for _, subject := range []string{"alice", ""} {
		if err := ceremonies.Revoke(t.Context(), subject); err != nil {
			t.Fatal(err)
		}
	}
	if subject, err := v.FinishPasskeyLogin(t.Context(), handle, k.Sign(t, passkeyAssertion(challenge, "alice", verified, 1))); err != nil || subject != "alice" {
		t.Fatal(subject, err)
	}
}

// withExtensionOutputs adds client extension outputs that were not requested,
// as some browsers and authenticators return them unprompted.
func withExtensionOutputs(t *testing.T, response []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(response, &m); err != nil {
		t.Fatal(err)
	}
	m["clientExtensionResults"] = map[string]any{"credProps": map[string]any{"rk": true}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUnrequestedExtensionOutputsAreIgnored(t *testing.T) {
	v, _, _, k := setup(t)
	challenge, handle := beginRegistration(t, v, "alice")
	response := withExtensionOutputs(t, k.Registration(t, challenge, testOrigin, testRPID, present))
	if subject, err := v.FinishRegistration(t.Context(), handle, response); err != nil || subject != "alice" {
		t.Fatalf("registration with unrequested outputs: %q, %v", subject, err)
	}
	challenge, handle = start(t, v, "alice")
	response = withExtensionOutputs(t, k.Sign(t, validAssertion(challenge, "alice", 1)))
	if subject, err := v.FinishVerification(t.Context(), handle, response); err != nil || subject != "alice" {
		t.Fatalf("verification with unrequested outputs: %q, %v", subject, err)
	}
}

func newConfigured(t *testing.T, cfg Config, store *testStore, ceremonies CeremonyStore) *Verifier {
	t.Helper()
	if cfg.DisplayName == "" {
		cfg.DisplayName = "Test"
	}
	v, err := NewWithConfig(cfg, store, ceremonies)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// registerAt registers k for subject with a response from origin, signed for rpID.
func registerAt(t *testing.T, v *Verifier, k webauthntest.Key, subject, origin, rpID string) error {
	t.Helper()
	challenge, handle := beginRegistration(t, v, subject)
	got, err := v.FinishRegistration(t.Context(), handle, k.Registration(t, challenge, origin, rpID, present))
	if err == nil && got != subject {
		t.Fatalf("registered %q for %q", got, subject)
	}
	if err != nil && got != "" {
		t.Fatalf("returned subject %q with %v", got, err)
	}
	return err
}

// verifyAt completes a second-factor verification with a response from origin,
// signed for rpID.
func verifyAt(t *testing.T, v *Verifier, k webauthntest.Key, subject, origin, rpID string, count uint32) error {
	t.Helper()
	challenge, handle := start(t, v, subject)
	a := validAssertion(challenge, subject, count)
	a.Client.Origin, a.RPID = origin, rpID
	got, err := v.FinishVerification(t.Context(), handle, k.Sign(t, a))
	if err == nil && got != subject {
		t.Fatalf("verified %q for %q", got, subject)
	}
	if err != nil && got != "" {
		t.Fatalf("returned subject %q with %v", got, err)
	}
	return err
}

func TestNewWithConfigErrors(t *testing.T) {
	s, c := newTestStore(), newTestCeremonies()
	for name, tc := range map[string]struct {
		cfg         Config
		credentials Store
		ceremonies  CeremonyStore
	}{
		"nil credential store": {cfg: Config{Origins: []string{testOrigin}, DisplayName: "Test"}, ceremonies: c},
		"nil ceremony store":   {cfg: Config{Origins: []string{testOrigin}, DisplayName: "Test"}, credentials: s},
		"empty display name":   {cfg: Config{Origins: []string{testOrigin}}, credentials: s, ceremonies: c},
		"no origins":           {cfg: Config{DisplayName: "Test"}, credentials: s, ceremonies: c},
		"empty origin":         {cfg: Config{Origins: []string{""}}},
		"no host":              {cfg: Config{Origins: []string{"https://"}}},
		"path":                 {cfg: Config{Origins: []string{"https://a.example/path"}}},
		"query":                {cfg: Config{Origins: []string{"https://a.example?x"}}},
		"fragment":             {cfg: Config{Origins: []string{"https://a.example#f"}}},
		"userinfo":             {cfg: Config{Origins: []string{"https://u@a.example"}}},
		"trailing slash":       {cfg: Config{Origins: []string{"https://a.example/"}}},
		"uppercase scheme":     {cfg: Config{Origins: []string{"HTTPS://a.example"}}},
		"http without opt-in":  {cfg: Config{Origins: []string{"http://localhost:3000"}}},
		"http loopback IP":     {cfg: Config{Origins: []string{"http://127.0.0.1:3000"}, AllowHTTP: true}},
		"http other host":      {cfg: Config{Origins: []string{"http://a.example"}, AllowHTTP: true}},
		"http localhost-like":  {cfg: Config{Origins: []string{"http://localhostx"}, AllowHTTP: true}},
		"http localhost subdomain": {
			cfg: Config{Origins: []string{"http://app.localhost:5173"}, AllowHTTP: true},
		},
		"duplicate":       {cfg: Config{Origins: []string{"https://a.example", "https://A.EXAMPLE:443"}}},
		"different hosts": {cfg: Config{Origins: []string{"https://a.example", "https://b.example"}}},
		"outside RPID":    {cfg: Config{RPID: "example.com", Origins: []string{"https://example.net"}}},
		"suffix without domain boundary": {
			cfg: Config{RPID: "example.com", Origins: []string{"https://notexample.com"}},
		},
		"IP RPID": {cfg: Config{RPID: "127.0.0.1", Origins: []string{"https://127.0.0.1"}}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, credentials, ceremonies := tc.cfg, tc.credentials, tc.ceremonies
			if credentials == nil && ceremonies == nil {
				credentials, ceremonies = s, c
				if cfg.DisplayName == "" {
					cfg.DisplayName = "Test"
				}
			}
			if v, err := NewWithConfig(cfg, credentials, ceremonies); err == nil || v != nil {
				t.Fatalf("accepted %+v", cfg)
			}
		})
	}
}

func TestMultipleOrigins(t *testing.T) {
	const (
		rpID  = "example.com"
		app   = "https://app.example.com"
		admin = "https://admin.example.com"
		other = "https://other.example.com"
	)
	store := newTestStore()
	v := newConfigured(t, Config{RPID: rpID, Origins: []string{app, admin}}, store, newTestCeremonies())

	options, _, err := v.BeginRegistration(t.Context(), "alice", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if id := creation(t, options).Response.RelyingParty.ID; id != rpID {
		t.Fatalf("rp.id = %q, want %q", id, rpID)
	}

	k := webauthntest.New(t)
	if err := registerAt(t, v, k, "alice", app, rpID); err != nil {
		t.Fatal("register on app", err)
	}
	if err := verifyAt(t, v, k, "alice", admin, rpID, 1); err != nil {
		t.Fatal("verify on admin", err)
	}

	passkey := webauthntest.New(t)
	challenge, handle := beginPasskeyRegistration(t, v, "bob")
	if subject, err := v.FinishPasskeyRegistration(t.Context(), handle, passkey.Registration(t, challenge, admin, rpID, verified)); err != nil || subject != "bob" {
		t.Fatal("passkey register on admin", subject, err)
	}
	challenge, handle = startPasskey(t, v)
	a := passkeyAssertion(challenge, "bob", verified, 1)
	a.Client.Origin, a.RPID = app, rpID
	if subject, err := v.FinishPasskeyLogin(t.Context(), handle, passkey.Sign(t, a)); err != nil || subject != "bob" {
		t.Fatal("passkey sign-in on app", subject, err)
	}

	t.Run("unlisted origin", func(t *testing.T) {
		if err := registerAt(t, v, webauthntest.New(t), "alice", other, rpID); !errors.Is(err, ErrInvalid) {
			t.Fatal("registration", err)
		}
		if err := verifyAt(t, v, k, "alice", other, rpID, 2); !errors.Is(err, ErrInvalid) {
			t.Fatal("verification", err)
		}
		challenge, handle := startPasskey(t, v)
		a := passkeyAssertion(challenge, "bob", verified, 2)
		a.Client.Origin, a.RPID = other, rpID
		subject, err := v.FinishPasskeyLogin(t.Context(), handle, passkey.Sign(t, a))
		wantFailure(t, subject, err, ErrInvalid)
	})

	t.Run("RP ID hash of the origin host", func(t *testing.T) {
		if err := registerAt(t, v, webauthntest.New(t), "alice", app, "app.example.com"); !errors.Is(err, ErrInvalid) {
			t.Fatal("registration", err)
		}
		if err := verifyAt(t, v, k, "alice", app, "app.example.com", 3); !errors.Is(err, ErrInvalid) {
			t.Fatal("verification", err)
		}
	})

	for _, origin := range []string{"https://APP.example.com", "https://app.example.com:443"} {
		t.Run("exact match "+origin, func(t *testing.T) {
			if err := registerAt(t, v, webauthntest.New(t), "alice", origin, rpID); !errors.Is(err, ErrInvalid) {
				t.Fatal("registration", err)
			}
			if err := verifyAt(t, v, k, "alice", origin, rpID, 4); !errors.Is(err, ErrInvalid) {
				t.Fatal("verification", err)
			}
		})
	}
}

func TestRPIDDefault(t *testing.T) {
	const port = "https://a.example:8443"
	v := newConfigured(t, Config{Origins: []string{"https://a.example", port}}, newTestStore(), newTestCeremonies())
	if v.rpID != "a.example" {
		t.Fatalf("RP ID = %q", v.rpID)
	}
	options, _, err := v.BeginRegistration(t.Context(), "alice", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if id := creation(t, options).Response.RelyingParty.ID; id != "a.example" {
		t.Fatalf("rp.id = %q", id)
	}
	if err := registerAt(t, v, webauthntest.New(t), "alice", "https://a.example", "a.example"); err != nil {
		t.Fatal("default port", err)
	}
	if err := registerAt(t, v, webauthntest.New(t), "bob", port, "a.example"); err != nil {
		t.Fatal("nondefault port", err)
	}
}

func TestAllowHTTPLocalhost(t *testing.T) {
	const origin = "http://localhost:3000"
	v := newConfigured(t, Config{Origins: []string{origin}, AllowHTTP: true}, newTestStore(), newTestCeremonies())
	options, _, err := v.BeginRegistration(t.Context(), "alice", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if id := creation(t, options).Response.RelyingParty.ID; id != "localhost" {
		t.Fatalf("rp.id = %q", id)
	}
	k := webauthntest.New(t)
	if err := registerAt(t, v, k, "alice", origin, "localhost"); err != nil {
		t.Fatal("register", err)
	}
	if err := verifyAt(t, v, k, "alice", origin, "localhost", 1); err != nil {
		t.Fatal("verify", err)
	}

	canonical := newConfigured(t, Config{Origins: []string{"http://LOCALHOST:80"}, AllowHTTP: true}, newTestStore(), newTestCeremonies())
	if len(canonical.origins) != 1 || canonical.origins[0] != "http://localhost" {
		t.Fatalf("origins = %q", canonical.origins)
	}
	if err := registerAt(t, canonical, webauthntest.New(t), "alice", "http://localhost", "localhost"); err != nil {
		t.Fatal("canonical origin", err)
	}

	secure := newConfigured(t, Config{Origins: []string{testOrigin}, AllowHTTP: true}, newTestStore(), newTestCeremonies())
	if err := registerAt(t, secure, webauthntest.New(t), "alice", testOrigin, testRPID); err != nil {
		t.Fatal("https with AllowHTTP", err)
	}
}

func TestNewRejectsHTTP(t *testing.T) {
	if v, err := New("http://localhost:3000", "Test", newTestStore(), newTestCeremonies()); err == nil || v != nil {
		t.Fatal("New accepted an http origin")
	}
}

func TestCeremonyKeyNamespace(t *testing.T) {
	const handle = "handle"
	s, c := newTestStore(), newTestCeremonies()
	single, err := New(testOrigin, "Test", s, c)
	if err != nil {
		t.Fatal(err)
	}
	configured := newConfigured(t, Config{Origins: []string{testOrigin}}, s, c)
	want := Key(sha256.Sum256([]byte("authlume-webauthn\x00" + testOrigin + "\x00" + handle)))
	if single.key(handle) != want || configured.key(handle) != want {
		t.Fatal("single-origin key changed")
	}

	const (
		app   = "https://app.example.com"
		admin = "https://admin.example.com"
	)
	forward := newConfigured(t, Config{RPID: "example.com", Origins: []string{app, admin}}, s, c)
	backward := newConfigured(t, Config{RPID: "example.com", Origins: []string{admin, app}}, s, c)
	if forward.key(handle) != backward.key(handle) {
		t.Fatal("origin order changed the key")
	}

	appOnly := newConfigured(t, Config{RPID: "example.com", Origins: []string{app}}, s, c)
	if appOnly.key(handle) == forward.key(handle) {
		t.Fatal("different origin sets share keys")
	}
	challenge, h := beginRegistration(t, forward, "alice")
	subject, err := appOnly.FinishRegistration(t.Context(), h, webauthntest.New(t).Registration(t, challenge, app, "example.com", present))
	wantFailure(t, subject, err, ErrInvalid)

	appHost, err := New(app, "Test", s, c)
	if err != nil {
		t.Fatal(err)
	}
	if appOnly.key(handle) == appHost.key(handle) {
		t.Fatal("RP ID namespace collides with the origin namespace")
	}
}

// Checking a signature with a very large RSA key takes seconds, so such a key
// must not be stored.
func TestRSAKeySizeLimit(t *testing.T) {
	for size, ok := range map[int]bool{256: true, 1024: true, 1025: false} {
		v, store, _, _ := setup(t)
		challenge, handle := beginPasskeyRegistration(t, v, "user")
		modulus := bytes.Repeat([]byte{0xff}, size)
		id := []byte(rand.Text())
		var response map[string]any
		flags := byte(protocol.FlagUserPresent | protocol.FlagUserVerified)
		base := webauthntest.Key{ID: id, Private: webauthntest.New(t).Private}.Registration(t, challenge, v.origins[0], v.rpID, flags)
		if err := json.Unmarshal(base, &response); err != nil {
			t.Fatal(err)
		}
		fields := response["response"].(map[string]any)
		raw, err := base64.RawURLEncoding.DecodeString(fields["attestationObject"].(string))
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]any
		if err := webauthncbor.Unmarshal(raw, &object); err != nil {
			t.Fatal(err)
		}
		key, err := webauthncbor.Marshal(map[int]any{1: 3, 3: -257, -1: modulus, -2: []byte{1, 0, 1}})
		if err != nil {
			t.Fatal(err)
		}
		// RP ID hash, flags, counter, AAGUID, ID length, ID, then the key.
		data := object["authData"].([]byte)[:37+16]
		data = binary.BigEndian.AppendUint16(bytes.Clone(data), uint16(len(id)))
		object["authData"] = append(append(data, id...), key...)
		if raw, err = webauthncbor.Marshal(object); err != nil {
			t.Fatal(err)
		}
		fields["attestationObject"] = base64.RawURLEncoding.EncodeToString(raw)
		body, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.FinishPasskeyRegistration(t.Context(), handle, body)
		if (err == nil) != ok || (err != nil && !errors.Is(err, ErrInvalid)) || (len(store.keys) == 1) != ok {
			t.Errorf("%d-byte modulus: err %v, stored %d", size, err, len(store.keys))
		}
	}
}

// A key stored before the limit existed is refused before its signature is
// checked, and the subject's other keys stay usable.
func TestStoredRSAKeySizeLimit(t *testing.T) {
	var a account
	for _, size := range []int{1024, 1025} {
		key, err := webauthncbor.Marshal(map[int]any{1: 3, 3: -257, -1: bytes.Repeat([]byte{0xff}, size), -2: []byte{1, 0, 1}})
		if err != nil {
			t.Fatal(err)
		}
		a.keys = append(a.keys, Credential{ID: []byte{byte(len(a.keys))}, PublicKey: key})
	}
	if !a.acceptableCredential([]byte{0}) || a.acceptableCredential([]byte{1}) || a.acceptableCredential([]byte{2}) {
		t.Fatal("wrong stored key accepted or refused")
	}
}
