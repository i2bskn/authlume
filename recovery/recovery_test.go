package recovery_test

import (
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/i2bskn/authlume/recovery"
)

const subject = "app-user-17"

const (
	// knownCode contains both digits that Crockford's Base32 reads from letters.
	knownCode = "10abc-defgh-jkmnp-qrstv-wxyz0"
	// knownKey is SHA-256 of "authlume-recovery\x00" + "10abcdefghjkmnpqrstvwxyz0".
	knownKey = "abf97cdd5c11509ad2268579fa849ac0a334c529c72595e2322792ca508da61d"
	// zeroCode and zeroKey: SHA-256 of "authlume-recovery\x00" + 25 zeros.
	zeroCode = "00000-00000-00000-00000-00000"
	zeroKey  = "d7fc6755ae5a761c60fc5b04b09f32ffd545a7d2394fc60100662ec7fe2625f6"
)

var shown = regexp.MustCompile(`^[0-9a-hjkmnp-tv-z]{5}(-[0-9a-hjkmnp-tv-z]{5}){4}$`)

// fixtureStore holds the unused keys of each subject and records the calls.
type fixtureStore struct {
	mu         sync.Mutex
	unused     map[string]map[recovery.Key]bool
	consumeErr error
	consumes   int
}

func fixture() *fixtureStore {
	return &fixtureStore{unused: map[string]map[recovery.Key]bool{}}
}

func (s *fixtureStore) add(who string, keys ...recovery.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unused[who] == nil {
		s.unused[who] = map[recovery.Key]bool{}
	}
	for _, key := range keys {
		s.unused[who][key] = true
	}
}

func (s *fixtureStore) Consume(_ context.Context, who string, key recovery.Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consumes++
	if s.consumeErr != nil {
		return s.consumeErr
	}
	if !s.unused[who][key] {
		return recovery.ErrInvalid
	}
	delete(s.unused[who], key)
	return nil
}

func key(t *testing.T, digest string) recovery.Key {
	t.Helper()
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != len(recovery.Key{}) {
		t.Fatalf("digest %q: %v", digest, err)
	}
	return recovery.Key(raw)
}

func verifier(t *testing.T, s *fixtureStore) *recovery.Verifier {
	t.Helper()
	v, err := recovery.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestGenerate(t *testing.T) {
	codes, keys, err := recovery.Generate(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 || len(keys) != 10 {
		t.Fatalf("%d codes and %d keys", len(codes), len(keys))
	}
	seenCodes, seenKeys := map[string]bool{}, map[recovery.Key]bool{}
	for i, code := range codes {
		if !shown.MatchString(code) {
			t.Errorf("code %q has the wrong form", code)
		}
		if seenCodes[code] || seenKeys[keys[i]] || keys[i] == (recovery.Key{}) {
			t.Errorf("code %d repeats or has an empty key", i)
		}
		seenCodes[code], seenKeys[keys[i]] = true, true
	}
}

func TestGenerateCount(t *testing.T) {
	for _, tc := range []struct {
		n     int
		valid bool
	}{
		{-1, false}, {0, false}, {1, true}, {64, true}, {65, false},
	} {
		codes, keys, err := recovery.Generate(tc.n)
		if tc.valid {
			if err != nil || len(codes) != tc.n || len(keys) != tc.n {
				t.Errorf("Generate(%d): %d codes, %d keys, err=%v", tc.n, len(codes), len(keys), err)
			}
		} else if err == nil || codes != nil || keys != nil || errors.Is(err, recovery.ErrInvalid) {
			t.Errorf("Generate(%d): %d codes, %d keys, err=%v", tc.n, len(codes), len(keys), err)
		}
	}
}

func TestVerifyGenerated(t *testing.T) {
	codes, keys, err := recovery.Generate(10)
	if err != nil {
		t.Fatal(err)
	}
	// Each key alone must accept its own code and no other.
	for i, code := range codes {
		s := fixture()
		s.add(subject, keys[i])
		v := verifier(t, s)
		other := codes[(i+1)%len(codes)]
		if err := v.Verify(t.Context(), subject, other); !errors.Is(err, recovery.ErrInvalid) {
			t.Fatalf("code %d accepted for key %d: %v", (i+1)%len(codes), i, err)
		}
		if err := v.Verify(t.Context(), subject, code); err != nil {
			t.Fatalf("code %d: %v", i, err)
		}
	}
}

func TestSingleUse(t *testing.T) {
	codes, keys, err := recovery.Generate(2)
	if err != nil {
		t.Fatal(err)
	}
	s := fixture()
	s.add(subject, keys...)
	v := verifier(t, s)
	if err := v.Verify(t.Context(), subject, codes[0]); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(t.Context(), subject, codes[0]); !errors.Is(err, recovery.ErrInvalid) || s.consumes != 2 {
		t.Fatalf("second use: err=%v consumes=%d", err, s.consumes)
	}
	if err := v.Verify(t.Context(), subject, codes[1]); err != nil {
		t.Fatalf("the other code: %v", err)
	}
}

func TestKnownKey(t *testing.T) {
	for _, tc := range []struct{ code, digest string }{
		{zeroCode, zeroKey}, {knownCode, knownKey},
	} {
		s := fixture()
		s.add(subject, key(t, tc.digest))
		if err := verifier(t, s).Verify(t.Context(), subject, tc.code); err != nil {
			t.Errorf("%s: %v", tc.code, err)
		}
	}
}

func TestNormalization(t *testing.T) {
	for name, code := range map[string]string{
		"as shown":          knownCode,
		"upper case":        "10ABC-DEFGH-JKMNP-QRSTV-WXYZ0",
		"no hyphens":        "10abcdefghjkmnpqrstvwxyz0",
		"spaces":            "10abc defgh jkmnp qrstv wxyz0",
		"surrounding space": " \t10abc-defgh-jkmnp-qrstv-wxyz0\r\n",
		"every white space": "1 0\ta\nb\rc\vd\fefghjkmnpqrstvwxyz0",
		"other grouping":    "10ab-cdef-ghjk-mnpq-rstv-wxyz-0",
		"l for 1":           "l0abc-defgh-jkmnp-qrstv-wxyz0",
		"L for 1":           "L0abc-defgh-jkmnp-qrstv-wxyz0",
		"i for 1":           "i0abc-defgh-jkmnp-qrstv-wxyz0",
		"I for 1":           "I0abc-defgh-jkmnp-qrstv-wxyz0",
		"o for 0":           "1oabc-defgh-jkmnp-qrstv-wxyzo",
		"O for 0":           "1Oabc-defgh-jkmnp-qrstv-wxyzO",
		"256 bytes":         knownCode + strings.Repeat(" ", 256-len(knownCode)),
	} {
		t.Run(name, func(t *testing.T) {
			s := fixture()
			s.add(subject, key(t, knownKey))
			if err := verifier(t, s).Verify(t.Context(), subject, code); err != nil {
				t.Errorf("err=%v consumes=%d", err, s.consumes)
			}
		})
	}
}

func TestMalformed(t *testing.T) {
	for name, code := range map[string]string{
		"empty":               "",
		"only separators":     " - - ",
		"24 characters":       "10abc-defgh-jkmnp-qrstv-wxyz",
		"26 characters":       knownCode + "0",
		"u":                   "10abc-defgh-jkmnp-qrstu-wxyz0",
		"U":                   "10abc-defgh-jkmnp-qrstU-wxyz0",
		"symbol":              "10abc-defgh-jkmnp-qrstv-wxyz!",
		"underscore":          "10abc_defgh_jkmnp_qrstv_wxyz0",
		"NUL":                 knownCode + "\x00",
		"full-width digit":    "１0abc-defgh-jkmnp-qrstv-wxyz0",
		"full-width letter":   "10ａbc-defgh-jkmnp-qrstv-wxyz0",
		"full-width hyphen":   "10abc－defgh-jkmnp-qrstv-wxyz0",
		"ideographic space":   "10abc　defgh-jkmnp-qrstv-wxyz0",
		"no-break space":      knownCode + " ",
		"257 bytes":           knownCode + strings.Repeat(" ", 257-len(knownCode)),
		"257 bytes of spaces": strings.Repeat(" ", 257),
	} {
		t.Run(name, func(t *testing.T) {
			s := fixture()
			s.add(subject, key(t, knownKey))
			err := verifier(t, s).Verify(t.Context(), subject, code)
			if !errors.Is(err, recovery.ErrInvalid) || s.consumes != 0 {
				t.Errorf("err=%v consumes=%d", err, s.consumes)
			}
		})
	}
}

func TestSubject(t *testing.T) {
	s := fixture()
	s.add(subject, key(t, knownKey))
	v := verifier(t, s)
	if err := v.Verify(t.Context(), "", knownCode); !errors.Is(err, recovery.ErrInvalid) || s.consumes != 0 {
		t.Fatalf("empty subject: err=%v consumes=%d", err, s.consumes)
	}
	if err := v.Verify(t.Context(), "another-subject", knownCode); !errors.Is(err, recovery.ErrInvalid) || s.consumes != 1 {
		t.Fatalf("another subject: err=%v consumes=%d", err, s.consumes)
	}
	// A long subject is not limited: the bound applies to the code.
	long := strings.Repeat("s", 1000)
	s.add(long, key(t, zeroKey))
	if err := v.Verify(t.Context(), long, zeroCode); err != nil {
		t.Fatalf("long subject: %v", err)
	}
	if err := v.Verify(t.Context(), subject, knownCode); err != nil {
		t.Fatalf("the code is still unused: %v", err)
	}
}

func TestStoreErrors(t *testing.T) {
	unavailable := errors.New("offline")
	s := fixture()
	s.add(subject, key(t, knownKey))
	s.consumeErr = unavailable
	err := verifier(t, s).Verify(t.Context(), subject, knownCode)
	if !errors.Is(err, unavailable) || errors.Is(err, recovery.ErrInvalid) || s.consumes != 1 {
		t.Fatalf("err=%v consumes=%d", err, s.consumes)
	}
}

func TestUninitialized(t *testing.T) {
	if v, err := recovery.New(nil); err == nil || v != nil {
		t.Fatalf("verifier=%v err=%v", v, err)
	}
	var missing *recovery.Verifier
	for name, v := range map[string]*recovery.Verifier{"nil": missing, "zero": {}} {
		if err := v.Verify(t.Context(), subject, knownCode); err == nil || errors.Is(err, recovery.ErrInvalid) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestCanceled(t *testing.T) {
	s := fixture()
	s.add(subject, key(t, knownKey))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// A done context wins over a malformed code as well.
	for _, code := range []string{knownCode, ""} {
		if err := verifier(t, s).Verify(ctx, subject, code); !errors.Is(err, context.Canceled) || s.consumes != 0 {
			t.Fatalf("err=%v consumes=%d", err, s.consumes)
		}
	}
}
