package totp_test

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/i2bskn/authlume/totp"
)

// rfcSecret is the SHA-1 test secret of RFC 6238 Appendix B.
var rfcSecret = []byte("12345678901234567890")

const rfcSecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestGenerateSecret(t *testing.T) {
	first, err := totp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	second, err := totp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != totp.SecretSize || len(second) != totp.SecretSize || totp.SecretSize != 20 {
		t.Fatalf("lengths %d and %d", len(first), len(second))
	}
	if bytes.Equal(first, second) {
		t.Fatal("two secrets are equal")
	}
	if _, err := totp.URI("Example", "alice@example.com", first); err != nil {
		t.Fatal(err)
	}
	const seconds = 1234567890
	s := fixture()
	step, err := verifier(t, s, seconds).Confirm(first, string(totp.Digits(first, seconds/30)))
	if err != nil || step != seconds/30 {
		t.Fatalf("err=%v step=%d", err, step)
	}
}

func TestEncodeSecret(t *testing.T) {
	if got := totp.EncodeSecret(rfcSecret); got != rfcSecretBase32 {
		t.Errorf("got %q", got)
	}
	// Seven bytes need padding in the padded form of Base32.
	if got := totp.EncodeSecret([]byte("1234567")); got != "GEZDGNBVGY3Q" {
		t.Errorf("got %q", got)
	}
	if got := totp.EncodeSecret(nil); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestURI(t *testing.T) {
	const query = "?secret=" + rfcSecretBase32 + "&issuer="
	const profile = "&algorithm=SHA1&digits=6&period=30"
	for _, tc := range []struct {
		issuer, account, want string
	}{
		{"Example", "alice@example.com",
			"otpauth://totp/Example:alice@example.com" + query + "Example" + profile},
		{"My App", "alice smith",
			"otpauth://totp/My%20App:alice%20smith" + query + "My%20App" + profile},
		{"日本語", "アリス",
			"otpauth://totp/%E6%97%A5%E6%9C%AC%E8%AA%9E:%E3%82%A2%E3%83%AA%E3%82%B9" + query +
				"%E6%97%A5%E6%9C%AC%E8%AA%9E" + profile},
		{"A+B", "alice+tag@example.com",
			"otpauth://totp/A%2BB:alice%2Btag@example.com" + query + "A%2BB" + profile},
		{"a@b", "c", "otpauth://totp/a@b:c" + query + "a%40b" + profile},
	} {
		got, err := totp.URI(tc.issuer, tc.account, rfcSecret)
		if err != nil || got != tc.want {
			t.Errorf("URI(%q, %q) = %q, %v; want %q", tc.issuer, tc.account, got, err, tc.want)
		}
		if strings.Contains(got, "+") {
			t.Errorf("URI(%q, %q) contains a plus sign: %q", tc.issuer, tc.account, got)
		}
	}
}

func TestURIRoundTrip(t *testing.T) {
	for _, tc := range []struct{ issuer, account string }{
		{"a&b=c?d#e/f%g", "x&y=z?w#v/u%t"},
		{"A+B", "alice+tag@example.com"},
		{"My App", "日本語 @ ~._-"},
	} {
		raw, err := totp.URI(tc.issuer, tc.account, rfcSecret)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if u.Scheme != "otpauth" || u.Host != "totp" || u.Fragment != "" {
			t.Errorf("%q: scheme=%q host=%q fragment=%q", raw, u.Scheme, u.Host, u.Fragment)
		}
		if want := "/" + tc.issuer + ":" + tc.account; u.Path != want {
			t.Errorf("%q: path %q, want %q", raw, u.Path, want)
		}
		q := u.Query()
		if len(q) != 5 || q.Get("issuer") != tc.issuer || q.Get("secret") != rfcSecretBase32 ||
			q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
			t.Errorf("%q: query %v", raw, q)
		}
	}
}

func TestURIInput(t *testing.T) {
	long := strings.Repeat("a", 255)
	for _, tc := range []struct {
		name            string
		issuer, account string
		secret          []byte
		valid           bool
	}{
		{"255-byte issuer", long, "alice", rfcSecret, true},
		{"255-byte account", "Example", long, rfcSecret, true},
		{"128-byte secret", "Example", "alice", make([]byte, 128), true},
		{"empty issuer", "", "alice", rfcSecret, false},
		{"empty account", "Example", "", rfcSecret, false},
		{"colon in issuer", "Exa:mple", "alice", rfcSecret, false},
		{"colon in account", "Example", "a:lice", rfcSecret, false},
		{"control character in issuer", "Exa\x00mple", "alice", rfcSecret, false},
		{"line feed in account", "Example", "ali\nce", rfcSecret, false},
		{"delete in account", "Example", "ali\x7fce", rfcSecret, false},
		{"C1 control in account", "Example", "ali\u0085ce", rfcSecret, false},
		{"invalid UTF-8 in issuer", "Exa\xffmple", "alice", rfcSecret, false},
		{"invalid UTF-8 in account", "Example", "ali\xc3", rfcSecret, false},
		{"256-byte issuer", long + "a", "alice", rfcSecret, false},
		{"256-byte account", "Example", long + "a", rfcSecret, false},
		{"leading space in issuer", " Example", "alice", rfcSecret, false},
		{"trailing space in issuer", "Example ", "alice", rfcSecret, false},
		{"trailing ideographic space in account", "Example", "alice　", rfcSecret, false},
		{"right-to-left override in account", "Example", "ali\u202ece", rfcSecret, false},
		{"isolate in issuer", "Exa\u2066mple", "alice", rfcSecret, false},
		{"line separator in issuer", "Exa\u2028mple", "alice", rfcSecret, false},
		{"paragraph separator in account", "Example", "ali\u2029ce", rfcSecret, false},
		{"19-byte secret", "Example", "alice", make([]byte, 19), false},
		{"129-byte secret", "Example", "alice", make([]byte, 129), false},
		{"nil secret", "Example", "alice", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := totp.URI(tc.issuer, tc.account, tc.secret)
			if tc.valid != (err == nil) || tc.valid == (got == "") {
				t.Errorf("uri=%q err=%v", got, err)
			}
		})
	}
}

func TestConfirmRFC6238(t *testing.T) {
	// Six-digit suffixes of the SHA-1 vectors in RFC 6238 Appendix B.
	for _, tc := range []struct {
		seconds int64
		code    string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
		{1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"},
	} {
		for name, opts := range map[string][]totp.Option{
			"default": nil, "current only": {totp.WithCurrentStepOnly()},
		} {
			s := fixture()
			step, err := verifier(t, s, tc.seconds, opts...).Confirm(rfcSecret, tc.code)
			if err != nil || step != tc.seconds/30 || s.loads != 0 || s.consumes != 0 {
				t.Errorf("%s at %d: err=%v step=%d loads=%d consumes=%d",
					name, tc.seconds, err, step, s.loads, s.consumes)
			}
		}
	}
}

func TestConfirmWindow(t *testing.T) {
	// 287082 is the code of step 1.
	for _, tc := range []struct {
		name    string
		opts    []totp.Option
		seconds int64
		valid   bool
	}{
		{"before the epoch", nil, -1, false},
		{"next step", nil, 29, false},
		{"current step starts", nil, 30, true},
		{"current step ends", nil, 59, true},
		{"preceding step starts", nil, 60, true},
		{"preceding step ends", nil, 89, true},
		{"two steps back", nil, 90, false},
		{"current only, next step", []totp.Option{totp.WithCurrentStepOnly()}, 29, false},
		{"current only, current step", []totp.Option{totp.WithCurrentStepOnly()}, 59, true},
		{"current only, preceding step", []totp.Option{totp.WithCurrentStepOnly()}, 60, false},
		{"current only, before the epoch", []totp.Option{totp.WithCurrentStepOnly()}, -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture()
			step, err := verifier(t, s, tc.seconds, tc.opts...).Confirm(rfcSecret, "287082")
			if tc.valid {
				if err != nil || step != 1 {
					t.Errorf("err=%v step=%d", err, step)
				}
			} else if !errors.Is(err, totp.ErrInvalid) || step != 0 {
				t.Errorf("err=%v step=%d", err, step)
			}
			if s.loads != 0 || s.consumes != 0 {
				t.Errorf("loads=%d consumes=%d", s.loads, s.consumes)
			}
		})
	}
}

func TestConfirmInput(t *testing.T) {
	short := rfcSecret[:19]
	for _, tc := range []struct {
		name    string
		secret  []byte
		code    string
		seconds int64
		want    error
	}{
		{"empty code", rfcSecret, "", 59, totp.ErrInvalid},
		{"five digits", rfcSecret, "28708", 59, totp.ErrInvalid},
		{"seven digits", rfcSecret, "2870820", 59, totp.ErrInvalid},
		{"space", rfcSecret, "287 82", 59, totp.ErrInvalid},
		{"letter", rfcSecret, "28708a", 59, totp.ErrInvalid},
		{"full-width digit", rfcSecret, "2870８", 59, totp.ErrInvalid},
		{"wrong code", rfcSecret, "000000", 59, totp.ErrInvalid},
		{"19-byte secret", short, "287082", 59, totp.ErrRecord},
		{"legacy 80-bit secret", []byte("1234567890"), "287082", 59, totp.ErrRecord},
		{"nil secret", nil, "287082", 59, totp.ErrRecord},
		{"malformed code and short secret", short, "28708", 59, totp.ErrInvalid},
		{"short secret and clock before the epoch", short, "287082", -1, totp.ErrRecord},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture()
			step, err := verifier(t, s, tc.seconds).Confirm(tc.secret, tc.code)
			if !errors.Is(err, tc.want) || step != 0 || s.loads != 0 || s.consumes != 0 {
				t.Errorf("err=%v step=%d loads=%d consumes=%d", err, step, s.loads, s.consumes)
			}
		})
	}
}

func TestConfirmUninitialized(t *testing.T) {
	var missing *totp.Verifier
	for name, v := range map[string]*totp.Verifier{"nil": missing, "zero": {}} {
		step, err := v.Confirm(rfcSecret, "287082")
		if err == nil || errors.Is(err, totp.ErrInvalid) || errors.Is(err, totp.ErrRecord) || step != 0 {
			t.Errorf("%s: err=%v step=%d", name, err, step)
		}
	}
}

func TestConfirmedCodeCannotBeVerified(t *testing.T) {
	for _, seconds := range []int64{59, 60} { // current and preceding step
		s := fixture()
		v := verifier(t, s, seconds)
		step, err := v.Confirm(s.credential.Secret, "287082")
		if err != nil {
			t.Fatal(err)
		}
		s.step = step // the application activates the enrollment
		if err := v.Verify(t.Context(), subject, "287082"); !errors.Is(err, totp.ErrInvalid) || s.consumes != 1 {
			t.Errorf("at %d: err=%v consumes=%d", seconds, err, s.consumes)
		}
	}
}

func TestConfirmNewerOfTwoMatchingSteps(t *testing.T) {
	// Steps 910737 and 910738 are the first adjacent pair of the RFC 6238
	// secret with the same code. Found by comparing Digits(rfcSecret, n) with
	// Digits(rfcSecret, n-1) for n = 1, 2, ...; about one step in a million
	// matches its neighbor.
	const newer, code = int64(910738), "911617"
	if string(totp.Digits(rfcSecret, newer-1)) != code || string(totp.Digits(rfcSecret, newer)) != code {
		t.Fatal("the steps do not share the code")
	}
	s := fixture()
	v := verifier(t, s, newer*30)
	step, err := v.Confirm(s.credential.Secret, code)
	if err != nil || step != newer {
		t.Fatalf("err=%v step=%d", err, step)
	}
	s.step = step
	if err := v.Verify(t.Context(), subject, code); !errors.Is(err, totp.ErrInvalid) || s.consumes != 1 {
		t.Fatalf("err=%v consumes=%d", err, s.consumes)
	}
}

func TestVerifyCheckOrder(t *testing.T) {
	short := func(s *fixtureStore) { s.credential.Secret = make([]byte, 19) }
	for _, tc := range []struct {
		name    string
		code    string
		seconds int64
		want    error
		loads   int
	}{
		{"malformed code and short secret", "28708", 59, totp.ErrInvalid, 0},
		{"short secret and clock before the epoch", "287082", -1, totp.ErrRecord, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture()
			short(s)
			err := verifier(t, s, tc.seconds).Verify(t.Context(), subject, tc.code)
			if !errors.Is(err, tc.want) || s.loads != tc.loads || s.consumes != 0 {
				t.Errorf("err=%v loads=%d consumes=%d", err, s.loads, s.consumes)
			}
		})
	}
}

// cancelingStore cancels the request while the credential is loaded.
type cancelingStore struct {
	*fixtureStore
	cancel context.CancelFunc
}

func (s cancelingStore) Load(ctx context.Context, who string) (totp.Credential, error) {
	s.cancel()
	return s.fixtureStore.Load(ctx, who)
}

func TestCanceledAfterLoad(t *testing.T) {
	s := fixture()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	v, err := totp.New(cancelingStore{s, cancel}, func() time.Time { return time.Unix(59, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(ctx, subject, "287082"); !errors.Is(err, context.Canceled) || s.loads != 1 || s.consumes != 0 {
		t.Fatalf("err=%v loads=%d consumes=%d", err, s.loads, s.consumes)
	}
}
