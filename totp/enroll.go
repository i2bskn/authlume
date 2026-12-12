package totp

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SecretSize is the length in bytes of a secret from GenerateSecret: the
// output size of HMAC-SHA-1, as RFC 4226 recommends.
const SecretSize = 20

// maxSecretSize and maxNameSize bound the input of URI in bytes.
const (
	maxSecretSize = 128
	maxNameSize   = 255
)

var errURI = errors.New("totp: invalid issuer, account or secret")

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a fresh random secret for a new enrollment.
func GenerateSecret() ([]byte, error) {
	secret := make([]byte, SecretSize)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return secret, nil
}

// EncodeSecret returns the secret in the form authenticator apps accept for
// manual entry: RFC 4648 Base32 in upper case without padding.
func EncodeSecret(secret []byte) string {
	return secretEncoding.EncodeToString(secret)
}

// URI returns the otpauth:// URI that an authenticator app reads from a QR
// code. issuer names the application and account names the user's account
// in it; both are shown in the app. The URI states the verifier's profile:
// SHA-1, six digits and a 30-second period.
//
// issuer and account must each be nonempty valid UTF-8 of at most 255 bytes,
// without surrounding white space, a colon, control characters, line or
// paragraph separators or bidirectional controls. secret must be between 20
// and 128 bytes. Keep issuer and account short so that the URI fits a QR
// code. The URI contains the secret: keep it out of logs.
func URI(issuer, account string, secret []byte) (string, error) {
	if !validName(issuer) || !validName(account) ||
		len(secret) < SecretSize || len(secret) > maxSecretSize {
		return "", errURI
	}
	var b strings.Builder
	b.WriteString("otpauth://totp/")
	escape(&b, issuer, true)
	b.WriteByte(':')
	escape(&b, account, true)
	b.WriteString("?secret=")
	escape(&b, EncodeSecret(secret), false)
	b.WriteString("&issuer=")
	escape(&b, issuer, false)
	b.WriteString("&algorithm=SHA1&digits=6&period=30")
	return b.String(), nil
}

// validName reports whether s can be an issuer or an account in a URI.
func validName(s string) bool {
	if s == "" || len(s) > maxNameSize || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		switch {
		case r == ':', unicode.IsControl(r),
			r == '\u2028', r == '\u2029',
			r >= '\u202a' && r <= '\u202e',
			r >= '\u2066' && r <= '\u2069':
			return false
		}
	}
	return true
}

// escape percent-encodes every byte of s outside the unreserved set of
// RFC 3986. In a label the at sign stays readable.
func escape(b *strings.Builder, s string, label bool) {
	const hex = "0123456789ABCDEF"
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~', label && c == '@':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		}
	}
}
