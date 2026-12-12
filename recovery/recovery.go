// Package recovery generates and verifies single-use recovery codes: the
// fallback for a subject who cannot use their second factor, such as TOTP or
// WebAuthn. The application checks a code after successful primary
// authentication, in place of that factor.
//
// A code is 25 characters of Crockford's Base32 in lower case, shown in five
// groups of five. It carries 125 bits of randomness, so the store keeps a
// domain-separated SHA-256 digest of it, without a salt or a slow hash.
// Applications own storage, throttling, how many codes to issue and when to
// issue them again.
package recovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// ErrInvalid indicates a malformed, unknown, used or replaced code.
var ErrInvalid = errors.New("recovery: invalid code")

const (
	// alphabet is Crockford's Base32 in lower case: no i, l, o or u.
	alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	// codeSize is the number of alphabet characters in a code.
	codeSize = 25
	// groupSize is the number of characters between hyphens in a shown code.
	groupSize = 5
	// maxCount is the largest number of codes from one Generate call.
	maxCount = 64
	// maxInput bounds the length in bytes of a code passed to Verify.
	maxInput = 256
)

// Key is the domain-separated SHA-256 digest of a code. Store it instead of
// the code: it cannot be presented as the code it was derived from.
type Key [sha256.Size]byte

// Store consumes a subject's unused codes. Backend errors must be distinct
// from ErrInvalid.
type Store interface {
	// Consume atomically checks that subject has an unused code with this key
	// and marks it as used, for example with one conditional update. Of two
	// concurrent presentations of the same code exactly one succeeds. No
	// such code, including a used or replaced one or another subject's,
	// returns ErrInvalid. Consumes must serialize with the subject's other
	// consumes, reissues and revocations. Issuing new codes replaces all of
	// the subject's earlier codes: delete them or mark them as invalid, so
	// that Consume no longer matches them.
	Consume(ctx context.Context, subject string, key Key) error
}

// Verifier checks and consumes codes for the configured application.
type Verifier struct {
	store Store
}

// New creates a verifier over the application's store.
func New(store Store) (*Verifier, error) {
	if store == nil {
		return nil, errors.New("recovery: store is required")
	}
	return &Verifier{store: store}, nil
}

// Generate returns n fresh codes for display and their keys for storage, in
// the same order. n must be between 1 and 64. Show the codes to the user
// once and store only the keys.
func Generate(n int) (codes []string, keys []Key, err error) {
	if n < 1 || n > maxCount {
		return nil, nil, errors.New("recovery: invalid count")
	}
	codes = make([]string, 0, n)
	keys = make([]Key, 0, n)
	seen := make(map[Key]struct{}, n)
	for len(codes) < n {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, err
		}
		plain := encode(raw)
		key := digest(plain[:])
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		codes = append(codes, format(plain))
		keys = append(keys, key)
	}
	return codes, keys, nil
}

// Verify consumes code for subject, as established by successful primary
// authentication. Spaces, hyphens and letter case in code are ignored, and
// i, l and o are read as 1, 1 and 0. Only nil means success. Callers must
// limit attempts and may issue a session only after all policy checks
// succeed. A later session issuance failure does not undo consumption.
func (v *Verifier) Verify(ctx context.Context, subject, code string) error {
	if v == nil || v.store == nil {
		return errors.New("recovery: uninitialized verifier")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if subject == "" {
		return ErrInvalid
	}
	plain, ok := normalize(code)
	if !ok {
		return ErrInvalid
	}
	if err := v.store.Consume(ctx, subject, digest(plain[:])); err != nil {
		return fmt.Errorf("recovery: consume code: %w", err)
	}
	return nil
}

// encode maps the first 125 bits of raw to alphabet characters.
func encode(raw [16]byte) [codeSize]byte {
	var out [codeSize]byte
	var acc uint
	bits, n := 0, 0
	for _, b := range raw {
		acc = acc<<8 | uint(b)
		bits += 8
		for bits >= 5 && n < codeSize {
			bits -= 5
			out[n] = alphabet[acc>>bits&31]
			n++
		}
	}
	return out
}

// format separates the groups of a code with hyphens.
func format(plain [codeSize]byte) string {
	out := make([]byte, 0, codeSize+codeSize/groupSize-1)
	for i, c := range plain {
		if i > 0 && i%groupSize == 0 {
			out = append(out, '-')
		}
		out = append(out, c)
	}
	return string(out)
}

// normalize removes ASCII white space and hyphens from code, lowers its
// letters and applies Crockford's substitutions. It reports false unless
// exactly codeSize alphabet characters remain.
func normalize(code string) ([codeSize]byte, bool) {
	var out [codeSize]byte
	if len(code) > maxInput {
		return out, false
	}
	n := 0
	for i := range len(code) {
		c := code[i]
		switch c {
		case ' ', '\t', '\n', '\r', '\v', '\f', '-':
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch c {
		case 'i', 'l':
			c = '1'
		case 'o':
			c = '0'
		}
		valid := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' && c != 'u'
		if !valid || n == codeSize {
			return out, false
		}
		out[n] = c
		n++
	}
	return out, n == codeSize
}

// digest returns the key of a normalized code.
func digest(plain []byte) Key {
	return sha256.Sum256(append([]byte("authlume-recovery\x00"), plain...))
}
