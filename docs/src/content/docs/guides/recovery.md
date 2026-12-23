---
title: Recovery codes
description: Issue single-use codes that stand in for a second factor the user cannot use.
---

The `recovery` package generates and verifies single-use recovery codes. A user who cannot use their second factor, such as a lost phone with the [TOTP](/authlume/guides/totp/) app or a lost [WebAuthn](/authlume/guides/webauthn/) key, enters one of them instead.

A recovery code replaces the second factor only. Accept it after the primary method has identified the subject, and never as a way to sign in on its own.

Storage, rate limits, how many codes to issue and when to issue them again belong to the application.

## Issue codes

Generate the codes when the user enrolls a second factor, or asks for new codes after recent authentication.

```go
codes, keys, err := recovery.Generate(10) // between 1 and 64
if err != nil {
	return err
}
```

`codes` and `keys` are in the same order. Store the keys as the subject's unused codes and show the codes to the user once. Do not store or log the codes: a key cannot be presented as the code it was derived from.

Issuing new codes replaces the subject's earlier ones. Delete the old keys or mark them as invalid in the transaction that stores the new keys.

## Verify a code

Implement `recovery.Store` over the stored keys and create a verifier.

```go
verifier, err := recovery.New(store)
if err != nil {
	return err
}
```

After the primary method succeeds and the user chooses to use a recovery code, pass the verified subject and the submitted code.

```go
err := verifier.Verify(r.Context(), subject, code)
switch {
case err == nil:
	// The code is consumed. Issue the session.
case errors.Is(err, recovery.ErrInvalid):
	// Malformed or wrong code, or one that was already used or replaced.
default:
	// The store failed.
}
```

Limit attempts per account across logins, together with the attempts on the second factor it replaces. If issuing the session fails after a successful `Verify`, the code is already consumed and the user needs another one.

As with the other second factors, keep the verified subject in a server-side login transaction bound to the client, and do not trust a subject that the client sends back.

## Code format

A code is 25 characters of Crockford's Base32 in lower case, shown in five groups of five.

```text
7k2qd-0m9xa-hw4tz-c81ne-vp35r
```

The alphabet is `0123456789abcdefghjkmnpqrstvwxyz`, without `i`, `l`, `o` and `u`. A code carries 125 bits of randomness, so the key is a SHA-256 digest of the code with a fixed prefix, without a salt or a slow hash.

`Verify` accepts the code as a person types it:

- Spaces, tabs, line breaks and hyphens are ignored, wherever they are.
- Upper and lower case are the same.
- `i` and `l` are read as `1`, and `o` as `0`.

Anything else is `recovery.ErrInvalid` without a call to the store, including the letter `u`, input longer than 256 bytes and full-width characters. Ask the user to enter the code in half-width characters.

## Implement the store

```go
type Store interface {
	// Consume atomically marks the unused code of subject with this key as
	// used, or returns ErrInvalid when there is none.
	Consume(ctx context.Context, subject string, key Key) error
}
```

`Consume` can be one conditional update that matches the subject, the key and an unused row. Exactly one changed row means success, and anything else is `recovery.ErrInvalid`.

```sql
UPDATE recovery_codes
SET used_at = $3
WHERE subject = $1 AND key = $2 AND used_at IS NULL
```

- Make the check and the update one atomic operation. Of two concurrent presentations of the same code, exactly one succeeds.
- Return `recovery.ErrInvalid` for a key that is not the subject's, is already used or was replaced.
- Serialize a consume with the subject's other consumes, reissues and revocations.
- Share the store between instances. Single use is only as wide as the store.
- Return a backend failure as an error distinct from `recovery.ErrInvalid`.

## What the application owns

- **Rate limits.** Count failed attempts per account and slow down or lock.
- **When to issue.** How many codes a user gets, when to show how many are left and when to issue new ones.
- **After a recovery.** Whether a login with a recovery code must lead to enrolling a new second factor, and whom to notify.
- **Recovery without codes.** A user who lost both the second factor and the codes needs the application's own verified procedure.
