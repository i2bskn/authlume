---
title: OpenID Connect
description: Sign a browser in with an OpenID Connect issuer and link the verified identity to a local account.
---

The `oidc` package signs a browser in with one configured OpenID Connect issuer, using the authorization code flow with PKCE, and returns a verified external identity. The application owns account linking, enrollment, additional authentication and the issuing of sessions.

## Provider requirements

- Discovery, on a separate trusted HTTPS host, or over plain HTTP with [`AllowHTTP`](#plain-http)
- The authorization code flow with S256 PKCE
- A confidential client that authenticates with `client_secret_basic`
- ID tokens with one audience, the registered client ID, and integer Unix timestamps
- ID tokens signed with RS256, unless [`SigningAlgs`](#signature-algorithms) says otherwise

If discovery advertises the authorization response issuer parameter, the callback must include it.

## Set up

```go
client, err := oidc.New(ctx, oidc.Config{
	Issuer:       "https://id.example.com",
	ClientID:     clientID,
	ClientSecret: clientSecret,
	RedirectURL:  "https://app.example.com/callback",
}, oidc.NewMemoryStore())
if err != nil {
	return err
}
```

Construct one client per issuer and registration, and reuse it across requests. Register a distinct callback URL for each issuer. `RedirectURL` is a dedicated HTTPS URL without a query string, or an http one with [`AllowHTTP`](#plain-http).

`oidc.NewMemoryStore` serves one process. Several instances need a shared `oidc.Store` whose `Take` consumes a pending login exactly once, keeps its records confidential and cleans up expired ones.

### Plain HTTP

By default `Issuer`, `RedirectURL` and the provider's authorization, token and JWKS endpoints must be HTTPS URLs, so a mistyped scheme fails in `New`. Set `AllowHTTP: true` to accept `http` for `Issuer` and `RedirectURL` as well, for a provider or an application that is reached without TLS: on a loopback address, or inside a private network whose transport is already protected. The package does not look at the host, so the application decides where plain HTTP is acceptable.

The endpoints from discovery may use `http` only when `Issuer` does. With an https issuer they must stay HTTPS, so a discovery document cannot make the client send its secret and the authorization code in the clear. Every other rule for these URLs is unchanged. Over plain HTTP the client secret, the authorization code and the ID token travel unencrypted. [Deployments](/authlume/guides/deployments/#6-local-development-over-http) shows the matching session configuration.

## Start and complete a login

Mount `Begin` on a CSRF-protected POST route on the same scheme and host as `RedirectURL`, and `Complete` at the registered GET callback. Protect the start route even before a session exists.

```go
mux.HandleFunc("POST /login/oidc", func(w http.ResponseWriter, r *http.Request) {
	if err := client.Begin(w, r); err != nil {
		http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
	}
})

mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
	identity, err := client.Complete(w, r)
	switch {
	case errors.Is(err, oidc.ErrInvalid):
		// The login is invalid or incomplete. Offer to start again.
		return
	case err != nil:
		// oidc.ErrProviderUnavailable, a store failure or a canceled request.
		return
	}
	// identity.ID is the verified pair of issuer and subject.
})
```

Keep callback URLs, codes, cookies, ID tokens and transaction secrets out of logs, and redirect promptly after success.

### The login cookie

`Begin` binds the pending login to the browser with a cookie. `Complete` reads it, and clears it once the pending login is consumed. It is named `__Host-authlume-oidc-<hash>` and carries `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/` and a ten-minute `Max-Age`. With an `http` `RedirectURL` it is named `authlume-oidc-<hash>` and has no `Secure`. Its `Domain` and `SameSite` cannot be changed.

The cookie is host-only, so `Begin` has to run on the host of `RedirectURL`. The provider returns the browser to the callback with a top-level navigation, so the `Lax` cookie is sent even when the sign-in started from a frontend on another site. The session that the callback then issues is not always usable from such a frontend: see [layout 4 in Deployments](/authlume/guides/deployments/#4-a-frontend-on-a-different-registrable-domain).

## Link the identity to an account

Look up `identity.ID` by the exact, case-sensitive pair of issuer and subject.

- **A matching email grants nothing.** Not even a verified one links an external identity to an existing account.
- **An unknown pair needs an explicit policy.** The application may decline, create a new account under its enrollment rules, or link to a specific existing account after fresh local authentication and a confirmation bound to that account and browser.
- **Persist the binding atomically** with a uniqueness constraint. On a conflict, read the winning binding again before proceeding.

## Apply the account's policy

Apply the local account's current authentication policy before issuing a session. When the account requires MFA, either complete the application's own second factor, or accept the provider's assurance explicitly.

```go
a := identity.Assurance
if a.ACR == acceptedACR && time.Since(a.AuthTime) < 5*time.Minute {
	// The issuer's documented guarantee for this ACR, and its freshness,
	// satisfy the local requirement.
}
```

The presence of a claim proves nothing by itself. Check the signed value against what this exact issuer documents for it. Only the branch that satisfies the policy issues a session.

## Issue the session

Pass the provider's authentication time to the session.

```go
err := sessions.IssueWithAuthTime(w, r, subject, identity.Assurance.AuthTime)
```

A provider with a live single sign-on session completes a login without asking the user for anything. `sessions.Issue` records the current time, so after such a login [`RequireFresh`](/authlume/guides/sessions/#require-fresh-authentication) would accept an authentication that is hours old, and anyone who gets hold of the browser for a moment could pass the check by signing in again. Use `IssueWithAuthTime` in every callback.

- **`AuthTime` is zero when the ID token has no `auth_time` claim.** A provider may leave the claim out unless the login requests a maximum age. The session is valid, but `RequireFresh` always asks for a new authentication.
- **After a second factor of the application's own**, the provider's time is still the strict choice. Call `sessions.Issue` there only when that factor alone is enough for the sensitive actions.

## Read other claims

List additional scopes in `Config.Scopes` and read the claims of the verified ID token from `identity.Claims`. `openid` is always requested and is not listed.

```go
client, err := oidc.New(ctx, oidc.Config{
	// ...
	Scopes: []string{"email"},
}, store)

// After a successful Complete:
email, ok := identity.Claims.Text("email")
verified, isBool := identity.Claims.Bool("email_verified")
if !ok || !isBool || !verified {
	// This issuer did not assert a verified address. Decline, or fall back to
	// the application's own verification.
}
```

- `Text` and `Bool` return a value only when the claim has that JSON type. The string `"true"` is not true. Check both results of `Bool`.
- Read any other claim from `identity.Claims[name]` with `json.Unmarshal`. Decoding into a struct folds the case of field names and lets `null` through, so decode a single value, not the whole map into a struct.
- Claims come from the ID token only. The package does not call the UserInfo endpoint, so a provider that returns a claim only there does not supply it. It does not send the `claims` request parameter.
- Scopes only change what the ID token contains. The access token is discarded, `offline_access` is refused, and the list is not compared with the provider's metadata: a scope the provider rejects makes every login fail with `oidc.ErrInvalid`.
- What a claim means depends on the issuer. Check what this exact issuer guarantees for `email_verified`, and read issuer-specific claims such as Google's `hd` the same way.
- The rule in [Link the identity to an account](#link-the-identity-to-an-account) is unchanged: a matching address never links an identity to an existing account. Use claims to decide whether to accept an unknown issuer and subject pair, at the first sign-in. On later sign-ins the account is found by issuer and subject alone.
- Claims can contain personal data, so `Claims` prints as a count, in logs and as JSON. An `Identity` that is stored as JSON loses its claims and cannot be decoded again. Read the claims you need and store only those.

## Ask the provider for more

`BeginWithOptions` sends constraints chosen by trusted application policy.

```go
maxAge := int64(300)
err := client.BeginWithOptions(w, r, oidc.AuthorizationOptions{
	MaxAgeSeconds: &maxAge,                // requires a signed auth_time at most this old
	ACRValues:     []string{acceptedACR},  // ordered preferences
	Prompt:        "login",                // or none, consent, select_account
})
```

- A maximum age requires the signed `auth_time` claim and is checked at the callback. Zero requires authentication at or after the start of this login.
- An ACR preference or a login prompt is a request, not proof. Check the actual signed ACR afterwards.
- A shared store must round-trip `StartedAt` and `MaxAgeSeconds`, including the difference between absent and zero. Upgrade every callback handler and store before enabling freshness requests.

### Authenticate again before a sensitive action

When `RequireFresh` returns `session.ErrReauthenticationRequired`, start a login with a maximum age of zero from a CSRF-protected POST route.

```go
maxAge := int64(0)
err := client.BeginWithOptions(w, r, oidc.AuthorizationOptions{MaxAgeSeconds: &maxAge})
```

The provider has to authenticate the user again, and the callback checks that with the signed `auth_time`. It then issues the session as for every other login, and the sensitive action calls `RequireFresh` again.

- **Act for the subject that `RequireFresh` returns.** The user can sign in as somebody else at the provider.
- **`Prompt: "login"` does not replace the maximum age.** The provider can ignore it, and it does not make the `auth_time` claim required.
- **A provider that does not support `max_age`** can make such logins fail with `oidc.ErrInvalid`. Verify a factor of the application's own instead, for the subject that `sessions.Read` returns, then call `sessions.Issue`.

## Return the browser where it started

`AuthorizationOptions.AppData` carries an opaque value, such as the page to show after sign-in, from the start of a login to its callback. It is kept in the server-side transaction, so it never reaches the browser or the provider. `CompleteWithAppData` returns it, only after a successful login.

```go
// At the start route, after validating the requested path.
err := client.BeginWithOptions(w, r, oidc.AuthorizationOptions{AppData: []byte(returnTo)})

// At the callback.
identity, data, err := client.CompleteWithAppData(w, r)
if err == nil {
	returnTo := string(data)
	// Validate returnTo again before redirecting to it.
}
```

- `AppData` is limited to `oidc.MaxAppData` (16 KiB). A larger value makes `BeginWithOptions` fail before anything is stored.
- The value is copied when the login starts. A failed login returns nil.
- The value is only as trustworthy as the code that stored it. Validate it again before use, for example when the rules for allowed paths change between start and callback.
- A shared store must round-trip `AppData`. Upgrade every callback handler and store before starting logins with it.

## Signature algorithms

By default only RS256 is accepted. List the algorithms to accept in `Config.SigningAlgs`.

```go
SigningAlgs: []oidc.SigningAlg{oidc.ES256, oidc.EdDSA},
```

| Value | Algorithm |
| --- | --- |
| `oidc.RS256` | RSASSA-PKCS1-v1_5 with SHA-256 |
| `oidc.PS256` | RSASSA-PSS with SHA-256 |
| `oidc.ES256` | ECDSA with P-256 and SHA-256 |
| `oidc.EdDSA` | Ed25519 |

An ID token signed with an algorithm that is not listed is rejected, including RS256 when the list omits it. The list is not compared with the provider's metadata, so listing only algorithms the provider does not use makes every login fail.

## Errors and operations

| Situation | Result |
| --- | --- |
| Invalid credentials, rejected claims, a missing or expired pending login | `oidc.ErrInvalid` |
| A token endpoint failure, a network error, or an oversized or non-200 response while fetching keys | `oidc.ErrProviderUnavailable` |
| A malformed key document returned with HTTP 200 | An invalid login |
| The request's context was canceled | The context's error |

- Discovery runs once in `New` with the given context. Signing keys are refreshed through a shared cache with the client's own time-bounded HTTP client. Discovery and key responses are limited to 1 MiB.
- A pending login expires after ten minutes. Each browser has one pending login per client, and a new start replaces it.
- An unmatched or failed lookup keeps the browser's cookie, so that another pending login can still finish.
- The token's `nbf`, and its `auth_time` when a maximum age is requested, are compared with the server clock without tolerance. Keep the server clock synchronized.
- Limit login starts per client and overall.
- Keep mutually untrusted applications on separate hosts. When the session cookie has a `Domain`, every host under it receives the session, so keep untrusted applications outside that domain.

## Try the example

The [OpenID Connect login example](https://github.com/i2bskn/authlume/tree/main/examples/oidc) runs the flow over HTTPS on a loopback address against a provider you register it with, or over plain HTTP with `-http`. Its README shows how to start it.

`go test -race ./oidc ./examples/oidc` drives the same flow against a local signed test issuer.
