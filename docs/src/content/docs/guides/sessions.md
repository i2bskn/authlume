---
title: Sessions
description: Issue, read and revoke server-backed sessions carried in a cookie or the Authorization header, set lifetimes, require fresh authentication and configure the cookie.
---

The `session` package manages server-backed sessions. The client holds a random session ID, and everything else is state in a store that the application provides. `session.Manager` carries the ID in a cookie, and `session.Bearer` carries it in the `Authorization` header. Both are independent of how the user authenticated: call `Issue` only after the application's whole login policy is complete, including any second factor.

To choose the configuration for where the pages, the API and the clients run, see [Deployments](/authlume/guides/deployments/).

## Create a manager

```go
sessions, err := session.New(session.NewMemoryStore(), session.Config{})
if err != nil {
	return err
}
```

`session.NewMemoryStore` serves one process and loses its sessions on restart. For more than one instance, or to keep sessions across restarts, implement [`session.Store`](#implement-a-store).

## Issue, read and log out

The examples on this page use the cookie `Manager`. [Carry the ID in a header](#carry-the-id-in-a-header) shows the same calls on `Bearer`.

```go
// After a complete login:
if err := sessions.Issue(w, r, subject); err != nil {
	// session.ErrInvalid: the request carried a malformed or duplicate session
	// cookie. Any other error: the store failed. No cookie was written.
}

// In a protected handler:
state, err := sessions.Read(r)
if errors.Is(err, session.ErrInvalid) {
	// Not signed in: missing, malformed, expired or revoked.
}
// state.Subject is the signed-in user.

// On logout, from a CSRF-protected POST:
err = sessions.Logout(w, r)
```

`Issue` always creates a new session ID and removes the session the browser presented, so the ID changes at every login. `Logout` deletes the server state before clearing the session cookie, and an error from the store means the logout did not happen.

To end a session without its browser, for example from an administration screen, call `sessions.Revoke(ctx, key)` with the `Key` of a `State`. Ending every session of one user needs an index by subject in the application's store.

## Lifetimes

| Setting | Default | Meaning |
| --- | --- | --- |
| `Config.Idle` | 24 hours | Time since the last recorded user action |
| `Config.Absolute` | 7 days | Time since the login, whatever the activity |

A zero value selects the default for that field. Both must be positive and `Idle` must not exceed `Absolute`. An application that prefers fewer logins can set longer values.

```go
sessions, err := session.New(store, session.Config{
	Idle:     7 * 24 * time.Hour,
	Absolute: 30 * 24 * time.Hour,
})
```

Only `Touch` moves the idle deadline. `Read` never does.

```go
state, err := sessions.Touch(r) // a route that represents an intentional user action
state, err = sessions.Read(r)   // polling, prefetch, keepalive and every other request
```

The application decides which routes are user actions. Do not let a request header or a query parameter choose, because then a background script can keep a session alive. The absolute deadline always applies.

## Require fresh authentication

Before a sensitive action, such as changing a password or exporting data, check how long ago the user authenticated.

```go
state, err := sessions.RequireFresh(r, 15*time.Minute)
if errors.Is(err, session.ErrReauthenticationRequired) {
	// The session is valid but the login is too old. Authenticate the same
	// subject again under the current policy, then issue a new session.
}
```

Activity does not refresh the authentication time. Only a new authentication does.

### After a login at another system

`Issue` records the current time as the authentication time. That is right when the application has just verified the user itself, for example with a password. An OpenID Connect provider with a live single sign-on session completes a login without asking the user for anything, so the user may have authenticated hours earlier. After such a login, pass the time that the provider reports.

```go
err := sessions.IssueWithAuthTime(w, r, subject, authTime)
```

- **Use it for every login at that system.** If one route still calls `Issue`, signing in there again makes the session fresh without a new authentication.
- **Pass the zero time when the authentication time is unknown.** The session is valid, and `RequireFresh` always returns `session.ErrReauthenticationRequired` for it.
- **The lifetimes do not change.** `Idle` and `Absolute` count from the moment the session is issued.

[OpenID Connect](/authlume/guides/oidc/#issue-the-session) shows the callback and how to make the provider authenticate the user again.

## Cookie name and attributes

The cookie always has `Path=/` and `HttpOnly`. The other attributes come from `session.Config`.

| Setting | Default | Effect |
| --- | --- | --- |
| `Domain` | Empty: a host-only cookie | Sets the `Domain` attribute, so that every host under the domain receives the cookie |
| `SameSite` | `http.SameSiteLaxMode` | `http.SameSiteStrictMode` and `http.SameSiteNoneMode` are also accepted |
| `Partitioned` | `false` | Adds the `Partitioned` attribute |
| `AllowHTTP` | `false` | Issues the cookie without `Secure` |
| `CookieName` | Depends on `Domain` and `AllowHTTP` | See the next table |

| `Domain` | `AllowHTTP` | Default name | A custom name |
| --- | --- | --- | --- |
| Empty | `false` | `__Host-authlume` | Starts with exactly `__Host-` and has a nonempty suffix |
| Set | `false` | `__Secure-authlume` | Starts with exactly `__Secure-` and has a nonempty suffix |
| Empty or set | `true` | `authlume` | Does not start with `__` |

Every name must also be a valid HTTP cookie name. `New` returns an error for any other combination.

- **`Domain`** is lowercased. A leading or trailing dot, a single label such as `localhost` and an IP address are rejected. `New` does not check whether the domain is a public suffix, and browsers reject a cookie for one.
- **`SameSite: http.SameSiteNoneMode`** and **`Partitioned`** require `Secure`, so `New` rejects them together with `AllowHTTP`. Use `Partitioned` with `SameSite=None`.
- **`AllowHTTP`** is for an app that is served over plain HTTP. Many browsers, but not all, accept a `Secure` cookie from `http://localhost`. Browsers do not keep one from a host name inside a private network that is reached over HTTP, and that is where this setting is needed. A name that starts with `__` is rejected because browsers reserve such names for cookie prefixes and drop a prefixed cookie that lacks `Secure`.

Each looser setting gives something up. [Deployments](/authlume/guides/deployments/#what-each-option-gives-up) lists what, and what the application does instead.

### Apps sharing a host

Set `session.Config{CookieName: "__Host-inventory"}` to give an app its own cookie. Use a separate store, or a separate namespace in the store, for each app with independent authentication. Without `Domain`, a cookie travels across paths and ports on the same host, so put mutually untrusted apps on separate hosts. With `Domain`, every host under the domain receives the cookie, so include only hosts that the application controls.

## Carry the ID in a header

`session.Bearer` carries the session ID in the `Authorization` header with the Bearer scheme, for clients that keep no cookies, such as mobile apps, CLIs and other servers.

```go
tokens, err := session.NewBearer(store, session.BearerConfig{})
if err != nil {
	return err
}

// After a complete login:
token, err := tokens.Issue(r, subject)
// Return token.Value, the bearer token, and token.Expires, the absolute
// expiry, to the client. Issue writes nothing to the response.

// In a protected handler:
state, err := tokens.Read(r)

// On logout:
err = tokens.Logout(r)
```

`BearerConfig` has `Idle`, `Absolute` and `Now` with the same defaults and rules as `Config`. `Touch`, `RequireFresh` and `Revoke` work as on `Manager`, and so does `IssueWithAuthTime(r, subject, authTime)`, which returns a token like `Issue`. The client sends `Authorization: Bearer <token>`. The scheme is matched without regard to case, and one or more spaces separate it from the token.

| The request carries | `Issue`, `IssueWithAuthTime` | `Read`, `Touch`, `RequireFresh` | `Logout` |
| --- | --- | --- | --- |
| No `Authorization` header, or another scheme such as `Basic` | Starts a session without replacing one | `session.ErrInvalid` | Does nothing and succeeds |
| The Bearer scheme without exactly one well-formed session ID, or more than one `Authorization` header | `session.ErrInvalid`, and the store is unchanged | `session.ErrInvalid` | `session.ErrInvalid` |
| The Bearer scheme with a well-formed session ID | Replaces that session | Validates it | Revokes it |

- **No cookies.** `Bearer` never reads or writes cookies, so a browser never attaches the token by itself and the routes need no CSRF protection.
- **Sharing a store.** A `Manager` and a `Bearer` on the same store accept each other's session IDs. The lifetimes of a session are those of the side that issued it. [Deployments](/authlume/guides/deployments/#share-sessions-with-browsers) shows a route that accepts both.
- **Token storage.** The token is the credential. The client keeps it in the Keychain or the Android Keystore, the operating system's credential store or a file readable only by the user, or in memory in a browser. Keep the `Authorization` header out of logs.

The [bearer example](https://github.com/i2bskn/authlume/tree/main/examples/bearer) is a runnable API that returns the token in a JSON body.

## Recover an unreadable cookie

This section applies to the cookie `Manager`. Its `Read`, `Touch`, `RequireFresh`, `Issue`, `IssueWithAuthTime` and `Logout` all return `session.ErrInvalid` for a malformed cookie or for two cookies with the session's name, and change nothing. A browser can be left in that state by an older deployment, by another app on the host or, with `Domain`, by another host under the domain. Offer an explicit recovery form for it.

```go
// A CSRF-protected POST handler:
err := sessions.ResetInvalidCookie(w, r)
switch {
case errors.Is(err, session.ErrCookieWellFormed):
	// The cookie is readable. Use the normal logout instead.
case err == nil:
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
```

The reset clears the app's cookie at `Path=/` with the manager's own `Domain`, `SameSite` and `Partitioned` attributes, which is a host-only cookie by default. It never touches the store, so a session record that exists on the server stays until it expires or is revoked. The user signs in again under the current policy. If a legacy cookie with a different path or domain persists, the user has to remove that cookie in the browser settings.

`Bearer` has no reset and no `session.ErrCookieWellFormed`. A browser can hold several cookies of one name and sends them all, and only the server can clear them. A bearer token is chosen and sent by the client itself, so a client whose token is rejected discards it and signs in again.

The [sample handler](https://github.com/i2bskn/authlume/blob/main/examples/web/main.go) includes the recovery form and route.

## Implement a store

A store has three operations. Each must be atomic, and operations on the same key must be linearizable across processes.

| Method | Contract |
| --- | --- |
| `Replace(ctx, previous, next)` | Insert `next` and remove `previous`, if given, in one step. An unknown `previous` is allowed. A collision on the new key fails and leaves `previous` in place. |
| `Use(ctx, key, now, touch)` | Check both deadlines and return `session.ErrInvalid` for a missing or expired record. With `touch`, move the last activity to the later of `now` and the stored value. Never recreate a missing record. |
| `Delete(ctx, key)` | Remove the record. Succeed when it is already gone. |

- The key is the SHA-256 digest of the session ID. The ID itself never reaches the store.
- Store `AuthenticatedAt` as given. It can be earlier or later than the insertion, or the zero time when it is unknown. Do not let the database replace the zero time with a default such as the current time, because `RequireFresh` would then accept the session.
- A record is expired when `now` is equal to or later than a deadline.
- Return a backend failure as an error distinct from `session.ErrInvalid`, so the application can report the service as unavailable instead of signing the user out.
- Remove expired records on a schedule. `Use` may also remove the ones it finds.

The [design notes](/authlume/reference/design/) give the reasons behind these rules.
