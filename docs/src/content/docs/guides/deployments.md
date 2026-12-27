---
title: Deployments
description: Configure sessions, OpenID Connect and WebAuthn for where the pages, the API and the clients run, and what each looser option gives up.
---

The defaults fit an application whose pages and API share one HTTPS host: the session ID travels in a host-only `__Host-` cookie with `SameSite=Lax`. Other layouts need a looser setting. Each one is an explicit option, and [the table at the end](#what-each-option-gives-up) lists what it gives up and what the application does instead.

| Layout | Session | Section |
| --- | --- | --- |
| Web and API on the same host | `session.Config{}` | [1](#1-web-and-api-on-the-same-host) |
| Web and API on different hosts of the same site | `session.Config{}` on the API host | [2](#2-web-and-api-on-different-hosts-of-the-same-site) |
| A web server on another host that also reads the session | `session.Config{Domain: ...}` | [3](#3-a-web-server-on-another-host-that-also-reads-the-session) |
| A frontend on a different registrable domain | `SameSite: http.SameSiteNoneMode` with `Partitioned`, or `session.Bearer` | [4](#4-a-frontend-on-a-different-registrable-domain) |
| Mobile apps, CLIs and server-to-server | `session.Bearer` | [5](#5-mobile-apps-clis-and-server-to-server) |
| Local development over HTTP | `AllowHTTP` in `session`, `oidc` and `webauthn` | [6](#6-local-development-over-http) |

A site is a registrable domain, such as `example.com`, together with the scheme. `app.example.com` and `api.example.com` are different hosts of the same site. `app.example.net` is on a different site.

## 1. Web and API on the same host

```go
sessions, err := session.New(store, session.Config{})
if err != nil {
	return err
}
handler := http.NewCrossOriginProtection().Handler(mux)
```

The cookie is named `__Host-authlume`, has no `Domain` attribute and carries `Path=/`, `Secure`, `HttpOnly` and `SameSite=Lax`. Protect every state-changing route against CSRF, including login before a session exists. No CORS headers are needed.

## 2. Web and API on different hosts of the same site

The pages are served from `app.example.com` and call the API on `api.example.com` with `fetch` and `credentials: "include"`. The API issues the session, so the cookie is host-only for `api.example.com` and the configuration is the default.

```go
sessions, err := session.New(store, session.Config{})
if err != nil {
	return err
}
csrf := http.NewCrossOriginProtection()
if err := csrf.AddTrustedOrigin("https://app.example.com"); err != nil {
	return err
}
handler := csrf.Handler(mux)
```

- **CSRF.** `http.NewCrossOriginProtection` rejects a state-changing request with `Sec-Fetch-Site: same-site`, so add the frontend's exact origin with `AddTrustedOrigin`.
- **CORS.** The API answers the frontend's requests, including the preflight, with `Access-Control-Allow-Origin` set to the exact frontend origin and `Access-Control-Allow-Credentials: true`. Authlume does not send CORS headers.
- **Sign-in.** Issue the session on the API host, so that the cookie belongs to it. An `oidc` callback is a top-level navigation and works the same way: register a callback URL on the API host and redirect to the frontend afterwards.

## 3. A web server on another host that also reads the session

The frontend's own server, such as a Next.js server on `app.example.com`, has to read the session that the API on `api.example.com` issued. A host-only cookie never reaches it, so set `Domain`.

```go
store := newSharedStore() // the application's session.Store
sessions, err := session.New(store, session.Config{Domain: "example.com"})
if err != nil {
	return err
}
```

The cookie is then named `__Secure-authlume` and carries `Domain=example.com`, so the browser sends it to every host under `example.com`. A custom name must start with `__Secure-`. `New` lowercases the domain and rejects a leading or trailing dot, a single label and an IP address.

The frontend's server forwards the session to the API in one of two ways:

- **Forward the `Cookie` header.** The API reads it with the same `Manager`.
- **Send the value as a bearer token.** The server reads the `__Secure-authlume` cookie and sends `Authorization: Bearer <value>`. The API reads it with a `session.Bearer` on the same store.

```go
tokens, err := session.NewBearer(store, session.BearerConfig{})
if err != nil {
	return err
}
// In a handler that the frontend's server calls:
state, err := tokens.Read(r)
```

A `Manager` and a `Bearer` on one store accept each other's session IDs, because the ID format and its `Key` are the same. The lifetimes of a session are those of the side that issued it: `State.Idle` and `State.AbsoluteExpiry` are recorded by `Issue`, and the reading side's configuration does not change them.

- **CSRF.** The frontend's server acts on the browser's cookie, so protect its state-changing routes against CSRF too. When the browser also calls the API directly, add the frontend's origin with `AddTrustedOrigin` as in [layout 2](#2-web-and-api-on-different-hosts-of-the-same-site).
- **Trust.** Every host under the domain receives the cookie and can set a cookie of the same name. Include only hosts that the application controls. See [the table](#what-each-option-gives-up).

## 4. A frontend on a different registrable domain

The frontend runs on `app.example.net` and the API on `api.example.com`. A `SameSite=Lax` cookie is not sent on the frontend's `fetch` to the API, because the request is cross-site. There are two ways to carry the session.

### Option A: a partitioned cookie with SameSite=None

```go
sessions, err := session.New(store, session.Config{
	SameSite:    http.SameSiteNoneMode,
	Partitioned: true,
})
if err != nil {
	return err
}
csrf := http.NewCrossOriginProtection()
if err := csrf.AddTrustedOrigin("https://app.example.net"); err != nil {
	return err
}
handler := csrf.Handler(mux)
```

The cookie keeps `__Host-authlume`, `Secure` and `HttpOnly`, and adds `SameSite=None` and `Partitioned`. `SameSite=None` gives up the browser's own CSRF defense, so protect every state-changing route as above and answer CORS with credentials for the exact frontend origin.

This option has limits:

- **A partitioned cookie belongs to the top-level site of the request that set it.** It is usable from the frontend only when the frontend's page called `Issue` with a credentialed `fetch`, for example for a password or a WebAuthn sign-in done through `fetch`.
- **An `oidc` callback does not produce a usable session.** The callback is a top-level navigation on the API's site, so the session cookie it sets is partitioned under the API's site and the frontend does not see it. Without `Partitioned`, a `SameSite=None` cookie reaches the API from the frontend only in browsers that allow third-party cookies.
- **For `oidc`, put the API on the frontend's site.** Serve it as a host under the frontend's registrable domain, such as `api.example.net`, or behind a reverse proxy on the frontend's origin. That is [layout 2](#2-web-and-api-on-different-hosts-of-the-same-site). The library has no mechanism to pass the result of a callback to a frontend on another site.

### Option B: a bearer token

The frontend signs in with a `fetch` whose response returns the token in a JSON body, and sends the token in the `Authorization` header on later requests. See [layout 5](#5-mobile-apps-clis-and-server-to-server) for the code.

- **No cookie, so no CSRF.** The browser never attaches the token by itself.
- **CORS.** The API allows the `Authorization` header for the frontend's exact origin. Credentials mode is not needed.
- **Storage.** JavaScript on the page can read the token. Keep it in memory, not in `localStorage`.
- **`oidc` has the same limit as option A.** The library does not hand the result of a callback to the frontend as a token.

## 5. Mobile apps, CLIs and server-to-server

Clients outside the browser carry the session ID in the `Authorization` header with the Bearer scheme.

```go
tokens, err := session.NewBearer(store, session.BearerConfig{})
if err != nil {
	return err
}

// After a complete login:
token, err := tokens.Issue(r, subject)
// Return token.Value and token.Expires to the client, for example as JSON.

// In a protected handler:
state, err := tokens.Read(r)
```

`Bearer` never reads or writes cookies. The [bearer example](https://github.com/i2bskn/authlume/tree/main/examples/bearer) is a runnable API. The client keeps the token in the Keychain or the Android Keystore on mobile, and in the operating system's credential store or a file readable only by the user for a CLI. Keep the `Authorization` header out of logs.

### Share sessions with browsers

Create a `Manager` and a `Bearer` on the same store, and choose one per route. A route that accepts both decides by the scheme of the `Authorization` header, with the same check that `Bearer` applies:

```go
// usesBearer matches the request that session.Bearer treats as presenting a
// bearer token. Anything else, such as no header or the Basic scheme, uses the cookie.
func usesBearer(r *http.Request) bool {
	v := r.Header.Get("Authorization")
	return len(v) >= 6 && strings.EqualFold(v[:6], "Bearer") && (len(v) == 6 || v[6] == ' ' || v[6] == '\t')
}

func readSession(r *http.Request) (session.State, error) {
	if usesBearer(r) {
		return tokens.Read(r)
	}
	return sessions.Read(r)
}
```

A browser behind HTTP Basic authentication, as on a staging server, keeps sending `Authorization: Basic`, and the cookie still works. The cookie path needs CSRF protection. A page on another origin cannot switch a browser's request to the bearer path: sending an `Authorization` header cross-origin needs a CORS preflight, which the API allows only for the origins it trusts, and a request that switches without a valid token gets `session.ErrInvalid`.

## 6. Local development over HTTP

```go
sessions, err := session.New(store, session.Config{AllowHTTP: true})
if err != nil {
	return err
}
client, err := oidc.New(ctx, oidc.Config{
	Issuer:       "http://localhost:8180/realms/dev",
	ClientID:     clientID,
	ClientSecret: clientSecret,
	RedirectURL:  "http://127.0.0.1:8080/callback",
	AllowHTTP:    true,
}, oidc.NewMemoryStore())
keys, err := webauthn.NewWithConfig(webauthn.Config{
	Origins:     []string{"http://localhost:3000"},
	DisplayName: "Example App",
	AllowHTTP:   true,
}, credentials, ceremonies)
```

- **`session`.** The cookie is issued without `Secure` and named `authlume` by default. A custom name must not start with `__`. `SameSite=None` and `Partitioned` require `Secure`, so `New` rejects them together with `AllowHTTP`.
- **`oidc`.** `Issuer` and `RedirectURL` may use `http`. The provider's authorization, token and JWKS endpoints may use `http` only when `Issuer` does, so a discovery document cannot downgrade an https provider. The login cookie follows the scheme of `RedirectURL`: for an `http` callback it is issued without `Secure` and named `authlume-oidc-<hash>`. For an `https` callback it keeps the `__Host-` name and `Secure`, even with an `http` issuer.
- **`webauthn`.** An origin may use `http` only when its host is `localhost`, on any port. An IP address cannot be an RP ID, and browsers differ in how they treat subdomains of `localhost`, so `http://127.0.0.1` and `http://app.localhost` are rejected. Open the page as `http://localhost`.
- **`Bearer`** has no setting for the scheme and does not look at it.

The [OpenID Connect example](https://github.com/i2bskn/authlume/tree/main/examples/oidc) runs this way with `-http`. `AllowHTTP` in `webauthn` accepts only the name `localhost`. See [WebAuthn](#webauthn).

## WebAuthn

- **The origins of the pages.** `webauthn.New` takes one HTTPS origin and uses its hostname as the RP ID. For several origins, pass `Origins` and `RPID` to `webauthn.NewWithConfig`. Finish requires the browser's origin to match one of them exactly. Pass the origin of the page that runs the ceremony: when the frontend calls `navigator.credentials` on `app.example.net` and the API verifies, pass `https://app.example.net`, not the API's origin.
- **HTTPS, or `http://localhost` in development.** With `AllowHTTP`, `webauthn.NewWithConfig` accepts `http://localhost` on any port. An IP address such as `127.0.0.1` and a name such as `app.localhost` are rejected. Otherwise `https://localhost` works with a locally trusted certificate.
- **The ceremony handle in option A of layout 4.** When WebAuthn runs through a cross-site `fetch` and the handle is kept in a cookie, that cookie also needs `SameSite=None` and `Secure`, with `Partitioned`, to reach the API. Alternatively, return the handle in the response body and require it at Finish.
- **Passkeys across hosts of one registrable domain.** A web app on `app.example.com` and an administration screen on `admin.example.com` share passkeys when both are in `Origins` and `RPID` is the parent domain, `example.com`. Hosts on different registrable domains cannot share passkeys. Related Origin Requests are not supported.

## SameSite and cookie names

- **`SameSite=Strict` and `oidc`.** The redirect after an `oidc` callback has issued the session is still part of a navigation that started on the provider's site, so the browser does not send a `Strict` cookie and the user appears signed out. Use `Lax`, or answer the callback with a page of the application that then navigates to the destination, so that the next navigation starts on the application's own site.
- **`Partitioned` goes with `SameSite=None`.** `Lax` and `Strict` cookies are not sent in a third-party context at all.
- **Two cookies of the same name.** They make `Read`, `Touch`, `RequireFresh`, `Issue`, `IssueWithAuthTime` and `Logout` return `session.ErrInvalid`, and `ResetInvalidCookie` cannot remove the one with other attributes. This happens when:
  - `Domain` is added or removed with `AllowHTTP`, since the name stays `authlume`.
  - The value of `Domain` changes, since the `__Secure-` name stays.

  Choose a new cookie name with such a change. With the default name and without `AllowHTTP`, adding `Domain` changes the name from `__Host-authlume` to `__Secure-authlume`, so no duplicate arises.

## What each option gives up

| Option | What it gives up | What the application does |
| --- | --- | --- |
| `Domain` | The `__Host-` guarantees. Every host under the domain receives the cookie and can set one of the same name. A duplicate with another `Path` cannot be removed by `ResetInvalidCookie`. | Use a domain whose hosts are all trusted. Exclude subdomains where users can publish content. |
| `SameSite: http.SameSiteNoneMode` | The browser's CSRF defense. Browsers that block third-party cookies may not send it. | Protect every state-changing route against CSRF. Answer CORS with credentials for exact origins only. Use `Partitioned` with it. |
| `Partitioned` | One cookie across top-level sites. Each top-level site has its own cookie. | Expect a different session, or none, when the API is used from another frontend site. |
| `session.Bearer` | The `HttpOnly` protection. In a browser, JavaScript can read the token. | Keep it in the Keychain or the Keystore on mobile, in the operating system's credential store or a file readable only by the user for a CLI, and in memory in a browser, not in `localStorage`. Keep the `Authorization` header out of logs. |
| `AllowHTTP` in `session` and `oidc` | The confidentiality of the connection. | Use it only on a loopback address or inside a private network whose transport is already protected. |
| `RPID` set to a parent domain | Every host under it can start ceremonies for this RP ID. Such a host can read the user handle (the subject) from a passkey sign-in response, and can create credentials for the same RP ID that join the user's list of passkeys. Many passkey providers replace an existing discoverable credential with a new one for the same RP ID and user handle, so that host can overwrite the user's real passkey with the user handle it read and make it unusable. The response's client data carries that host's signed origin, so Finish rejects it and it cannot sign in to the real application. | Do not use a domain as the RP ID when it has subdomains where users can publish content or hosts that you do not trust. |
| `AllowHTTP` in `webauthn` | The confidentiality of the connection to other processes on the same machine. `http` is allowed only for `localhost`, so the traffic stays on the loopback interface and never leaves the machine. | Keep it out of production configuration. |

`New` does not check whether `Domain` is a public suffix, such as `co.uk` or `github.io`. Browsers reject a cookie whose `Domain` is a public suffix, so sign-in then fails in the browser.
