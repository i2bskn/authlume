# Sign in with OpenID Connect

This example links one operator-approved external identity to a local account. It runs over HTTPS, or over plain HTTP for [local development](#run-over-plain-http-for-local-development). To run it over HTTPS, register a confidential web client with the exact callback `https://127.0.0.1:8443/callback`. Use a provider on a separate trusted HTTPS host that supports discovery, RS256 ID tokens, the authorization code flow, client_secret_basic and S256 PKCE. RS256 is the default. Set `oidc.Config.SigningAlgs` to choose among RS256, PS256, ES256 and EdDSA; an ID token signed with an algorithm left off the list is rejected.

The client accepts ID tokens with one audience (the registered client ID) and integer Unix timestamps. If discovery advertises an authorization response issuer parameter, the callback must include it.

Set `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` from your registration. Set `OIDC_SUBJECT` to the exact subject assigned by that issuer for this client, and `LOCAL_ACCOUNT` to the corresponding opaque local account ID. Keep the client secret server-side. For a local test certificate and key, run the following from the repository root.

```sh
certdir=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$certdir/key.pem" -out "$certdir/cert.pem"
go run ./examples/oidc -cert "$certdir/cert.pem" -key "$certdir/key.pem"
```

Trust the local test certificate and open <https://127.0.0.1:8443/>. Sign in with the provider. The sample requires MFA by default and displays “Additional authentication required” after account resolution. To explicitly trust a provider guarantee, set `OIDC_ACCEPTED_ACR` to the exact authentication class your configured issuer defines as sufficient. The sample also requires a signed `auth_time` less than five minutes old. With required MFA and an accepted ACR configured, the example sends `acr_values` and `max_age=300` to the provider. A missing or stale signed `auth_time` fails the protocol check. The application then checks the actual ACR before issuing a session. It requests only the `openid` scope. To exercise a policy that permits this account to log in with OIDC alone, run with `-require-mfa=false`. A completed login issues a session and redirects to the account page. The session's authentication time is the provider's `auth_time`, or unknown when the ID token has none.

Run `go test -race ./oidc ./examples/oidc` to drive the HTTPS flow with a local signed test issuer. The same tests drive the `-http` flow below with an http issuer.

## Run over plain HTTP for local development

A provider that runs on your machine, such as a local Keycloak, often serves plain HTTP. Add `-http` to serve the sample at <http://127.0.0.1:8080/> without TLS. `-cert` and `-key` are then not needed. Register the exact callback `http://127.0.0.1:8080/callback` and set the other variables as above.

```sh
go run ./examples/oidc -http
```

With `-http` the sample sets `oidc.Config.AllowHTTP`, which accepts an http issuer and an http callback. The provider's authorization, token and JWKS endpoints may use http only when the issuer does: an https issuer whose discovery document lists an http endpoint is still rejected. The login cookie is issued without `Secure` and named `authlume-oidc-<hash>`. The session uses `session.Config{AllowHTTP: true, CookieName: "authlume-demo-session"}`, a cookie without `Secure`.

What this gives up: nothing on the wire is encrypted. The client secret, the authorization code, the ID token and the session cookie travel in the clear, and without `Secure` the browser also sends the cookies over plain HTTP. Use `-http` only on a loopback address or inside a private network whose transport is already protected. The package does not check the host.

## Integrate with an application

See the [documentation](https://docs.i2bskn.com/authlume/guides/oidc/).
