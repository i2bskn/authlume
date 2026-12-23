# Password and bearer token over HTTPS

This loopback example is an API for a client that keeps no cookies, such as a mobile app, a CLI or another server. It signs in one demo account with a password and returns the session ID as a bearer token in a JSON body. The client sends the token back in the `Authorization` header. The API never reads or writes cookies.

| Route | Request | Response |
| --- | --- | --- |
| `POST /login` | JSON `{"username": "...", "password": "..."}` | 200 with `{"token": "...", "expires_at": "<RFC 3339>"}`, or 401 |
| `GET /me` | `Authorization: Bearer <token>` | 200 with `{"subject": "demo"}`, or 401 with `WWW-Authenticate: Bearer` |
| `POST /logout` | `Authorization: Bearer <token>` | 204, or 401 for a malformed header |

A login that carries a valid token replaces that session with the new one. `expires_at` is the absolute expiry of the session. The idle deadline can end it earlier. The sample handles no second factor: with `-require-mfa`, a correct password returns 401 and no token.

## Run the example

Use Go 1.26 or later, Bash, OpenSSL and curl. Generate a localhost certificate and set a demo password.

```bash
certdir=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$certdir/key.pem" -out "$certdir/cert.pem"
read -rs -p 'Demo password: ' AUTHLUME_PASSWORD
echo
export AUTHLUME_PASSWORD
go run ./examples/bearer -cert "$certdir/cert.pem" -key "$certdir/key.pem"
```

In another shell, with the same `certdir`, sign in and call the API. The login reads the password from the environment so that it stays out of the shell history.

```bash
token=$(jq -n --arg p "$AUTHLUME_PASSWORD" '{username: "demo", password: $p}' |
  curl -sS --cacert "$certdir/cert.pem" -H 'Content-Type: application/json' \
    --data-binary @- https://127.0.0.1:8447/login | jq -r .token)
curl -sS --cacert "$certdir/cert.pem" -H "Authorization: Bearer $token" https://127.0.0.1:8447/me
curl -sS --cacert "$certdir/cert.pem" -H "Authorization: Bearer $token" -X POST https://127.0.0.1:8447/logout
```

The login uses jq to build and read the JSON. After the logout, `/me` returns 401 for the same token. Run `go test -race ./examples/bearer` to drive the same handler over HTTPS.

## Keep the token secret

The token is the session's credential: whoever holds it is signed in until it expires or is revoked. The browser's `HttpOnly` protection does not apply to it, so the client chooses where it is kept.

- A mobile app keeps it in the Keychain or the Android Keystore.
- A CLI keeps it in the operating system's credential store, or in a file readable only by the user.
- A browser frontend keeps it in memory and avoids `localStorage`, which any script on the page can read.
- Keep the `Authorization` header out of logs on the client, the server and any proxy in between.

The API has no CSRF protection because it uses no cookies: a browser never attaches the token to a request on its own. A browser frontend on another origin needs CORS headers for the `Authorization` header and the JSON body. The sample does not send them, so add them in the application for the exact origins that may call it.

## Integrate with an application

See the [documentation](https://docs.i2bskn.com/authlume/guides/sessions/#carry-the-id-in-a-header).
