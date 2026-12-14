# go-auth library

Go applications use go-auth for registration, email verification, password hashing, access tokens and sessions. The optional `postgresstore` package stores users, sessions, verification tokens and outgoing messages in Postgres.

## Install

Use Go 1.27.5 or later. Import packages from `github.com/dahl-jar/go-auth/library` with the suffix `/registration`, `/registration/signup`, `/registration/verification`, `/password`, `/access-token`, `/opaque-token`, `/session`, `/session-http`, `/outbox` or `/postgres-store`.

## Passwords

The default policy accepts 15 to 128 characters and rejects common passwords. A hasher that writes bcrypt refuses a password above 72 bytes with `ErrTooLong`.

The common-password list includes entries of 8 or more characters from the UK NCSC list of 100,000 passwords via SecLists. Contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).

## Registration

Registration has two services: `signup` in `registration/signup` and `verification` in `registration/verification`. One `postgresstore.RegistrationStore` works for both. Give both services the same `TokenHashKey` of at least 32 bytes. `signup` also takes the `TokenSealKeys` of Outbox, and `verification` takes a `password.Hasher`.

1. On the signup page, ask for an email address and call `Register(ctx, email)`. It queues a verification link that works for 24 hours.
2. On the verification page, ask for a username and a password and call `Verify(ctx, verification.VerifyInput{Token: token, Username: username, Password: password})`. It creates the verified account.

`Register` returns nil for a new address, an existing account and a deleted account, meaning a caller cannot learn which addresses have accounts. An unknown, expired or used link returns `ErrInvalidToken`, and each link accepts 10 attempts.

Rate-limit `Register` and `Verify` in the application, and schedule `PurgeExpired(ctx)` of the verification service, which deletes expired links.

## Outbox

`Register` saves each mail in the `outbox` table, and a relay sends it. Pass `Store`, `Publisher` and `TokenSealKeys` in `outbox.RelayConfig` to `outbox.NewRelay`, then call `Run(ctx)`.

`TokenSealKeys` is a list of 32-byte keys, the same in `signup.Config` and `outbox.RelayConfig`. The first key encrypts new tokens, and every key in the list decrypts. To rotate, add the new key at the end and deploy. Then move it to the start and deploy, and delete the old key after one `TokenLifetime`.

The relay retries a failed message until it expires, meaning the publisher must accept repeats. To fail one message without a pause of the relay, return an error that wraps `outbox.ErrMessageRejected` from `Publish`.

## Sessions

A session lasts 24 hours, or 30 days when the user asks to be remembered. To change the defaults, set `SessionLifetime` and `RememberedLifetime`.

`Logout` revokes one session, and its access tokens stay valid until they expire. `RevokeAll` revokes every session of the user and invalidates their access tokens.

## HTTP sessions

Import `github.com/dahl-jar/go-auth/library/session-http`. The application chooses the paths:

```go
import (
	"net/http"
	"strconv"

	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session-http"
)

func mountSessions(mux *http.ServeMux, sessions *session.Service) error {
	handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{
		Sessions:    sessions,
		RefreshPath: "/session/",
	})
	if err != nil {
		return err
	}

	mux.Handle("/login", handlers.Login())
	mux.Handle("/session/refresh", handlers.Refresh())
	mux.Handle("/session/logout", handlers.Logout())
	mux.Handle("/logout-all", handlers.LogoutAll())
	mux.Handle("/me", handlers.RequireUser(http.HandlerFunc(currentUser)))
	return nil
}

func currentUser(writer http.ResponseWriter, request *http.Request) {
	userID, ok := sessionhttp.UserID(request.Context())
	if !ok {
		writer.Header().Set("WWW-Authenticate", "Session")
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	writer.Header().Set("X-User-ID", strconv.FormatInt(userID, 10))
	writer.WriteHeader(http.StatusNoContent)
}
```

Each action takes a POST request with `Content-Type: application/json`, and login takes `identifier`, `password` and an optional `remember`. Both tokens travel only in `Secure`, `HttpOnly` cookies, and the response body has the user ID.

Rate-limit `Login` and `Refresh` in the application.

### Settings

| `sessionhttp.Config` field | Default | Use |
|---|---|---|
| `Sessions` | Required | The `*session.Service`. |
| `RefreshPath` | Required | The shared path prefix of the refresh and logout routes. |
| `AccessCookieName` | `__Host-access` | |
| `RefreshCookieName` | `__Secure-refresh` | |
| `SameSite` | Strict | Lax is also valid. |
| `MaxBodyBytes` | 4096 | The limit for a login body. |
| `TrustedOrigins` | None | Frontend origins that pass the cross-site check. |
| `Logger` | `slog.Default()` | |
| `OnError` | `nil` | Receives each unexpected error. |

When less-trusted subdomains share the domain, give `RefreshCookieName` the `__Host-` prefix and set `RefreshPath` to `/`.

### Responses

Errors are RFC 9457 problem JSON.

| Status | Case |
|---|---|
| 200 | Login or refresh succeeded. The body is `{"userId":<id>}`. |
| 204 | Logout succeeded. |
| 400, 405, 413, 415 | Malformed request. |
| 401 | Wrong credentials, or a missing or invalid cookie. |
| 403 | Cross-site request. |
| 500 | Unexpected error. It also goes to `Logger` and `OnError`. |

## Schema

For a new database, use `postgres-store/schema.sql`. For an older database, apply the missing files in `postgres-store/upgrades/` in name order.

Stored emails in `app_user` must be lower case. `0002_registration.sql` converts them, and it fails when two rows differ only in case. Merge or delete one of those accounts first.

Delete a rotated refresh token before its successor, or delete both in one statement.

## Test database

From the repository root, export `PGPASSWORD` with a test password and keep the same shell for the tests. To start Postgres, run:

```sh
export TEST_DATABASE_URL='postgres://auth@localhost:54329/auth?sslmode=disable'
podman compose -f docker/compose.yaml up -d --wait postgres
```

## Gate

Run the commands from `library/` in order:

```sh
go mod tidy -diff
go vet ./...
go fix -diff ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 fmt --diff ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test -race -shuffle=on ./...
```
