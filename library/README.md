# go-auth library

Go applications use go-auth for registration, email verification, password hashing, access tokens and sessions. The optional `postgresstore` package stores users, sessions, verification tokens and outgoing messages in Postgres.

## Install

Use Go 1.27.5 or later. Import packages from `github.com/dahl-jar/go-auth/library` with the suffix `/registration`, `/registration/signup`, `/registration/verification`, `/password`, `/access-token`, `/opaque-token`, `/session`, `/session-http`, `/outbox` or `/postgres-store`.

## Passwords

The default policy accepts 15 to 128 characters and rejects common passwords. A hasher that writes bcrypt refuses a password above 72 bytes with `ErrTooLong`.

The common-password list includes entries of 8 or more characters from the UK NCSC list of 100,000 passwords via SecLists. Contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).

## Registration

Registration has two services with their own `Store` interfaces over a shared `registration.Tx`, while one `postgresstore.RegistrationStore` satisfies both: `signup` in `registration/signup` and `verification` in `registration/verification`. Give `signup.NewService` the `Store`, a `TokenHashKey` of at least 32 bytes and the `TokenSealKeys` described in Outbox. Give `verification.NewService` the same `Store` and the same `TokenHashKey`, its own `password.Hasher` in `Passwords` and a `Policy`. If the two keys differ, every link returns `ErrInvalidToken`.

On the signup page, ask only for a bare ASCII email address. Call `Register(ctx, email)` on the signup service, which converts the address to lower case. For an address without an account, it queues a verification link. To send another link, call `Register` again after the default `LinkCooldown` of one minute. Each link works until it expires, runs out of attempts or the user creates the account. The default `TokenLifetime` is 24 hours, and `signup.NewService` returns `signup: TokenLifetime requires at least LinkCooldown` when `TokenLifetime` is below `LinkCooldown`.

For an existing account, `Register` queues a signup notice at most once per `NoticeCooldown`, which defaults to 24 hours. A deleted account receives no mail, while all these outcomes return nil. `MinDuration` defaults to 250 ms. However, slower operations can still reveal timing differences.

On the verification page, ask for a username and password. Pass the token from the link and the two fields to `Verify(ctx, verification.VerifyInput{Token: token, Username: username, Password: password})` on the verification service. Usernames accept 3 to 50 ASCII letters, digits, periods, underscores or hyphens. Username comparisons ignore case, while deleted accounts retain their usernames.

If the username or password fails validation or another account uses the username, correct the input and retry with the same live link. An unknown, expired, exhausted or used link returns `ErrInvalidToken`. A link for an address that already has an account also returns `ErrInvalidToken`.

Each `Verify` call on a live link uses one attempt of that link. `MaxVerifyAttempts` defaults to 10, while `verification.NewService` refuses values above 2147483646. After the last attempt the link returns `ErrInvalidToken`, and the user requests a new link with `Register`.

On success, `Verify` creates a verified account and deletes every link and queued verification message for that address. The user can then log in.

Rate-limit `Register` by caller and by email, and `Verify` by caller. `Verify` hashes one password for each call with a live link, a valid and free username and an accepted password.

At the default `LinkCooldown`, one address can receive 1,440 links per day. Set a daily limit per address in the application, and limit each caller and each email domain. Strip the `+` tag from the address before the limiter counts it, because one mailbox accepts many tagged addresses.

Schedule `PurgeExpired(ctx)` of the verification service to delete expired links. Each call deletes at most `PurgeBatch` unlocked links, 1,000 by default, and returns the number deleted. Call it again until a call returns fewer than `PurgeBatch`, noting that locked expired rows remain for a later run.

## Outbox

Pass `Store`, `Publisher` and `TokenSealKeys` in `outbox.RelayConfig` to `outbox.NewRelay`, then call `Run(ctx)`. Postgres decides when messages are due and when holds end, meaning clock differences can delay the first send.

The `outbox.sealed_token` column contains verification tokens encrypted with AES-256-GCM. Set `TokenSealKeys` in both `signup.Config` and `outbox.RelayConfig` to the same ordered list of one or more 32-byte keys. The first key encrypts new tokens, while the relay decrypts tokens with any key in the list.

To rotate keys:

1. Add the new key at the end of both lists and deploy every signup service and relay. Every process can now decrypt with the new key and none encrypts with it.
2. Move the new key to the start of both lists and deploy again.
3. Wait one full `TokenLifetime` plus the clock difference between servers after the last process stops encrypting with the old key. Then delete the old key from both lists.

To roll back step 2, deploy the lists of step 1. Never delete a key while unexpired mail can use it. Expired ciphertext can remain queued until the relay claims and deletes it.

If only one message fails, return an error that wraps `outbox.ErrMessageRejected` from `Publish`. The relay retries that message without counting the failure toward a pause, and a panic in `Publish` gets the same handling. A nil return after `PublishTimeout` counts as accepted, meaning the relay deletes the message and sets the pause count to zero. Return a plain error only when the queue is unreachable. A `Publish` call that returns a plain error after `PublishTimeout` counts toward a pause. A publisher that sends mail directly sets its own time limit per recipient below `PublishTimeout` and wraps that failure in `outbox.ErrMessageRejected`.

The relay retries failed deliveries until expiry. Consumers must accept repeats after a crash, hold expiry or failed deletion.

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

Each action takes a POST request with `Content-Type: application/json`. Login takes `identifier`, `password` and an optional `remember`. Both tokens travel only in `Secure`, `HttpOnly` cookies, and the response body has the user ID.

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
| 400, 405, 413, 415 | The request is malformed. |
| 401 | Wrong credentials, or a missing or invalid cookie. |
| 403 | Cross-site request. |
| 500 | Unexpected error. It also goes to `Logger` and `OnError`. |

## Schema

The `replaced_by` foreign key of `refresh_token` uses `ON DELETE NO ACTION`. Delete a rotated token before its successor, or delete both in one statement.

For a new database, use `postgres-store/schema.sql`. For an earlier `schema.sql`, apply the missing files in `postgres-store/upgrades/` in name order. The baseline is `0000_session.sql`, followed by the repeatable upgrades `0001_outbox.sql` and `0002_registration.sql`. `0001_outbox.sql` uses `CREATE TABLE IF NOT EXISTS`, meaning it cannot convert an existing plaintext `outbox` table. Stored emails in `app_user` must be lower case, enforced by `chk_app_user_email_lower`, which `0002_registration.sql` adds after converting existing addresses to lower case. When two rows differ only in case, the upgrade fails on the unique key, meaning the operator merges or deletes one account first.

The Postgres store takes a transaction advisory lock for each email address. It hashes `go-auth:registration:email:` plus the lower-case email with `hashtextextended` and seed zero. A unique index enforces case-insensitive usernames.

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
