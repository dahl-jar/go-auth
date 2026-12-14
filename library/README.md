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

Import `github.com/dahl-jar/go-auth/library/session-http`. Pass the session service and the shared path prefix of the refresh and logout routes to `sessionhttp.NewHandlers`. The application chooses the paths on its router, and mounts `LogoutAll` directly because it already runs `RequireUser`:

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

Build `Handlers` with `NewHandlers` before mounting routes. Calling a method on a nil or uninitialized `Handlers` panics with `sessionhttp: uninitialized handlers`. On initialized handlers, `RequireUser(nil)` panics with `sessionhttp: nil next handler`.

Send a POST request with `Content-Type: application/json` to each action. `Refresh`, `Logout` and `LogoutAll` accept media type parameters and ignore the body. For login, send a JSON object with string fields `identifier` and `password` and an optional boolean `remember`. The handler rejects oversized bodies before parsing.

`Logout` uses the refresh cookie to identify the session. It clears both cookies and returns 204 even if the refresh cookie is missing or unknown. `RequireUser` checks the access cookie and calls the next handler only when the token is valid and its credential version is current.

Rate-limit `Login` by caller and by identifier, and `Refresh` by caller. `Login` hashes one password for each well-formed request.

### Settings

| `sessionhttp.Config` field | Required or default | Use |
|---|---|---|
| `Sessions` | Required | Pass a non-nil `*session.Service`. |
| `RefreshPath` | Required | Use a valid cookie path starting with `/`. |
| `AccessCookieName` | `__Host-access` | The access cookie uses `Path=/`. |
| `RefreshCookieName` | `__Secure-refresh` | The refresh cookie uses `RefreshPath`. If the name starts with `__Host-` in any ASCII case, set `RefreshPath` to `/`. |
| `SameSite` | `http.SameSiteStrictMode` | Also accepts `http.SameSiteLaxMode`. |
| `MaxBodyBytes` | 4096 | Set a positive byte limit for login. Zero selects the default. |
| `TrustedOrigins` | No additional origins | List trusted frontend origins for `http.CrossOriginProtection`. |
| `Logger` | `slog.Default()` | Pass a `*slog.Logger` to use the application logger. |
| `OnError` | `nil` | Set `func(ctx context.Context, err error)` to receive unexpected errors. |

Use distinct, valid cookie names. `NewHandlers` returns an error for invalid settings, including negative body limits and origins that `http.CrossOriginProtection.AddTrustedOrigin` rejects.

Both cookies use `Secure`, `HttpOnly` and the configured `SameSite` value and omit `Domain`. With `remember: false`, both omit `Expires` and `Max-Age`, while with `remember: true`, both expire at the refresh deadline, which refresh keeps. Clearing a cookie sets an empty value and `Max-Age=0` with the same name, path and attributes.

When a request has no refresh cookie or more than one, `Refresh` answers 401 and clears both cookies. `Logout` revokes each different refresh cookie value it receives, up to 8. `RequireUser` answers 401 when a request has more than one access cookie. When an application shares its registrable domain with less-trusted subdomains, set `RefreshCookieName` with the `__Host-` prefix and `RefreshPath` to `/`. A sibling subdomain can set a `__Secure-` cookie for the whole domain, which this setting prevents.

### Responses

Each action and `RequireUser` run the cross-site check first on unsafe methods. All responses in the table except 204 send `Cache-Control: no-store`. Errors use `Content-Type: application/problem+json` and the RFC 9457 fields `type` (`about:blank`), `title` (the HTTP status text), `status` (the number) and `detail`.

Every 401 response includes `WWW-Authenticate: Session`, which is the authentication scheme defined by `session-http`.

| Case | Status | Result or problem `detail` |
|---|---|---|
| Login or refresh succeeds | 200 | `Content-Type: application/json`, body `{"userId":<id>}`, both cookies set |
| Logout or logout everywhere succeeds | 204 | Empty body, both cookies cleared |
| Unknown user, wrong password or unverified email | 401 | `Invalid credentials`, `WWW-Authenticate: Session` (identical status, headers and body) |
| Missing or invalid refresh cookie on refresh, including expired or reused tokens | 401 | `Invalid credentials`, `WWW-Authenticate: Session`, both cookies cleared |
| Missing, invalid, expired or outdated access token in `RequireUser` or `LogoutAll` | 401 | `Authentication required`, `WWW-Authenticate: Session` |
| Cross-site check fails | 403 | `Cross-origin request refused` |
| Malformed login JSON, unknown field, second JSON value, blank identifier or password | 400 | `Malformed request body` |
| More than 8 different refresh cookies on `Logout` | 400 | `Too many refresh cookies` |
| Login body exceeds `MaxBodyBytes` | 413 | `Request body too large` |
| Login content type differs from `application/json` | 415 | `Unsupported media type` |
| Missing or non-JSON content type on `Refresh`, `Logout` or `LogoutAll` | 415 | `Unsupported media type` |
| Method other than POST on an action | 405 | `Method not allowed`, `Allow: POST` |
| Unexpected error from the store, hasher or token issuer, other than failed session revocation on a reused refresh token | 500 | `An unexpected error occurred` |

When session revocation fails on a reused refresh token, `Refresh` answers 401 with cleared cookies. It still logs `request failed` at Error level with the route and without error text, and calls `Config.OnError` even when cancelled. On every other unexpected error, `session-http` answers 500 and reports the failure the same way. However, when the caller cancels a request that fails with any other unexpected error, `session-http` writes no problem body, writes no error line and makes no `Config.OnError` call.

When `RequireUser` refuses access, it logs `refused request` once at Debug level with the reason `missing access cookie` or `invalid access token`, while a cross-site refusal (403) writes no log line.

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
