# go-auth library

Go applications use go-auth for registration, email verification, password hashing, password reset and change, account deletion, access tokens and sessions. The optional `postgresstore` package stores users, sessions, verification tokens, password reset tokens and outgoing messages in Postgres.

## Install

Use Go 1.27.5 or later. Import packages from `github.com/dahl-jar/go-auth/library` with the suffix `/registration`, `/registration/signup`, `/registration/verification`, `/email-address`, `/credentials`, `/credentials/reset`, `/credentials/change`, `/credentials/deletion`, `/password`, `/access-token`, `/opaque-token`, `/session`, `/session-http`, `/outbox` or `/postgres-store`.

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

`Register`, `Request`, `Reset`, `Change` and `Delete` queue mail in the `outbox` table. Pass `Store`, `Publisher` and `TokenSealKeys` in `outbox.RelayConfig` to `outbox.NewRelay`, then call `Run(ctx)`. The application's publisher sends the mail:

| Kind | Delivery |
|---|---|
| `outbox.KindEmailVerification` (`email_verification`) | Send the token in a verification link to the recipient. |
| `outbox.KindSignupAttempt` (`signup_attempt`) | Send a signup notice without a token to an existing account. |
| `outbox.KindPasswordReset` (`password_reset`) | Send the token in a reset link to the recipient. |
| `outbox.KindPasswordChanged` (`password_changed`) | Send a password change notice without a token after a reset or change. |
| `outbox.KindAccountDeleted` (`account_deleted`) | Send an account deletion notice without a token to the account's email address. |

Use the same list of 32-byte `TokenSealKeys` in `signup.Config`, `reset.Config` and `outbox.RelayConfig`. The first key encrypts new tokens, and every key in the list decrypts. To rotate, append the new key and deploy, then move it to the start and deploy again. Keep the old key until all verification and reset links issued with it expire.

The relay retries a failed message until it expires, meaning the publisher must accept repeats. To fail one message without a pause of the relay, return an error that wraps `outbox.ErrMessageRejected` from `Publish`.

## Sessions

A session lasts 24 hours, or 30 days when the user asks to be remembered. To change the defaults, set `SessionLifetime` and `RememberedLifetime`.

`Logout` revokes one session, and its access tokens stay valid until they expire. `RevokeAll` revokes every session of the user and invalidates their access tokens.

## Password reset and change

Use one `postgresstore.CredentialStore` for both services. Give `change.Config` the same `TokenHashKey` as `session.Config` to match the calling session's refresh token. With the application's password hasher, policy and outbox keys, create both services:

```go
store := postgresstore.NewCredentialStore(pool)
resets, err := reset.NewService(reset.Config{
    Store:         store,
    Passwords:     hasher,
    Policy:        policy,
    TokenHashKey:  resetHashKey,
    TokenSealKeys: sealKeys,
})
if err != nil {
    return err
}
changes, err := change.NewService(change.Config{
    Store:        store,
    Passwords:    hasher,
    Policy:       policy,
    TokenHashKey: sessionHashKey,
})
if err != nil {
    return err
}
```

Each call returns only an error:

| Call | Result |
|---|---|
| `resets.Request(ctx, email)` | An invalid address returns `credentials.ErrInvalidEmail`. A queued link, an unknown or deleted account and a request during the cooldown all return nil. |
| `resets.Reset(ctx, reset.Input{Token: token, NewPassword: newPassword})` | The latest valid link verifies the email and ends all sessions. Sign in with the new password. |
| `changes.Change(ctx, change.Input{UserID: userID, CurrentPassword: currentPassword, NewPassword: newPassword, RefreshToken: refreshToken})` | Use the authenticated user ID. Call `Refresh` with the retained token because all previous access tokens fail `CheckAccessToken`. Without a matching active refresh token, all sessions end. |

Both services apply the password policy. Only `Change` compares the new password with the current one. On refusal, the password and sessions stay unchanged:

| Error | Cause |
|---|---|
| `credentials.ErrInvalidToken` | The link is invalid, expired, replaced, used or out of attempts. |
| Password policy error | After a reset attempt, the link still works while time and attempts remain. |
| `credentials.ErrUserNotFound` | The account is missing or deleted. |
| `credentials.ErrWrongPassword` | The current password is wrong or the stored hash changed during the call. |
| `credentials.ErrSamePassword` | The new password matches the current password. |

Rate-limit all three calls in the application and schedule `resets.PurgeExpired(ctx)`, which deletes expired tokens and returns `(int64, error)` with the deleted count. Both services accept `NoticeLifetime`, which defaults to 24 hours. The reset service also accepts these settings:

| `reset.Config` field | Default | Use |
|---|---|---|
| `TokenLifetime` | 15 minutes | Link lifetime from issue, at least `RequestCooldown`. |
| `RequestCooldown` | 1 minute | Wait between links per address. A reset or change clears the wait. |
| `MinDuration` | 250 ms | Minimum time for a request with a valid email address. |
| `MaxResetAttempts` | 10 | Attempts per token, including passwords that fail the policy check. |
| `PurgeBatch` | 1000 | Expired tokens per batch. |

## Account deletion

Take the user ID from the authenticated session and ask the user to enter their current password again. Create the deletion service with its own store and the password hasher that password change uses:

```go
store := postgresstore.NewDeletionStore(pool)
deletions, err := deletion.NewService(deletion.Config{
    Store:     store,
    Passwords: hasher,
})
if err != nil {
    return err
}
```

| Call | Result |
|---|---|
| `deletions.Delete(ctx, deletion.Input{UserID: userID, CurrentPassword: currentPassword})` | Marks the account as deleted, invalidates all access tokens and revokes every session. The same transaction deletes reset tokens and unsent reset mail and queues one deletion notice. |
| `deletions.PurgeDeleted(ctx)` | Permanently deletes one batch of accounts whose grace period ended. Returns the count and error as `(int64, error)`. |

Rate-limit `Delete` in the application. After `Delete` returns nil, the application clears its own cookies. The application schedules `PurgeDeleted` to run regularly.

| Error | Cause |
|---|---|
| `credentials.ErrUserNotFound` | The account is missing or already deleted. |
| `credentials.ErrWrongPassword` | The current password is wrong or the stored hash changed during the call. |

| `deletion.Config` field | Default | Use |
|---|---|---|
| `GracePeriod` | 30 days | Time from deletion before the account qualifies for permanent removal. |
| `NoticeLifetime` | 24 hours | Time from deletion until the notice expires. |
| `PurgeBatch` | 1000 | Maximum number of accounts deleted per purge call. |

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

Before enabling password reset, password change or account deletion on an existing database, apply `0003_password_reset.sql` to create `password_reset_token`. The upgrade takes a short lock on `app_user` for the foreign key with a 5 second lock timeout. If it times out, an operator runs it again. Before returning to a version without account deletion, delete the outbox rows of kind `account_deleted`. Before returning to a version without password reset, also delete the rows of kind `password_reset` and `password_changed`.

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
