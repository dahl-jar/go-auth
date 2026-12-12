# go-auth

Go applications use go-auth to hash passwords, issue access tokens and manage refresh sessions.
The optional postgresstore package stores sessions in Postgres.

Login reads the user through `Store.UserByIdentifier` and verifies the password before the transaction.
If the password needs a new hash, Login computes it before locking the user.
Inside the transaction, Login checks that the user ID and hash still match and the email remains verified.
It saves any replacement hash and issues the session with the locked user's credential version.

The session logger records `logged in`, `rotated refresh token`, `logged out` and `revoked sessions` at Info.
It records `refused login` and `refused refresh` at Warn with a reason.

## Sessions

Set `SessionLifetime` and `RememberedLifetime` to at least one second, or use zero for the defaults.
The defaults are 24 hours for ordinary sessions and 30 days for remembered sessions.
`Login` returns the deadline that Postgres stores to the microsecond.
`Refresh` rotates the token and keeps that deadline.

`Logout` revokes the newest refresh token in the session, even when given an earlier token.
Other sessions stay active. Existing access tokens stay valid until expiry or a credential change.

`RevokeAll` revokes all refresh tokens for the user and increments the credential version.
If the user ID is missing, `RevokeAll` returns nil without a log entry.
Reusing a rotated token has the same effect as `RevokeAll`.
Both revoke sessions for soft-deleted users. `Refresh` refuses all tokens for these users.

## Access tokens

Access tokens require a lifetime of at least one second.
If a signed token exceeds 4096 bytes, `Issue` returns an error and `Parse` rejects it as malformed.
`CheckAccessToken` checks the token and compares its credential version with the user's stored version.
It rejects tokens for missing or soft-deleted users and tokens issued before a full revocation.

## Schema

The store embeds one SQL statement per file from `library/postgres-store/queries/`.

The refresh token table differs from BetterReads V11 in three ways:

- It includes the `persistent` column from BetterReads V45.
- A partial index covers non-null values of `replaced_by`.
- `replaced_by` uses `ON DELETE NO ACTION` to preserve the link that identifies replay.

Delete a rotated token before its successor or delete both in one statement.
Deleting the user deletes the entire chain.

## Install

Use Go 1.27.5 or later. Import packages from `github.com/dahl-jar/go-auth/library` with the suffix `/password`, `/access-token`, `/session` or `/postgres-store`.

## Start the test database

From the repository root, export PGPASSWORD with a nonempty test password in the shell.
Keep the same shell for Compose and the tests.

```sh
export TEST_DATABASE_URL='postgres://auth@localhost:54329/auth?sslmode=disable'
docker compose -f docker/compose.yaml up -d --wait postgres
```

The database tests require TEST_DATABASE_URL and read the password from PGPASSWORD.

## Run the gate

Use Go with race detection support. Run all Go commands from `library/`.
Run each command in order. Stop at the first failure.

```sh
go mod tidy -diff
go vet ./...
go fix -diff ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test -race -shuffle=on ./...
```
