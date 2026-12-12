# go-auth library

Go applications use go-auth to hash passwords, issue access tokens and manage refresh sessions. The optional `postgresstore` package stores sessions in Postgres.

## Install

Use Go 1.27.5 or later. Import packages from `github.com/dahl-jar/go-auth/library` with the suffix `/password`, `/access-token`, `/session` or `/postgres-store`.

## Sessions

A session lasts 24 hours, or 30 days when the user asks to be remembered. To change the defaults, set `SessionLifetime` and `RememberedLifetime`.

`Logout` revokes one session, and its access tokens stay valid until they expire. `RevokeAll` revokes every session of the user and invalidates their access tokens.

## Schema

The `replaced_by` foreign key of `refresh_token` uses `ON DELETE NO ACTION`. Delete a rotated token before its successor, or delete both in one statement.

## Test database

From the repository root, export `PGPASSWORD` with a test password and keep the same shell for the tests. To start Postgres, run:

```sh
export TEST_DATABASE_URL='postgres://auth@localhost:54329/auth?sslmode=disable'
docker compose -f docker/compose.yaml up -d --wait postgres
```

## Gate

Run the commands from `library/` in order:

```sh
go mod tidy -diff
go vet ./...
go fix -diff ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test -race -shuffle=on ./...
```
