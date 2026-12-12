<h1 align="center">go-auth</h1>

<p align="center">
  Go library that hashes passwords, issues access tokens and stores refresh sessions in Postgres.
</p>

## Passwords

Go 1.27 · Argon2id · bcrypt

The `password` package hashes passwords with Argon2id or bcrypt and verifies stored hashes in both formats. Verification reports when a matching hash needs rehashing, runs a dummy check for absent users and limits concurrent hash work.

## Access tokens

golang-jwt v5 · HS256

The `access-token` package issues and parses HS256 JWT access tokens with a user ID and credential version. Parsing checks the signature, algorithm, issuer, audience, expiry and size limit of 4096 bytes.

## Sessions

Go 1.27 · HMAC-SHA256 · slog

### Login

Verifies the user's password and email status, replaces outdated password hashes and issues an access token and an opaque refresh token, while the store keeps only the hash of the refresh token.

### Refresh

Rotates an active refresh token with the same deadline and, when a caller reuses a rotated token, revokes all user sessions.

### Logout

Revokes the active refresh token chain for one session.

### Revoke all

Revokes every refresh token for a user and increments the credential version to invalidate existing access tokens.

### Access check

Parses an access token and checks that its credential version matches the user's stored version.

## Postgres store

pgx v5 · Postgres 17

The `postgres-store` package implements the session store and transaction interfaces over a `pgxpool` connection pool. It embeds the `app_user` and `refresh_token` schema and SQL files with one statement per file.

[Use and test the library](library/README.md).
