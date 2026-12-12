<h1 align="center">go-auth</h1>

<p align="center">
  Go library that hashes passwords, issues access tokens and stores refresh sessions in Postgres.
</p>

The application calls the `session` package, which calls the other three packages:

```mermaid
flowchart LR
  App[Application] --> Session[session]
  Session --> Password[password]
  Session --> Access[access-token]
  Session --> Store[postgres-store]
  Store --> Postgres[(Postgres)]
```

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

A dashed arrow ends in a refused login:

```mermaid
flowchart LR
  Login([Login]) --> Password[Check password]
  Password --> Email[Check email]
  Email --> Store[Store token digest]
  Store --> Grant([Both tokens])
  Password -.-> Wrong[Wrong password]
  Email -.-> Unverified[Email unverified]
```

### Refresh

Rotates an active refresh token with the same deadline and, when a caller reuses a rotated token, revokes all user sessions.

A dashed arrow ends in a refused refresh:

```mermaid
flowchart LR
  Refresh([Refresh]) --> Check[Check token]
  Check --> Store[Store new token]
  Store --> Mark[Rotate old token]
  Mark --> Grant([New tokens])
  Check -.-> Ended[Revoked or expired]
  Check -.-> Reused[Already rotated]
  Reused -.-> Revoke[Revoke all sessions]
```

### Logout

Revokes the active refresh token chain for one session.

### Revoke all

Revokes every refresh token for a user and increments the credential version to invalidate existing access tokens.

### Token states

A refresh token is active until a refresh rotates it, a logout or a revoke all revokes it, or its lifetime ends:

```mermaid
flowchart LR
  Start([Login or Refresh]) --> Active[Active]
  Active --> Rotated["Rotated<br/>by a refresh"]
  Active --> Revoked["Revoked<br/>by a logout or a revoke all"]
  Active --> Expired["Expired<br/>when its lifetime ends"]
```

### Access check

Parses an access token and checks that its credential version matches the user's stored version.

The check reads the stored version from the store:

```mermaid
sequenceDiagram
  participant App as Application
  participant Session as session
  participant Store as postgres-store
  App->>Session: access token
  Session->>Store: user ID
  Store-->>Session: credential version
  Session-->>App: user ID, or ErrInvalid on a version mismatch
```

## Postgres store

pgx v5 · Postgres 17

The `postgres-store` package implements the session store and transaction interfaces over a `pgxpool` connection pool. It embeds the `app_user` and `refresh_token` schema and SQL files with one statement per file.

[Use and test the library](library/README.md).
