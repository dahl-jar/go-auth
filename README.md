<h1 align="center">go-auth</h1>

<p align="center">
  Go library for registration, email verification, passwords, access tokens and refresh sessions.
</p>

The application uses these packages:

```mermaid
flowchart LR
  App[Application] --> Session[session]
  App --> HTTP[session-http]
  HTTP --> Session
  App --> Signup[registration/signup]
  App --> Verification[registration/verification]
  App --> Outbox[outbox]
  Session --> Password[password]
  Session --> Access[access-token]
  Session --> Opaque[opaque-token]
  Session --> Store[postgres-store]
  Signup --> Opaque
  Signup --> Outbox
  Signup --> Store
  Verification --> Password
  Verification --> Opaque
  Verification --> Store
  Outbox --> Store
  Outbox --> Opaque
  Store --> Postgres[(Postgres)]
```

## Passwords

Go 1.27 · Argon2id · bcrypt

The `password` package hashes passwords with Argon2id or bcrypt and verifies stored hashes in both formats. Verification reports when a matching hash needs rehashing, runs a dummy check for absent users and limits concurrent hash work.

The default policy accepts 15 to 128 characters and rejects common passwords. A hasher that writes bcrypt refuses a password above 72 bytes with `ErrTooLong`. The common-password list contains entries of 8 or more characters from the UK NCSC list of 100,000 passwords via SecLists.
Contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).

## Access tokens

golang-jwt v5 · HS256

The `access-token` package issues and parses HS256 JWT access tokens with a user ID and credential version. Parsing checks the signature, algorithm, issuer, audience, expiry and size limit of 4096 bytes.

## Registration

Go 1.27 · HMAC-SHA256 · slog

### Register

`Register` takes only an email address. When an address has no account and a link is due, it saves the link digest and the sealed verification mail together. For an existing account, it queues a signup notice when one is due, while deleted accounts receive no mail.

A dashed arrow marks a refusal:

```mermaid
flowchart LR
  Register([Register]) --> Address[Validate email]
  Address -.-> Invalid[ErrInvalidEmail]
  Address --> Lock[Lock email]
  Lock --> Free[No account]
  Free --> Link[Queue link when due]
  Lock --> Owner[Account exists]
  Owner --> Notice[Queue notice when due]
  Lock --> Deleted[Ignore deleted account]
```

### Verify

`Verify` takes the token, a username and a password. It creates the verified account, then deletes every link and queued verification mail of that address. Each link accepts 10 attempts by default.

Verification follows the link state:

```mermaid
flowchart LR
  Verify([Verify]) --> Link[Check token, expiry and attempts]
  Link -.-> Dead[ErrInvalidToken]
  Link --> Input[Validate username and password]
  Input --> Name[Check username availability]
  Input -.-> Retry[Correct input and retry]
  Name -.-> Retry
  Name --> Hash[Hash password]
  Hash --> Lock[Lock email then link]
  Lock --> Check[Recheck link and account]
  Check -.-> Dead
  Check --> Create[Create verified account]
  Create -.-> Retry
  Create -.-> Dead
  Create --> Clear[Delete links and queued verification mail for this email]
```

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

## HTTP sessions

Go 1.27 · net/http · JSON

The `session-http` package provides four POST handlers and middleware for protected routes, while the application chooses the router and paths. Each handler and the middleware check unsafe requests for cross-site access first.

### Login over HTTP

`Login` accepts an identifier, a password and an optional `remember` flag. On success, it returns the user ID in JSON and sends both tokens only in Secure, HttpOnly cookies. An unknown user, a wrong password and an unverified email receive the same 401 response.

### Refresh over HTTP

`Refresh` reads the refresh cookie, replaces both cookies and returns the user ID, while the refresh deadline of the first login stays. It refuses any request that has more than one refresh cookie. When session revocation fails on a reused refresh token, `Refresh` still answers 401 and reports the failure in the `request failed` log line and to `Config.OnError`.

### Logout over HTTP

`Logout` needs only the refresh cookie and revokes the session of up to 8 different refresh cookie values. With more than 8 it answers 400 and revokes nothing. It clears both cookies and returns 204 even when the refresh cookie is missing or unknown.

### Log out everywhere

`LogoutAll` checks the access cookie, revokes all sessions for the user, invalidates their access tokens and clears both cookies.

### Protect a route

`RequireUser` checks the access token and the user's current credential version. The next handler reads the verified user ID from the request context.

A dashed arrow marks a refusal:

```mermaid
flowchart LR
  Request([Protected request]) --> Origin[Check origin for unsafe methods]
  Origin -.-> Forbidden[403 Cross-origin request refused]
  Origin --> Access[Check access cookie and credential version]
  Access -.-> Denied[401 Authentication required]
  Access --> Next([Call handler with user ID])
```

## Postgres store

pgx v5 · Postgres 17

The `postgres-store` package stores users, sessions, verification tokens and outgoing messages in Postgres.

[Use and test the library](library/README.md).
