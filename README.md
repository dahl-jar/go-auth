<h1 align="center">go-auth</h1>

<p align="center">
  Go library for registration, email verification, password hashing, password reset and change, account deletion, access tokens and refresh sessions.
</p>

The application uses these packages:

```mermaid
flowchart LR
  App[Application] --> Session[session]
  App --> HTTP[session-http]
  HTTP --> Session
  App --> Signup[registration/signup]
  App --> Verification[registration/verification]
  App --> Reset[credentials/reset]
  App --> Change[credentials/change]
  App --> Deletion[credentials/deletion]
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
  Signup --> Email[email-address]
  Reset --> Email
  Reset --> Credentials[credentials]
  Change --> Credentials
  Deletion --> Credentials
  Reset --> Password
  Change --> Password
  Deletion --> Password
  Reset --> Opaque
  Change --> Opaque
  Reset --> Outbox
  Change --> Outbox
  Deletion --> Outbox
  Reset --> Store
  Change --> Store
  Deletion --> Store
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

## Password reset and change

Go 1.27 · HMAC-SHA256 · slog

When either operation succeeds, the service replaces the password, invalidates all of the user's access tokens and queues a password change notice. The same transaction deletes the user's reset tokens and unsent reset mail.

Settings and calls: [library/README.md](library/README.md#password-reset-and-change).

### Request

`Request` looks up the email address, even when another user has that address as a username. By default, it returns nil after at least 250 ms whether it queues mail or skips delivery. Accounts with an unverified email can receive a link.

Each new link replaces the previous link and its unsent mail:

```mermaid
flowchart LR
  Request([Request]) --> Address[Check email]
  Address -.-> Invalid[ErrInvalidEmail]
  Address --> Account[Find account]
  Account -->|unknown or deleted| Skip[Skip delivery]
  Account -->|within cooldown| Skip
  Account -->|due| Replace[Replace link]
  Replace --> Mail[Queue reset mail]
  Mail --> Done([Return nil])
  Skip --> Done
```

### Reset

`Reset` takes the link token and a new password without asking for the current password. It verifies the email address and revokes every session for that user. The user then signs in with the new password.

Each attempt counts, even when the password fails the policy check:

```mermaid
flowchart LR
  Reset([Reset]) --> Token[Check token]
  Token -.-> Invalid[ErrInvalidToken]
  Token --> Policy[Check new password]
  Policy -.-> Retry[Password policy error]
  Policy --> Lock[Lock user]
  Lock --> Check[Recheck token]
  Check -.-> Invalid
  Check --> Replace[Replace password]
  Replace --> Verified[Mark email verified]
  Verified --> Revoke[Revoke all sessions]
```

### Change

`Change` takes the signed-in user's ID, current password and new password. When the application passes that user's active refresh token, it can call `Refresh` with the same token to get new tokens. Otherwise the user signs in again.

The service checks the stored hash again before replacing the password:

```mermaid
flowchart LR
  Change([Change]) --> User[Find user]
  User -.-> Missing[ErrUserNotFound]
  User --> Current[Check current password]
  Current -.-> Wrong[ErrWrongPassword]
  Current --> New[Check new password]
  New -.-> Policy[Password policy error]
  New -.-> Same[ErrSamePassword]
  New --> Check[Recheck stored hash]
  Check -.-> Wrong
  Check --> Replace[Replace password]
  Replace --> Revoke[Revoke other sessions]
```

## Account deletion

When a signed-in user enters their current password, `Delete` marks the account as deleted and ends all sessions. The email address and username stay reserved until `PurgeDeleted` deletes the account.

Settings and calls: [library/README.md](library/README.md#account-deletion).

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

A refresh token stays active until it rotates, expires or the service revokes it. A password change can keep the calling session's refresh token:

```mermaid
flowchart LR
  Start([Login or Refresh]) --> Active[Active]
  Active --> Rotated["Rotated<br/>by a refresh"]
  Active --> Revoked["Revoked by logout, revoke all,<br/>password reset, password change or account deletion"]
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

The `session-http` package has four POST handlers and one middleware. The application chooses the router and the paths. Both tokens travel only in Secure, HttpOnly cookies.

| Handler | Result |
|---|---|
| `Login` | Checks the credentials, sets both cookies and returns the user ID. |
| `Refresh` | Replaces both cookies and keeps the deadline of the first login. |
| `Logout` | Revokes the session of the refresh cookie and clears both cookies. |
| `LogoutAll` | Revokes every session of the user. |
| `RequireUser` | Passes the verified user ID to the next handler. |

Settings and responses: [library/README.md](library/README.md#http-sessions).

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

The `postgres-store` package stores users, sessions, verification tokens, password reset tokens and outgoing messages in Postgres.

[Use and test the library](library/README.md).
