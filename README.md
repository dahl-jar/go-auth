# go-auth

go-auth is a Go library for user accounts: registration with email verification, password hashing, password reset and change, account deletion, access tokens and login sessions. It stores its data in Postgres.

A user signs up with an email address, confirms it through a mailed link and then logs in. Each login gives the user an access token and a refresh token, and when the access token expires, the refresh token gets a new pair:

```mermaid
flowchart LR
  Signup[Sign up] -->|mailed link| Verify[Verify email]
  Verify --> Login[Log in]
  Login --> Tokens[Access and refresh tokens]
  Tokens -->|access token expires| Refresh
  Refresh --> Tokens
  Tokens --> Logout[Log out]
```

## Setup

1. Install Go 1.27.5 or later and Postgres 17.
2. Add the library to the Go module:

   ```sh
   go get github.com/dahl-jar/go-auth/library
   ```

3. Before the first start, create the tables from `library/postgres-store/schema.sql`.
4. Create the services and mount the HTTP handlers, which [docs/usage.md](docs/usage.md) shows with examples.

## Docs

- [Usage](docs/usage.md): services and HTTP handlers.
- [Development](docs/development.md): tests, checks and database upgrades.

The common-password list contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
