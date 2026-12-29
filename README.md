# go-auth

go-auth is a Go library and a login service for user accounts, with Postgres as its store.

## Setup

1. Install Go 1.27.5 or later and Postgres 17.
2. Add the library to the Go module:

   ```sh
   go get github.com/dahl-jar/go-auth/library
   ```

3. Before the first start, create the tables from `library/postgres-store/schema.sql`.
4. Create the services and mount the HTTP handlers, which [docs/usage.md](docs/usage.md) shows with examples, or [run the login service](docs/usage.md#login-service).
5. To change the code, see [docs/development.md](docs/development.md).

The common-password list contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
