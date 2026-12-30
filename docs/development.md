# Development

To start the test database from the repository root, export `PGPASSWORD` with a test password and run:

```sh
export TEST_DATABASE_URL='postgres://auth@localhost:54329/auth?sslmode=disable'
podman compose -f docker/compose.yaml up -d --wait postgres
```

Before a pull request, run the checks in `library/` and in `service/`:

```sh
go mod tidy -diff
go vet ./...
go fix -diff ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 fmt --diff ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test -race -shuffle=on ./...
```

To upgrade an existing database, stop every instance and apply the missing files in `library/postgres-store/upgrades/` in name order.
