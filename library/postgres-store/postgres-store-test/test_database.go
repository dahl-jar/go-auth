package postgresstoretest

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/peterldowns/pgtestdb"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
)

const (
	databaseURL      = "TEST_DATABASE_URL"
	passwordVariable = "PGPASSWORD"
	contenders       = 2
	invalidURL       = "invalid TEST_DATABASE_URL"
)

//go:embed queries/session/seed_user.sql
var seedUser string

type User struct {
	Username          string
	Email             string
	PasswordHash      string
	EmailVerified     bool
	CredentialVersion int
	Deleted           bool
}
type schema string

func (script schema) Hash() (string, error) {
	checksum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(checksum[:]), nil
}

func (script schema) Migrate(ctx context.Context, database *sql.DB, _ pgtestdb.Config) error {
	_, err := database.ExecContext(ctx, string(script))
	return err
}

func required(tb testing.TB, key string) string {
	tb.Helper()
	value := os.Getenv(key)
	if value == "" {
		tb.Fatalf("%s is required", key)
	}
	return value
}

func validOptions(query string) bool {
	options, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	for key := range options {
		if key != "sslmode" {
			return false
		}
	}
	return true
}

func configFor(tb testing.TB) pgtestdb.Config {
	tb.Helper()
	connectionURL := required(tb, databaseURL)
	password := required(tb, passwordVariable)
	parsedURL, err := url.Parse(connectionURL)
	if err != nil || parsedURL.Scheme != "postgres" && parsedURL.Scheme != "postgresql" {
		tb.Fatal(invalidURL)
	}
	_, hasPassword := parsedURL.User.Password()
	database := strings.TrimPrefix(parsedURL.Path, "/")
	if !validOptions(parsedURL.RawQuery) || hasPassword || parsedURL.User.Username() == "" || parsedURL.Hostname() == "" || parsedURL.Port() == "" || database == "" {
		tb.Fatal(invalidURL)
	}
	return pgtestdb.Config{DriverName: "pgx", Host: parsedURL.Hostname(), Port: parsedURL.Port(), User: parsedURL.User.Username(), Password: password, Database: database, Options: parsedURL.RawQuery}
}

func NewPool(tb testing.TB) *pgxpool.Pool {
	tb.Helper()
	return newPool(tb, schema(postgresstore.Schema))
}

func NewEmptyPool(tb testing.TB) *pgxpool.Pool {
	tb.Helper()
	return newPool(tb, schema(""))
}

func newPool(tb testing.TB, script schema) *pgxpool.Pool {
	tb.Helper()
	clone := pgtestdb.Custom(tb, configFor(tb), script)
	config, err := pgxpool.ParseConfig(clone.URL())
	if err != nil {
		tb.Fatal(invalidURL)
	}
	config.MaxConns = contenders
	pool, err := pgxpool.NewWithConfig(tb.Context(), config)
	if err != nil {
		tb.Fatal("cannot open database pool")
	}
	tb.Cleanup(pool.Close)
	if err := pool.Ping(tb.Context()); err != nil {
		tb.Fatal("cannot reach test database")
	}
	return pool
}

func timestamp(enabled bool) *time.Time {
	if !enabled {
		return nil
	}
	return new(time.Now().UTC())
}

func InsertUser(tb testing.TB, pool *pgxpool.Pool, user User) int64 {
	tb.Helper()
	var userID int64
	err := pool.QueryRow(tb.Context(), seedUser, user.Username, user.Email, user.PasswordHash, timestamp(user.EmailVerified), timestamp(user.Deleted), user.CredentialVersion).Scan(&userID)
	if err != nil {
		tb.Fatal(err)
	}
	return userID
}

func Execute(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, arguments ...any) {
	t.Helper()
	_, err := pool.Exec(ctx, query, arguments...)
	testlogs.Must(t, err)
}
