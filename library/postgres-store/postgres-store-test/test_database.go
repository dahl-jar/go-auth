package postgresstoretest

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/peterldowns/pgtestdb"

	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
)

const (
	databaseURL      = "TEST_DATABASE_URL"
	passwordVariable = "PGPASSWORD"
	contenders       = 2
	driver           = "pgx"
	shortScheme      = "postgres"
	longScheme       = "postgresql"
	slash            = "/"
	empty            = ""
	invalidURL       = "invalid TEST_DATABASE_URL"
	seedUser         = `INSERT INTO app_user (username, email, password_hash, email_verified_at, deleted_at, credential_version)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING user_id;`
)

type User struct {
	Username          string
	Email             string
	PasswordHash      string
	EmailVerified     bool
	CredentialVersion int
	Deleted           bool
}
type schema string

func (s schema) Hash() (string, error) {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:]), nil
}

func (s schema) Migrate(ctx context.Context, db *sql.DB, _ pgtestdb.Config) error {
	_, err := db.ExecContext(ctx, string(s))
	return err
}

func required(tb testing.TB, key string) string {
	tb.Helper()
	value := os.Getenv(key)
	if value == empty {
		tb.Fatalf("%s is required", key)
	}
	return value
}

func validOptions(raw string) bool {
	const sslMode = "sslmode"
	options, err := url.ParseQuery(raw)
	if err != nil {
		return false
	}
	for key := range options {
		if key != sslMode {
			return false
		}
	}
	return true
}

func configFor(tb testing.TB) pgtestdb.Config {
	tb.Helper()
	raw := required(tb, databaseURL)
	password := required(tb, passwordVariable)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != shortScheme && u.Scheme != longScheme {
		tb.Fatal(invalidURL)
	}
	_, hasPassword := u.User.Password()
	database := strings.TrimPrefix(u.Path, slash)
	if !validOptions(u.RawQuery) || hasPassword || u.User.Username() == empty || u.Hostname() == empty || u.Port() == empty || database == empty {
		tb.Fatal(invalidURL)
	}
	return pgtestdb.Config{DriverName: driver, Host: u.Hostname(), Port: u.Port(), User: u.User.Username(), Password: password, Database: database, Options: u.RawQuery}
}

func NewPool(tb testing.TB) *pgxpool.Pool {
	tb.Helper()
	clone := pgtestdb.Custom(tb, configFor(tb), schema(postgresstore.Schema))
	cfg, err := pgxpool.ParseConfig(clone.URL())
	if err != nil {
		tb.Fatal(invalidURL)
	}
	cfg.MaxConns = contenders
	pool, err := pgxpool.NewWithConfig(tb.Context(), cfg)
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
	var id int64
	err := pool.QueryRow(tb.Context(), seedUser, user.Username, user.Email, user.PasswordHash, timestamp(user.EmailVerified), timestamp(user.Deleted), user.CredentialVersion).Scan(&id)
	if err != nil {
		tb.Fatal(err)
	}
	return id
}
