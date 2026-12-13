package postgresstoretests

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const (
	upgradesDir = "../upgrades"
	baseline    = "0000_session.sql"
	upgradeRuns = 2
)

func catalog(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, err := pool.Query(t.Context(), mocks.SchemaCatalog)
	check(t, err)
	defer rows.Close()
	var items []string
	for rows.Next() {
		var item string
		check(t, rows.Scan(&item))
		items = append(items, item)
	}
	check(t, rows.Err())
	return items
}

func upgrades(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(upgradesDir)
	check(t, err)
	var scripts []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && filepath.Ext(entry.Name()) == ".sql" {
			scripts = append(scripts, entry.Name())
		}
	}
	if len(scripts) <= 1 || scripts[0] != baseline {
		t.Fatal("missing baseline or upgrade")
	}
	return scripts
}

func scriptText(t *testing.T, name string) string {
	t.Helper()
	script, err := os.ReadFile(filepath.Join(upgradesDir, name))
	check(t, err)
	return string(script)
}

func requireEmail(t *testing.T, pool *pgxpool.Pool, email string, want bool) {
	t.Helper()
	var found bool
	row := pool.QueryRow(t.Context(), mocks.HasRegistrationUser, email)
	err := row.Scan(&found)
	check(t, err)
	if found != want {
		t.Fatalf("email %s present=%t, want %t", email, found, want)
	}
}

func TestShouldUpgradeSchema(t *testing.T) {
	const (
		mixedEmail      = "User@Example.com"
		emailCheck      = "chk_app_user_email_lower"
		uniqueViolation = "23505"
	)
	user := postgresstoretest.User{Username: mocks.RegistrationUser, Email: mixedEmail, PasswordHash: mocks.FirstHash}
	scripts := upgrades(t)
	t.Run("should normalize existing addresses on repeated upgrades", func(t *testing.T) {
		pool := postgresstoretest.NewEmptyPool(t)
		fresh := postgresstoretest.NewPool(t)
		want := catalog(t, fresh)
		if len(catalog(t, pool)) != 0 || len(want) == 0 {
			t.Fatal("unexpected initial catalogs")
		}
		base := scriptText(t, baseline)
		_, err := pool.Exec(t.Context(), base)
		check(t, err)
		postgresstoretest.InsertUser(t, pool, user)
		for _, name := range scripts[1:] {
			script := scriptText(t, name)
			for range upgradeRuns {
				_, err = pool.Exec(t.Context(), script)
				check(t, err)
			}
		}
		requireEmail(t, pool, mocks.RegistrationEmail, true)
		requireEmail(t, pool, mixedEmail, false)
		got := catalog(t, pool)
		if !slices.Equal(got, want) {
			t.Fatal("upgrade differs from fresh schema")
		}
	})
	t.Run("should preserve both addresses on collision", func(t *testing.T) {
		pool := postgresstoretest.NewEmptyPool(t)
		for _, name := range scripts[:len(scripts)-1] {
			script := scriptText(t, name)
			_, err := pool.Exec(t.Context(), script)
			check(t, err)
		}
		postgresstoretest.InsertUser(t, pool, user)
		postgresstoretest.InsertUser(t, pool, postgresstoretest.User{Username: mocks.OtherUser, Email: mocks.RegistrationEmail, PasswordHash: mocks.FirstHash})
		script := scriptText(t, scripts[len(scripts)-1])
		_, err := pool.Exec(t.Context(), script)
		pg, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || pg.Code != uniqueViolation {
			t.Fatalf("expected unique violation, got %v", err)
		}
		requireEmail(t, pool, mixedEmail, true)
		requireEmail(t, pool, mocks.RegistrationEmail, true)
	})
	t.Run("should reject capital letters on a fresh schema", func(t *testing.T) {
		pool := postgresstoretest.NewPool(t)
		now := mocks.RegistrationTime()
		_, err := pool.Exec(t.Context(), mocks.SeedRegistrationUser, user.Username, user.Email, user.PasswordHash, now, nil, nil, nil, 0)
		requireConstraint(t, err, emailCheck)
	})
}
