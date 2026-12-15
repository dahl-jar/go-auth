package postgresstoretests

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const (
	registrationUpgrade = "0002_registration.sql"
	upgradesDir         = "../upgrades"
	baseline            = "0000_session.sql"
	upgradeRuns         = 2
)

func catalog(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, err := pool.Query(t.Context(), mocks.SchemaCatalog)
	testlogs.Must(t, err)
	defer rows.Close()
	var items []string
	for rows.Next() {
		var item string
		testlogs.Must(t, rows.Scan(&item))
		items = append(items, item)
	}
	testlogs.Must(t, rows.Err())
	return items
}

func upgrades(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(upgradesDir)
	testlogs.Must(t, err)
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
	testlogs.Must(t, err)
	return string(script)
}

func emailExists(t *testing.T, pool *pgxpool.Pool, email string) bool {
	t.Helper()
	var found bool
	row := pool.QueryRow(t.Context(), mocks.HasRegistrationUser, email)
	err := row.Scan(&found)
	testlogs.Must(t, err)
	return found
}

func wantEmail(t *testing.T, pool *pgxpool.Pool, email string) {
	t.Helper()
	if !emailExists(t, pool, email) {
		t.Fatalf("missing email %s", email)
	}
}

func wantNoEmail(t *testing.T, pool *pgxpool.Pool, email string) {
	t.Helper()
	if emailExists(t, pool, email) {
		t.Fatalf("unexpected email %s", email)
	}
}

func baselinePool(t *testing.T, user postgresstoretest.User) (*pgxpool.Pool, []string) {
	t.Helper()
	pool := postgresstoretest.NewEmptyPool(t)
	fresh := postgresstoretest.NewPool(t)
	want := catalog(t, fresh)
	if len(catalog(t, pool)) != 0 || len(want) == 0 {
		t.Fatal("unexpected initial catalogs")
	}
	base := scriptText(t, baseline)
	_, err := pool.Exec(t.Context(), base)
	testlogs.Must(t, err)
	postgresstoretest.InsertUser(t, pool, user)
	return pool, want
}

func collisionPool(t *testing.T, scripts []string, user postgresstoretest.User) *pgxpool.Pool {
	t.Helper()
	pool := postgresstoretest.NewEmptyPool(t)
	for _, name := range scripts {
		if name == registrationUpgrade {
			break
		}
		script := scriptText(t, name)
		_, err := pool.Exec(t.Context(), script)
		testlogs.Must(t, err)
	}
	postgresstoretest.InsertUser(t, pool, user)
	postgresstoretest.InsertUser(t, pool, postgresstoretest.User{Username: mocks.OtherUser, Email: mocks.RegistrationEmail, PasswordHash: mocks.FirstHash})
	return pool
}
