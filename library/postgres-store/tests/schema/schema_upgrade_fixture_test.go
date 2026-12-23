package schematests

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const (
	registrationUpgrade = "0002_registration.sql"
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

func baselinePool(t *testing.T, script string, user postgresstoretest.User) (*pgxpool.Pool, []string) {
	t.Helper()
	pool := postgresstoretest.NewEmptyPool(t)
	fresh := postgresstoretest.NewPool(t)
	want := catalog(t, fresh)
	if len(catalog(t, pool)) != 0 || len(want) == 0 {
		t.Fatal("unexpected initial catalogs")
	}
	base := postgresstoretest.ScriptText(t, script)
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
		script := postgresstoretest.ScriptText(t, name)
		_, err := pool.Exec(t.Context(), script)
		testlogs.Must(t, err)
	}
	postgresstoretest.InsertUser(t, pool, user)
	postgresstoretest.InsertUser(t, pool, postgresstoretest.User{Username: mocks.OtherUser, Email: mocks.RegistrationEmail, PasswordHash: mocks.FirstHash})
	return pool
}
