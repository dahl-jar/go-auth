package schematests

import (
	"slices"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const (
	sessionUpgrade      = "0005_session_id.sql"
	expiryUpgrade       = "0006_session_expiry.sql"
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

func oldSessions(t *testing.T, scripts []string, user postgresstoretest.User) (*pgxpool.Pool, string) {
	t.Helper()
	pool, _ := baselinePool(t, scripts[0], user)
	for _, name := range scripts[1:] {
		if name == sessionUpgrade {
			break
		}
		postgresstoretest.Execute(t, t.Context(), pool, postgresstoretest.ScriptText(t, name))
	}
	postgresstoretest.InsertUser(t, pool, postgresstoretest.User{
		Username: mocks.OtherUser, Email: mocks.OtherEmail, PasswordHash: mocks.FirstHash,
	})
	postgresstoretest.Execute(t, t.Context(), pool, mocks.SeedOldSessions, user.Username, mocks.OtherUser)
	return pool, postgresstoretest.ScriptText(t, sessionUpgrade)
}

func upgradedSessions(t *testing.T, scripts []string, user postgresstoretest.User) (*pgxpool.Pool, string, []testrows.RefreshTokenRow) {
	t.Helper()
	pool, script := oldSessions(t, scripts, user)
	postgresstoretest.Execute(t, t.Context(), pool, script)
	return pool, script, testrows.ReadRefreshTokens(t, t.Context(), pool)
}

func wantRotatedSession(t *testing.T, rows, previous []testrows.RefreshTokenRow) {
	t.Helper()
	const chainLength = 3
	if len(rows) != len(previous)+1 {
		t.Fatalf("got %d tokens after rotation, want %d", len(rows), len(previous)+1)
	}
	original := rows[:len(previous)]
	wantSessionGroups(t, original)
	if rows[len(previous)].SessionID != original[0].SessionID {
		t.Fatal("successor has a different session ID from its predecessors")
	}
	testrows.WantRefreshTokens(t, original[chainLength:], previous[chainLength:]...)
}

func wantSessionGroups(t *testing.T, rows []testrows.RefreshTokenRow) {
	t.Helper()
	const tokenCount = 7
	if len(rows) != tokenCount {
		t.Fatalf("got %d rows, want %d", len(rows), tokenCount)
	}
	chain, single, ended := rows[0].SessionID, rows[3].SessionID, rows[4].SessionID
	other := rows[6].SessionID
	const groupCount = 4
	groups := map[string]bool{chain: true, single: true, ended: true, other: true}
	if len(groups) != groupCount || groups[""] || groups[uuid.Nil().String()] {
		t.Fatal("expected distinct nonzero session IDs")
	}
	for index, want := range []string{chain, chain, chain, single, ended, ended, other} {
		if rows[index].SessionID != want {
			t.Errorf("wrong session for token %d", rows[index].ID)
		}
	}
}

func wantFixedEnds(t *testing.T, pool *pgxpool.Pool, tokenCount int) {
	t.Helper()
	rows, err := pool.Query(t.Context(), mocks.ReadSessionEnds)
	testlogs.Must(t, err)
	matches, err := pgx.CollectRows(rows, pgx.RowTo[bool])
	testlogs.Must(t, err)
	if len(matches) != tokenCount || slices.Contains(matches, false) {
		t.Errorf("fixed ends match = %v, want %d matches", matches, tokenCount)
	}
}
