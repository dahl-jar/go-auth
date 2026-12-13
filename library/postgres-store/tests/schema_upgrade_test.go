package postgresstoretests

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const (
	upgradesDir = "../upgrades"
	baseline    = "0000_base.sql"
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

func TestShouldUpgradeSchema(t *testing.T) {
	pool := postgresstoretest.NewEmptyPool(t)
	want := catalog(t, postgresstoretest.NewPool(t))
	if len(catalog(t, pool)) != 0 || len(want) == 0 {
		t.Fatal("unexpected initial catalogs")
	}
	for i, name := range upgrades(t) {
		script, err := os.ReadFile(filepath.Join(upgradesDir, name))
		check(t, err)
		runs := upgradeRuns
		if i == 0 {
			runs = 1
		}
		for range runs {
			_, err = pool.Exec(t.Context(), string(script))
			check(t, err)
		}
	}
	if !slices.Equal(catalog(t, pool), want) {
		t.Fatal("upgrade differs from fresh schema")
	}
}
