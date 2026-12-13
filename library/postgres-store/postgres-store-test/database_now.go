package postgresstoretest

import (
	_ "embed"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed queries/database/database_now.sql
var databaseNow string

func DatabaseNow(tb testing.TB, pool *pgxpool.Pool) time.Time {
	tb.Helper()
	var now time.Time
	if err := pool.QueryRow(tb.Context(), databaseNow).Scan(&now); err != nil {
		tb.Fatal(err)
	}
	return now.UTC()
}
