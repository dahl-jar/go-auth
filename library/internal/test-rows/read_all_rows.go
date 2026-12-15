package testrows

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func readAll[Row any](tb testing.TB, ctx context.Context, pool *pgxpool.Pool, query string) []Row {
	tb.Helper()
	rows, err := pool.Query(ctx, query)
	if err != nil {
		tb.Fatal(err)
	}
	result, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Row])
	if err != nil {
		tb.Fatal(err)
	}
	return result
}
