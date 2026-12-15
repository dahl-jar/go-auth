package testlocks

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

type RowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

//go:embed queries/probe_user_lock.sql
var ProbeUserLock string

func Probe(ctx context.Context, querier RowQuerier, query string, key any) error {
	var found any
	return querier.QueryRow(ctx, query, key).Scan(&found)
}
