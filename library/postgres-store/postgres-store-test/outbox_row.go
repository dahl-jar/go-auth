package postgresstoretest

import (
	_ "embed"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed queries/outbox/insert_outbox_row.sql
var insertOutboxRow string

//go:embed queries/outbox/read_outbox_rows.sql
var readOutboxRows string

type OutboxRow struct {
	ID            int64
	Kind          string
	Recipient     string
	SealedToken   []byte
	ExpiresAt     time.Time
	AttemptCount  int64
	NextAttemptAt time.Time
	CreatedAt     time.Time
}

var _ slog.LogValuer = OutboxRow{}

func (r OutboxRow) LogValue() slog.Value {
	return slog.GroupValue(slog.Int64("id", r.ID), slog.String("kind", r.Kind), slog.Time("expires_at", r.ExpiresAt.UTC()))
}

func InsertOutboxRow(tb testing.TB, pool *pgxpool.Pool, row OutboxRow) int64 {
	tb.Helper()
	id, err := TryInsertOutboxRow(tb, pool, row)
	if err != nil {
		tb.Fatal(err)
	}
	return id
}

func TryInsertOutboxRow(tb testing.TB, pool *pgxpool.Pool, row OutboxRow) (int64, error) {
	tb.Helper()
	var id int64
	err := pool.QueryRow(tb.Context(), insertOutboxRow, row.Kind, row.Recipient, row.SealedToken, row.ExpiresAt, row.AttemptCount, row.NextAttemptAt, row.CreatedAt).Scan(&id)
	return id, err
}

func ReadOutboxRows(tb testing.TB, pool *pgxpool.Pool) []OutboxRow {
	tb.Helper()
	rows, err := pool.Query(tb.Context(), readOutboxRows)
	if err != nil {
		tb.Fatal(err)
	}
	defer rows.Close()
	var result []OutboxRow
	for rows.Next() {
		var r OutboxRow
		if err := rows.Scan(&r.ID, &r.Kind, &r.Recipient, &r.SealedToken, &r.ExpiresAt, &r.AttemptCount, &r.NextAttemptAt, &r.CreatedAt); err != nil {
			tb.Fatal(err)
		}
		r.ExpiresAt = r.ExpiresAt.UTC()
		r.NextAttemptAt = r.NextAttemptAt.UTC()
		r.CreatedAt = r.CreatedAt.UTC()
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		tb.Fatal(err)
	}
	return result
}
