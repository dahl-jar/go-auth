package postgresstoretest

import (
	"context"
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

func (row OutboxRow) LogValue() slog.Value {
	return slog.GroupValue(slog.Int64("id", row.ID), slog.String("kind", row.Kind), slog.Time("expires_at", row.ExpiresAt.UTC()))
}

func InsertOutboxRow(tb testing.TB, pool *pgxpool.Pool, row OutboxRow) int64 {
	tb.Helper()
	messageID, err := TryInsertOutboxRow(tb, pool, row)
	if err != nil {
		tb.Fatal(err)
	}
	return messageID
}

func TryInsertOutboxRow(tb testing.TB, pool *pgxpool.Pool, row OutboxRow) (int64, error) {
	tb.Helper()
	var messageID int64
	err := pool.QueryRow(tb.Context(), insertOutboxRow, row.Kind, row.Recipient, row.SealedToken, row.ExpiresAt, row.AttemptCount, row.NextAttemptAt, row.CreatedAt).Scan(&messageID)
	return messageID, err
}

func ReadOutboxRows(tb testing.TB, pool *pgxpool.Pool) []OutboxRow {
	tb.Helper()
	return ReadOutboxRowsContext(tb, tb.Context(), pool)
}

func ReadOutboxRowsContext(tb testing.TB, ctx context.Context, pool *pgxpool.Pool) []OutboxRow {
	tb.Helper()
	rows, err := pool.Query(ctx, readOutboxRows)
	if err != nil {
		tb.Fatal(err)
	}
	defer rows.Close()
	var result []OutboxRow
	for rows.Next() {
		var row OutboxRow
		if err := rows.Scan(&row.ID, &row.Kind, &row.Recipient, &row.SealedToken, &row.ExpiresAt, &row.AttemptCount, &row.NextAttemptAt, &row.CreatedAt); err != nil {
			tb.Fatal(err)
		}
		row.ExpiresAt = row.ExpiresAt.UTC()
		row.NextAttemptAt = row.NextAttemptAt.UTC()
		row.CreatedAt = row.CreatedAt.UTC()
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		tb.Fatal(err)
	}
	return result
}
