package testrows

import (
	"bytes"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func EqualOutboxRow(got, want postgresstoretest.OutboxRow) bool {
	return got.ID == want.ID &&
		got.Kind == want.Kind &&
		got.Recipient == want.Recipient &&
		(got.SealedToken == nil) == (want.SealedToken == nil) &&
		bytes.Equal(got.SealedToken, want.SealedToken) &&
		got.AttemptCount == want.AttemptCount &&
		postgresstoretest.UTC(got.ExpiresAt, want.ExpiresAt) &&
		postgresstoretest.UTC(got.NextAttemptAt, want.NextAttemptAt) &&
		postgresstoretest.UTC(got.CreatedAt, want.CreatedAt)
}

func WantOutboxRows(t *testing.T, pool *pgxpool.Pool, want ...postgresstoretest.OutboxRow) {
	t.Helper()
	rows := postgresstoretest.ReadOutboxRows(t, pool)
	if len(rows) != len(want) {
		t.Fatalf("got %d rows, want %d", len(rows), len(want))
	}
	for i, row := range rows {
		if !EqualOutboxRow(row, want[i]) {
			t.Fatalf("unexpected row at %d", i)
		}
	}
}
