package testrows

import (
	"context"
	_ "embed"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

//go:embed queries/read_refresh_tokens.sql
var ReadRefreshTokensQuery string

type RefreshTokenRow struct {
	ID         int64
	UserID     int64
	TokenHash  string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Persistent bool
	RevokedAt  *time.Time
	ReplacedBy *int64
	SessionID  string
}

func ReadRefreshTokens(tb testing.TB, ctx context.Context, pool *pgxpool.Pool) []RefreshTokenRow {
	tb.Helper()
	return readAll[RefreshTokenRow](tb, ctx, pool, ReadRefreshTokensQuery)
}

func equalRefreshToken(first, second RefreshTokenRow) bool {
	return first.ID == second.ID &&
		first.SessionID == second.SessionID &&
		first.UserID == second.UserID &&
		first.TokenHash == second.TokenHash &&
		first.IssuedAt.Equal(second.IssuedAt) &&
		first.ExpiresAt.Equal(second.ExpiresAt) &&
		first.Persistent == second.Persistent &&
		postgresstoretest.EqualTime(first.RevokedAt, second.RevokedAt) &&
		equalID(first.ReplacedBy, second.ReplacedBy)
}

func equalID(first, second *int64) bool {
	return first == second || first != nil && second != nil && *first == *second
}

func WantRefreshTokens(t *testing.T, rows []RefreshTokenRow, want ...RefreshTokenRow) bool {
	t.Helper()
	matches := len(rows) == len(want)
	for position, row := range rows {
		if position >= len(want) || !equalRefreshToken(row, want[position]) {
			t.Errorf("unexpected token row %d at position %d", row.ID, position)
			matches = false
		}
	}
	if len(rows) != len(want) {
		t.Errorf("got %d token rows, want %d", len(rows), len(want))
	}
	return matches
}
