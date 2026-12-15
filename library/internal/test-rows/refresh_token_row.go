package testrows

import (
	"context"
	_ "embed"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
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
}

func ReadRefreshTokens(tb testing.TB, ctx context.Context, pool *pgxpool.Pool) []RefreshTokenRow {
	tb.Helper()
	return readAll[RefreshTokenRow](tb, ctx, pool, ReadRefreshTokensQuery)
}

func EqualRefreshTokenRow(first, second RefreshTokenRow) bool {
	return first.ID == second.ID &&
		first.UserID == second.UserID &&
		first.TokenHash == second.TokenHash &&
		first.IssuedAt.Equal(second.IssuedAt) &&
		first.ExpiresAt.Equal(second.ExpiresAt) &&
		first.Persistent == second.Persistent &&
		equalTime(first.RevokedAt, second.RevokedAt) &&
		(first.ReplacedBy == second.ReplacedBy || first.ReplacedBy != nil && second.ReplacedBy != nil && *first.ReplacedBy == *second.ReplacedBy)
}
