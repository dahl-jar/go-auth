package testrows

import (
	"context"
	"database/sql"
	_ "embed"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed queries/read_reset_tokens.sql
var ReadResetTokensQuery string

type ResetTokenRow struct {
	MailID   sql.NullInt64
	UserID   int64
	Digest   string
	Issued   time.Time
	Expires  time.Time
	Attempts int
}

func ReadResetTokens(tb testing.TB, ctx context.Context, pool *pgxpool.Pool) []ResetTokenRow {
	tb.Helper()
	return readAll[ResetTokenRow](tb, ctx, pool, ReadResetTokensQuery)
}

func EqualResetTokenRow(first, second ResetTokenRow) bool {
	return first.MailID == second.MailID &&
		first.UserID == second.UserID &&
		first.Digest == second.Digest &&
		first.Issued.Equal(second.Issued) &&
		first.Expires.Equal(second.Expires) &&
		first.Attempts == second.Attempts
}
