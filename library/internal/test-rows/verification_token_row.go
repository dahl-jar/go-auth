package testrows

import (
	"context"
	_ "embed"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed queries/read_verification_tokens.sql
var readVerificationTokensQuery string

type VerificationTokenRow struct {
	Email    string
	Digest   string
	Issued   time.Time
	Expires  time.Time
	Attempts int
}

func ReadVerificationTokens(tb testing.TB, ctx context.Context, pool *pgxpool.Pool) []VerificationTokenRow {
	tb.Helper()
	return readAll[VerificationTokenRow](tb, ctx, pool, readVerificationTokensQuery)
}

func EqualVerificationTokenRow(first, second VerificationTokenRow) bool {
	return first.Email == second.Email &&
		first.Digest == second.Digest &&
		first.Issued.Equal(second.Issued) &&
		first.Expires.Equal(second.Expires) &&
		first.Attempts == second.Attempts
}
