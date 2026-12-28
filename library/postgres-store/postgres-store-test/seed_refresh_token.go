package postgresstoretest

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

func SeedToken(t *testing.T, pool *pgxpool.Pool, token session.NewRefreshToken) int64 {
	t.Helper()

	var tokenID int64
	testlogs.Must(t, pool.QueryRow(t.Context(), mocks.SeedToken, token.TokenHash, token.UserID, token.ExpiresAt, token.IssuedAt, token.Persistent, token.SessionID).Scan(&tokenID))
	return tokenID
}
