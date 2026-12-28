package sessionstoretests

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

func TestShouldFinishCommitAfterCancellation(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := postgresstoretest.BoundedContext(t, fixture.pool)
	_, err := fixture.pool.Exec(ctx, testlocks.RequireOneSession)
	testlogs.Must(t, err)
	holder, err := fixture.pool.Begin(ctx)
	testlogs.Must(t, err)
	defer postgresstoretest.Rollback(t, ctx, holder)
	holdToken(t, ctx, holder, tokenFor(fixture.userID))
	input := tokenFor(fixture.userID)
	token := testrows.RefreshTokenRow{UserID: input.UserID, TokenHash: input.TokenHash, IssuedAt: input.IssuedAt, ExpiresAt: input.ExpiresAt, Persistent: input.Persistent, SessionID: input.SessionID}
	caller, cancel := context.WithCancel(ctx)
	defer cancel()
	inserted := make(chan struct{})

	worker := testlocks.Start(t, caller, func(ctx context.Context) error {
		return fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			id, err := transaction.InsertRefreshToken(ctx, input)
			if err != nil {
				return err
			}
			token.ID = id
			close(inserted)
			return nil
		})
	})
	testlocks.WaitForBlocked(t, ctx, fixture.pool, testlocks.TransactionLockWait, worker.Result)
	select {
	case <-inserted:
	default:
		t.Fatal("insert blocked before commit")
	}
	cancel()
	testlogs.Must(t, holder.Rollback(ctx))

	testlogs.Must(t, <-worker.Result)
	fixture.wantTokens(t, token)
}

func holdToken(t *testing.T, ctx context.Context, holder pgx.Tx, token session.NewRefreshToken) {
	t.Helper()
	var tokenID int64
	row := holder.QueryRow(ctx, mocks.SeedToken, token.TokenHash, token.UserID, token.ExpiresAt, token.IssuedAt, token.Persistent, token.SessionID)
	testlogs.Must(t, row.Scan(&tokenID))
}
