package postgresstoretests

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

func TestShouldFinishCommitAfterCancellation(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := fixture.bounded(t)
	_, err := fixture.pool.Exec(ctx, testlocks.RequireOneSession)
	testlogs.Must(t, err)
	holder, err := fixture.pool.Begin(ctx)
	testlogs.Must(t, err)
	defer rollback(t, ctx, holder)
	holdToken(t, ctx, holder, tokenFor(fixture.userID))
	token := tokenRecord{NewRefreshToken: tokenFor(fixture.userID)}
	caller, cancel := context.WithCancel(ctx)
	defer cancel()
	inserted := make(chan struct{})

	worker := testlocks.Start(t, caller, func(ctx context.Context) error {
		return fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			id, err := transaction.InsertRefreshToken(ctx, token.NewRefreshToken)
			if err != nil {
				return err
			}
			token.tokenID = id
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
	fixture.wantRows(t, token)
}

func holdToken(t *testing.T, ctx context.Context, holder pgx.Tx, token session.NewRefreshToken) {
	t.Helper()
	var tokenID int64
	row := holder.QueryRow(ctx, mocks.SeedToken, token.TokenHash, token.UserID, token.ExpiresAt, token.IssuedAt, token.Persistent)
	testlogs.Must(t, row.Scan(&tokenID))
}
