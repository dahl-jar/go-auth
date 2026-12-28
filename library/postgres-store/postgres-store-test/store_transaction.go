package postgresstoretest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func BoundedContext(t *testing.T, pool *pgxpool.Pool) context.Context {
	t.Helper()
	if pool.Config().MaxConns != mocks.Contenders {
		t.Fatal("wrong pool size")
	}
	ctx, cancel := context.WithTimeout(t.Context(), mocks.TestTimeout)
	t.Cleanup(cancel)
	return ctx
}

func HoldUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool, userID int64) (pgx.Tx, int64) {
	t.Helper()
	holder, err := pool.Begin(ctx)
	testlogs.Must(t, err)
	t.Cleanup(func() { Rollback(t, ctx, holder) })
	var lockedID int64
	testlogs.Must(t, holder.QueryRow(ctx, mocks.HoldUser, userID).Scan(&lockedID))
	return holder, lockedID
}

func Rollback(t *testing.T, ctx context.Context, transaction pgx.Tx) {
	t.Helper()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), mocks.TestTimeout)
	defer cancel()
	if err := transaction.Rollback(cleanup); !errors.Is(err, pgx.ErrTxClosed) {
		testlogs.Must(t, err)
	}
}

func Canceled(ctx context.Context) context.Context {
	child, cancel := context.WithCancel(ctx)
	cancel()
	return child
}

func Expired(ctx context.Context) context.Context {
	expired, cancel := context.WithDeadline(ctx, time.Time{})
	defer cancel()
	return expired
}
