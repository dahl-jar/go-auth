package testlocks

import (
	"context"
	_ "embed"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const lockPollInterval = time.Millisecond

//go:embed queries/transaction_lock_wait.sql
var TransactionLockWait string

func WaitForBlocked[T any](t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, done <-chan T) {
	t.Helper()
	observer, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := observer.Close(context.WithoutCancel(ctx)); closeErr != nil {
			t.Fatal(closeErr)
		}
	}()
	ticker := time.NewTicker(lockPollInterval)
	defer ticker.Stop()
	for {
		select {
		case result := <-done:
			t.Fatalf("operation completed before lock wait: %v", result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
			var blocked bool
			if err := observer.QueryRow(ctx, query).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				return
			}
		}
	}
}
