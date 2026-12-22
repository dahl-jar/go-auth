package postgresstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const transactionEndTimeout = 5 * time.Second

func transact(ctx context.Context, pool *pgxpool.Pool, work func(transaction pgx.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	transaction, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer rollback(ctx, transaction)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := work(transaction); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), transactionEndTimeout)
	defer cancel()
	return transaction.Commit(commitCtx)
}

func rollback(ctx context.Context, transaction pgx.Tx) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), transactionEndTimeout)
	defer cancel()
	_ = transaction.Rollback(cleanup)
}

func requireRow(tag pgconn.CommandTag, err, missing error) error {
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return missing
	}
	return nil
}

func deleteExpired(ctx context.Context, pool *pgxpool.Pool, query string, expiredBefore time.Time, limit int) (int64, error) {
	if pool == nil {
		return 0, errUninitializedStore
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	tag, err := pool.Exec(ctx, query, expiredBefore, limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
