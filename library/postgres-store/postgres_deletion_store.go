package postgresstore

import (
	"context"
	_ "embed"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
)

type DeletionStore struct{ pool *pgxpool.Pool }

type deletionTx struct{ credentialTx }

var _ deletion.Store = (*DeletionStore)(nil)

var _ deletion.Tx = (*deletionTx)(nil)

//go:embed queries/deletion/mark_user_deleted.sql
var markUserDeleted string

//go:embed queries/deletion/delete_users_deleted_before.sql
var deleteUsersDeletedBefore string

func NewDeletionStore(pool *pgxpool.Pool) *DeletionStore {
	return &DeletionStore{pool: pool}
}

func (store *DeletionStore) UserByID(ctx context.Context, userID int64) (*credentials.StoredUser, error) {
	if store == nil {
		return nil, errUninitializedStore
	}
	return NewCredentialStore(store.pool).UserByID(ctx, userID)
}

func (store *DeletionStore) InTransaction(ctx context.Context, work func(transaction deletion.Tx) error) error {
	if store == nil || store.pool == nil {
		return errUninitializedStore
	}
	return transact(ctx, store.pool, func(transaction pgx.Tx) error {
		return work(&deletionTx{tx: transaction})
	})
}

func (transaction *deletionTx) MarkUserDeleted(ctx context.Context, userID int64, timestamp time.Time) error {
	tag, err := transaction.tx.Exec(ctx, markUserDeleted, userID, timestamp)
	return requireRow(tag, err, errCredentialRowMissing)
}

func (store *DeletionStore) DeleteUsersDeletedBefore(ctx context.Context, deletedBefore time.Time, limit int) (int64, error) {
	if store == nil {
		return 0, errUninitializedStore
	}
	return deleteExpired(ctx, store.pool, deleteUsersDeletedBefore, deletedBefore, limit)
}
