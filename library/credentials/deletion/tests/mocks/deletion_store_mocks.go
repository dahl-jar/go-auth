package mocks

import (
	"context"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	"github.com/dahl-jar/go-auth/library/outbox"
)

type DeletionStore struct {
	Store                                       deletion.Store
	Before                                      func()
	ReadError, MarkError, MailError, PurgeError error
	Cutoff                                      time.Time
	Limit                                       int
}

type deletionTransaction struct {
	deletion.Tx
	store *DeletionStore
}

var _ deletion.Store = (*DeletionStore)(nil)

var _ deletion.Tx = (*deletionTransaction)(nil)

func (store *DeletionStore) UserByID(ctx context.Context, userID int64) (*credentials.StoredUser, error) {
	if store.ReadError != nil {
		return nil, store.ReadError
	}
	return store.Store.UserByID(ctx, userID)
}

func (store *DeletionStore) InTransaction(ctx context.Context, work func(deletion.Tx) error) error {
	if store.Before != nil {
		store.Before()
	}
	return store.Store.InTransaction(ctx, func(transaction deletion.Tx) error {
		return work(&deletionTransaction{Tx: transaction, store: store})
	})
}

func (transaction *deletionTransaction) MarkUserDeleted(ctx context.Context, userID int64, timestamp time.Time) error {
	if transaction.store.MarkError != nil {
		return transaction.store.MarkError
	}
	return transaction.Tx.MarkUserDeleted(ctx, userID, timestamp)
}

func (transaction *deletionTransaction) Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, timestamp time.Time) (int64, error) {
	if transaction.store.MailError != nil {
		return 0, transaction.store.MailError
	}
	return transaction.Tx.Enqueue(ctx, message, sealedToken, timestamp)
}

func (store *DeletionStore) DeleteUsersDeletedBefore(ctx context.Context, deletedBefore time.Time, limit int) (int64, error) {
	store.Cutoff, store.Limit = deletedBefore, limit
	if store.PurgeError != nil {
		return 0, store.PurgeError
	}
	return store.Store.DeleteUsersDeletedBefore(ctx, deletedBefore, limit)
}
