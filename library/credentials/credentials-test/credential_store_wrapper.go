package credentialstest

import (
	"context"
	"errors"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/change"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
)

var errPlainToken = errors.New("credentialstest: plaintext token in outbox")

type Store struct {
	base                  *postgresstore.CredentialStore
	before, locked, after func(context.Context) error
	fault                 string
	failure               error
}

type transaction struct {
	credentials.Tx
	owner *Store
}

var (
	_ reset.Store    = (*Store)(nil)
	_ change.Store   = (*Store)(nil)
	_ credentials.Tx = (*transaction)(nil)
)

func Wrap(base *postgresstore.CredentialStore) *Store {
	return &Store{base: base}
}

func (store *Store) fail(step string) error {
	if store.fault == step {
		return store.failure
	}
	return nil
}

func pause(ctx context.Context, callback func(context.Context) error) error {
	if callback == nil {
		return nil
	}
	return callback(ctx)
}

func (store *Store) InTransaction(ctx context.Context, work func(credentials.Tx) error) error {
	if err := pause(ctx, store.before); err != nil {
		return err
	}
	if err := store.fail("begin"); err != nil {
		return err
	}
	err := store.base.InTransaction(ctx, func(inner credentials.Tx) error {
		return work(&transaction{Tx: inner, owner: store})
	})
	if err != nil {
		return err
	}
	return pause(ctx, store.after)
}

func (store *Store) UserByID(ctx context.Context, id int64) (*credentials.StoredUser, error) {
	return store.base.UserByID(ctx, id)
}

func (store *Store) MarkResetAttempt(ctx context.Context, digest string, limit int) (*credentials.StoredResetToken, error) {
	if err := store.fail("MarkResetAttempt"); err != nil {
		return nil, err
	}
	return store.base.MarkResetAttempt(ctx, digest, limit)
}

func (store *Store) DeleteExpiredResetTokens(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if err := store.fail("DeleteExpiredResetTokens"); err != nil {
		return 0, err
	}
	return store.base.DeleteExpiredResetTokens(ctx, cutoff, limit)
}

func (wrapped *transaction) LockUserByEmail(ctx context.Context, email string) (*credentials.StoredUser, error) {
	user, err := wrapped.Tx.LockUserByEmail(ctx, email)
	return wrapped.afterLock(ctx, user, err)
}

func (wrapped *transaction) LockUserByID(ctx context.Context, id int64) (*credentials.StoredUser, error) {
	user, err := wrapped.Tx.LockUserByID(ctx, id)
	return wrapped.afterLock(ctx, user, err)
}

func (wrapped *transaction) Enqueue(ctx context.Context, message outbox.Message, sealed []byte, now time.Time) (int64, error) {
	if message.Token != "" {
		return 0, errPlainToken
	}
	return wrapped.Tx.Enqueue(ctx, message, sealed, now)
}

func (wrapped *transaction) afterLock(ctx context.Context, user *credentials.StoredUser, err error) (*credentials.StoredUser, error) {
	if err != nil || user == nil {
		return user, err
	}
	if err := pause(ctx, wrapped.owner.locked); err != nil {
		return nil, err
	}
	return user, nil
}
