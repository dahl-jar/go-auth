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
	inner credentials.Tx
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
		if err := work(&transaction{inner: inner, owner: store}); err != nil {
			return err
		}
		return store.fail("commit")
	})
	if err != nil {
		return err
	}
	return pause(ctx, store.after)
}

func (store *Store) UserByID(ctx context.Context, id int64) (*credentials.StoredUser, error) {
	if err := store.fail("UserByID"); err != nil {
		return nil, err
	}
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
	if err := wrapped.owner.fail("LockUserByEmail"); err != nil {
		return nil, err
	}
	user, err := wrapped.inner.LockUserByEmail(ctx, email)
	return wrapped.afterLock(ctx, user, err)
}

func (wrapped *transaction) LockUserByID(ctx context.Context, id int64) (*credentials.StoredUser, error) {
	if err := wrapped.owner.fail("LockUserByID"); err != nil {
		return nil, err
	}
	user, err := wrapped.inner.LockUserByID(ctx, id)
	return wrapped.afterLock(ctx, user, err)
}

func (wrapped *transaction) LastResetAt(ctx context.Context, id int64) (*time.Time, error) {
	if err := wrapped.owner.fail("LastResetAt"); err != nil {
		return nil, err
	}
	return wrapped.inner.LastResetAt(ctx, id)
}

func (wrapped *transaction) InsertResetToken(ctx context.Context, id int64, digest string, issued, expires time.Time) error {
	if err := wrapped.owner.fail("InsertResetToken"); err != nil {
		return err
	}
	return wrapped.inner.InsertResetToken(ctx, id, digest, issued, expires)
}

func (wrapped *transaction) LockResetToken(ctx context.Context, digest string) (*credentials.StoredResetToken, error) {
	if err := wrapped.owner.fail("LockResetToken"); err != nil {
		return nil, err
	}
	return wrapped.inner.LockResetToken(ctx, digest)
}

func (wrapped *transaction) ReplacePasswordHash(ctx context.Context, id int64, hash string) error {
	if err := wrapped.owner.fail("ReplacePasswordHash"); err != nil {
		return err
	}
	return wrapped.inner.ReplacePasswordHash(ctx, id, hash)
}

func (wrapped *transaction) MarkEmailVerified(ctx context.Context, id int64, now time.Time) error {
	if err := wrapped.owner.fail("MarkEmailVerified"); err != nil {
		return err
	}
	return wrapped.inner.MarkEmailVerified(ctx, id, now)
}

func (wrapped *transaction) RevokeSessions(ctx context.Context, id int64, kept string, now time.Time) error {
	if err := wrapped.owner.fail("RevokeSessions"); err != nil {
		return err
	}
	return wrapped.inner.RevokeSessions(ctx, id, kept, now)
}

func (wrapped *transaction) DeleteResetTokens(ctx context.Context, id int64) error {
	if err := wrapped.owner.fail("DeleteResetTokens"); err != nil {
		return err
	}
	return wrapped.inner.DeleteResetTokens(ctx, id)
}

func (wrapped *transaction) DeleteResetMail(ctx context.Context, email string) error {
	if err := wrapped.owner.fail("DeleteResetMail"); err != nil {
		return err
	}
	return wrapped.inner.DeleteResetMail(ctx, email)
}

func (wrapped *transaction) Enqueue(ctx context.Context, message outbox.Message, sealed []byte, now time.Time) error {
	if message.Token != "" {
		return errPlainToken
	}
	if err := wrapped.owner.fail("Enqueue"); err != nil {
		return err
	}
	return wrapped.inner.Enqueue(ctx, message, sealed, now)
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
