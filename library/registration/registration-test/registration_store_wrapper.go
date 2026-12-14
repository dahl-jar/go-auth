package registrationtest

import (
	"context"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/registration"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

type (
	Store struct {
		transactions                                              signup.Store
		real                                                      verification.Store
		Limit                                                     int
		CheckedUsername                                           bool
		Done                                                      chan struct{}
		Steps, Tokens                                             []string
		Before, After, BeforeTransaction, BeforePurge, AfterPurge func(context.Context) error
	}
	tx struct {
		real  registration.Tx
		gates *Store
	}
)

var (
	_ signup.Store       = (*Store)(nil)
	_ verification.Store = (*Store)(nil)
	_ registration.Tx    = (*tx)(nil)
)

const (
	EmailStep        = "LockEmail"
	VerificationStep = "LockVerification"
	CreateStep       = "CreateUser"
)

func (store *Store) UsernameTaken(ctx context.Context, username string) (bool, error) {
	store.CheckedUsername = true
	return store.real.UsernameTaken(ctx, username)
}

func (store *Store) InTransaction(ctx context.Context, work func(registration.Tx) error) error {
	if err := store.pause(ctx, store.BeforeTransaction); err != nil {
		return err
	}
	err := store.transactions.InTransaction(ctx, func(inner registration.Tx) error { return work(&tx{real: inner, gates: store}) })
	if store.Done != nil {
		select {
		case store.Done <- struct{}{}:
		case <-ctx.Done():
		}
	}
	return err
}

func (store *Store) pause(ctx context.Context, hook func(context.Context) error) error {
	if hook == nil {
		return nil
	}
	return hook(ctx)
}

func (store *Store) DeleteExpiredVerifications(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	store.Limit = limit
	if err := store.pause(ctx, store.BeforePurge); err != nil {
		return 0, err
	}
	deletedCount, err := store.real.DeleteExpiredVerifications(ctx, expiredBefore, limit)
	if err != nil {
		return 0, err
	}
	return deletedCount, store.pause(ctx, store.AfterPurge)
}

func (transaction *tx) LockEmail(ctx context.Context, email string) (*registration.StoredUser, error) {
	store := transaction.gates
	store.Steps = append(store.Steps, EmailStep)
	if err := store.pause(ctx, store.Before); err != nil {
		return nil, err
	}
	user, err := transaction.real.LockEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	return user, store.pause(ctx, store.After)
}

func (transaction *tx) LockVerification(ctx context.Context, digest string) (*registration.StoredVerification, error) {
	transaction.gates.Steps = append(transaction.gates.Steps, VerificationStep)
	return transaction.real.LockVerification(ctx, digest)
}

func (store *Store) MarkAttempt(ctx context.Context, digest string, limit int) (*registration.StoredVerification, error) {
	return store.real.MarkAttempt(ctx, digest, limit)
}

func (transaction *tx) CreateUser(ctx context.Context, username, email, hash string, timestamp time.Time) (int64, error) {
	transaction.gates.Steps = append(transaction.gates.Steps, CreateStep)
	return transaction.real.CreateUser(ctx, username, email, hash, timestamp)
}

func (transaction *tx) MarkNotice(ctx context.Context, userID int64, timestamp time.Time) error {
	return transaction.real.MarkNotice(ctx, userID, timestamp)
}

func (transaction *tx) LastVerificationAt(ctx context.Context, email string) (*time.Time, error) {
	return transaction.real.LastVerificationAt(ctx, email)
}

func (transaction *tx) InsertVerification(ctx context.Context, email, digest string, issuedAt, expiresAt time.Time) error {
	return transaction.real.InsertVerification(ctx, email, digest, issuedAt, expiresAt)
}

func (transaction *tx) Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, timestamp time.Time) error {
	transaction.gates.Tokens = append(transaction.gates.Tokens, message.Token)
	return transaction.real.Enqueue(ctx, message, sealedToken, timestamp)
}
