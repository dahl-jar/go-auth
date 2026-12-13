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

func (s *Store) UsernameTaken(ctx context.Context, username string) (bool, error) {
	s.CheckedUsername = true
	return s.real.UsernameTaken(ctx, username)
}

func (s *Store) InTransaction(ctx context.Context, work func(registration.Tx) error) error {
	if err := s.pause(ctx, s.BeforeTransaction); err != nil {
		return err
	}
	err := s.transactions.InTransaction(ctx, func(inner registration.Tx) error { return work(&tx{real: inner, gates: s}) })
	if s.Done != nil {
		select {
		case s.Done <- struct{}{}:
		case <-ctx.Done():
		}
	}
	return err
}

func (s *Store) pause(ctx context.Context, hook func(context.Context) error) error {
	if hook == nil {
		return nil
	}
	return hook(ctx)
}

func (s *Store) DeleteExpiredVerifications(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	s.Limit = limit
	if err := s.pause(ctx, s.BeforePurge); err != nil {
		return 0, err
	}
	n, err := s.real.DeleteExpiredVerifications(ctx, expiredBefore, limit)
	if err != nil {
		return 0, err
	}
	return n, s.pause(ctx, s.AfterPurge)
}

func (x *tx) LockEmail(ctx context.Context, email string) (*registration.StoredUser, error) {
	s := x.gates
	s.Steps = append(s.Steps, EmailStep)
	if err := s.pause(ctx, s.Before); err != nil {
		return nil, err
	}
	u, err := x.real.LockEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	return u, s.pause(ctx, s.After)
}

func (x *tx) LockVerification(ctx context.Context, digest string) (*registration.StoredVerification, error) {
	x.gates.Steps = append(x.gates.Steps, VerificationStep)
	return x.real.LockVerification(ctx, digest)
}

func (s *Store) MarkAttempt(ctx context.Context, digest string, limit int) (*registration.StoredVerification, error) {
	return s.real.MarkAttempt(ctx, digest, limit)
}

func (x *tx) CreateUser(ctx context.Context, username, email, hash string, at time.Time) (int64, error) {
	x.gates.Steps = append(x.gates.Steps, CreateStep)
	return x.real.CreateUser(ctx, username, email, hash, at)
}

func (x *tx) MarkNotice(ctx context.Context, userID int64, at time.Time) error {
	return x.real.MarkNotice(ctx, userID, at)
}

func (x *tx) LastVerificationAt(ctx context.Context, email string) (*time.Time, error) {
	return x.real.LastVerificationAt(ctx, email)
}

func (x *tx) InsertVerification(ctx context.Context, email, digest string, issuedAt, expiresAt time.Time) error {
	return x.real.InsertVerification(ctx, email, digest, issuedAt, expiresAt)
}

func (x *tx) Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, at time.Time) error {
	x.gates.Tokens = append(x.gates.Tokens, message.Token)
	return x.real.Enqueue(ctx, message, sealedToken, at)
}
