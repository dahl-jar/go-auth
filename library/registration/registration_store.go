package registration

import (
	"context"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"
)

type StoredUser struct {
	ID       int64
	Deleted  bool
	NoticeAt *time.Time
}

type StoredVerification struct {
	Email     string
	ExpiresAt time.Time
	Attempts  int
}

type Store interface {
	MarkAttempt(ctx context.Context, digest string, limit int) (*StoredVerification, error)
	UsernameTaken(ctx context.Context, username string) (bool, error)
	InTransaction(ctx context.Context, work func(tx Tx) error) error
	DeleteExpiredVerifications(ctx context.Context, expiredBefore time.Time, limit int) (int64, error)
}

type Tx interface {
	LockEmail(ctx context.Context, email string) (*StoredUser, error)
	LastVerificationAt(ctx context.Context, email string) (*time.Time, error)
	InsertVerification(ctx context.Context, email, digest string, issuedAt, expiresAt time.Time) error
	MarkNotice(ctx context.Context, userID int64, at time.Time) error
	Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, at time.Time) error
	LockVerification(ctx context.Context, digest string) (*StoredVerification, error)
	CreateUser(ctx context.Context, username, email, hash string, at time.Time) (int64, error)
}
