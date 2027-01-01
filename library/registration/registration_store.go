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

type Tx interface {
	TakeSignupMailToken(ctx context.Context, digest string, now time.Time) (bool, error)
	LockEmail(ctx context.Context, email string) (*StoredUser, error)
	LastVerificationAt(ctx context.Context, email string) (*time.Time, error)
	InsertVerification(ctx context.Context, email, digest string, issuedAt, expiresAt time.Time) error
	MarkNotice(ctx context.Context, userID int64, timestamp time.Time) error
	Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, timestamp time.Time) error
	LockVerification(ctx context.Context, digest string) (*StoredVerification, error)
	CreateUser(ctx context.Context, username, email, hash string, timestamp time.Time) (int64, error)
}
