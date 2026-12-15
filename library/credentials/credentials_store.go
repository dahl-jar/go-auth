package credentials

import (
	"context"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"
)

const privateValue = "[redacted]"

type StoredUser struct {
	ID           int64
	Email        string
	PasswordHash string
	Deleted      bool
}

type StoredResetToken struct {
	UserID    int64
	ExpiresAt time.Time
	Attempts  int
}

type Tx interface {
	LockUserByEmail(ctx context.Context, email string) (*StoredUser, error)
	LockUserByID(ctx context.Context, userID int64) (*StoredUser, error)
	LastResetAt(ctx context.Context, userID int64) (*time.Time, error)
	InsertResetToken(ctx context.Context, userID int64, digest string, issuedAt, expiresAt time.Time) error
	LockResetToken(ctx context.Context, digest string) (*StoredResetToken, error)
	DeleteResetTokens(ctx context.Context, userID int64) error
	DeleteResetMail(ctx context.Context, recipient string) error
	ReplacePasswordHash(ctx context.Context, userID int64, hash string) error
	MarkEmailVerified(ctx context.Context, userID int64, timestamp time.Time) error
	RevokeSessions(ctx context.Context, userID int64, keptTokenHash string, timestamp time.Time) error
	Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, timestamp time.Time) error
}

var _ slog.LogValuer = StoredUser{}

func (user StoredUser) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}
