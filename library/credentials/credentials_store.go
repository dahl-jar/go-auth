package credentials

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"
)

type StoredUser struct {
	ID           int64
	Email        string
	PasswordHash string `json:"-"`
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
	InsertResetToken(ctx context.Context, userID int64, digest string, mailID int64, issuedAt, expiresAt time.Time) error
	LockResetToken(ctx context.Context, digest string) (*StoredResetToken, error)
	DeleteResetTokens(ctx context.Context, userID int64) error
	DeleteResetMail(ctx context.Context, userID int64) error
	ReplacePasswordHash(ctx context.Context, userID int64, hash string) error
	MarkEmailVerified(ctx context.Context, userID int64, timestamp time.Time) error
	RevokeSessions(ctx context.Context, userID int64, keptTokenHash string, timestamp time.Time) error
	Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, timestamp time.Time) (int64, error)
}

const redacted = "[redacted]"

var _ slog.LogValuer = StoredUser{}

func (user StoredUser) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ fmt.Formatter = StoredUser{}

func (user StoredUser) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}

var _ json.Marshaler = StoredUser{}

func (user StoredUser) MarshalJSON() ([]byte, error) {
	return json.Marshal(redacted)
}
