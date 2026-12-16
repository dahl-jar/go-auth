package deletion

import (
	"context"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/outbox"
)

type Tx interface {
	LockUserByID(ctx context.Context, userID int64) (*credentials.StoredUser, error)
	MarkUserDeleted(ctx context.Context, userID int64, timestamp time.Time) error
	RevokeSessions(ctx context.Context, userID int64, keptTokenHash string, timestamp time.Time) error
	DeleteResetMail(ctx context.Context, userID int64) error
	DeleteResetTokens(ctx context.Context, userID int64) error
	Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, timestamp time.Time) (int64, error)
}

type Store interface {
	UserByID(ctx context.Context, userID int64) (*credentials.StoredUser, error)
	InTransaction(ctx context.Context, work func(transaction Tx) error) error
	DeleteUsersDeletedBefore(ctx context.Context, deletedBefore time.Time, limit int) (int64, error)
}

var _ credentials.UserReader = Store(nil)
