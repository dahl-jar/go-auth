package session

import (
	"context"
	"time"
)

type StoredUser struct {
	ID                int64
	PasswordHash      string
	EmailVerified     bool
	CredentialVersion int
}

type StoredRefreshToken struct {
	ID         int64
	UserID     int64
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	ReplacedBy *int64
	Persistent bool
}

type NewRefreshToken struct {
	UserID     int64
	TokenHash  string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Persistent bool
}

type Store interface {
	UserByIdentifier(ctx context.Context, username, email string) (StoredUser, error)
	InTransaction(ctx context.Context, work func(tx Tx) error) error
	CredentialVersion(ctx context.Context, userID int64) (int, error)
}

type Tx interface {
	LockUserByIdentifier(ctx context.Context, username, email string) (StoredUser, error)
	LockUserByRefreshTokenHash(ctx context.Context, tokenHash string) (userID int64, credentialVersion int, deleted bool, err error)
	LockRefreshToken(ctx context.Context, tokenHash string) (StoredRefreshToken, error)
	InsertRefreshToken(ctx context.Context, token NewRefreshToken) (int64, error)
	MarkRefreshTokenRotated(ctx context.Context, id, replacedBy int64, at time.Time) error
	RevokeRefreshToken(ctx context.Context, tokenHash string, at time.Time) (bool, error)
	RevokeUserRefreshTokens(ctx context.Context, userID int64, at time.Time) (bool, error)
	ReplacePasswordHash(ctx context.Context, userID int64, hash string) error
}
