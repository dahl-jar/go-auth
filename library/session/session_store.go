package session

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

type StoredUser struct {
	ID                int64
	PasswordHash      string `json:"-"`
	EmailVerified     bool
	CredentialVersion int
}

type StoredRefreshToken struct {
	ID               int64
	UserID           int64
	ExpiresAt        time.Time
	RevokedAt        *time.Time
	ReplacedBy       *int64
	Persistent       bool
	SessionID        string
	SessionExpiresAt time.Time
}

type NewRefreshToken struct {
	UserID           int64
	TokenHash        string `json:"-"`
	IssuedAt         time.Time
	ExpiresAt        time.Time
	Persistent       bool
	SessionID        string
	SessionExpiresAt time.Time
}

type Store interface {
	UserByIdentifier(ctx context.Context, username, email string) (StoredUser, error)
	InTransaction(ctx context.Context, work func(transaction Tx) error) error
	AccessState(ctx context.Context, userID int64, sessionID string, now time.Time) (version int, active bool, err error)
}

type Tx interface {
	LockUserByIdentifier(ctx context.Context, username, email string) (StoredUser, error)
	LockUserByRefreshTokenHash(ctx context.Context, tokenHash string) (userID int64, credentialVersion int, deleted bool, err error)
	LockRefreshToken(ctx context.Context, tokenHash string) (StoredRefreshToken, error)
	IsSessionActive(ctx context.Context, userID int64, sessionID string, now time.Time) (bool, error)
	InsertRefreshToken(ctx context.Context, token NewRefreshToken) (int64, error)
	MarkRefreshTokenRotated(ctx context.Context, tokenID, replacementID int64, rotatedAt time.Time) error
	RevokeRefreshToken(ctx context.Context, tokenHash string, revokedAt time.Time) (bool, error)
	RevokeUserRefreshTokens(ctx context.Context, userID int64, revokedAt time.Time) (bool, error)
	ReplacePasswordHash(ctx context.Context, userID int64, passwordHash string) error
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

var _ slog.LogValuer = NewRefreshToken{}

func (token NewRefreshToken) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ fmt.Formatter = NewRefreshToken{}

func (token NewRefreshToken) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}
