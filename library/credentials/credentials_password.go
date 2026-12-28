package credentials

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/dahl-jar/go-auth/library/password"
)

const (
	MissingUserReason        = "user not found"
	CredentialsChangedReason = "credentials changed"
)

type UserReader interface {
	UserByID(ctx context.Context, userID int64) (*StoredUser, error)
}

type PasswordCheck struct {
	Users           UserReader
	Passwords       *password.Hasher
	Logger          *slog.Logger
	RefusedEvent    string
	UserID          int64
	CurrentPassword string `json:"-"`
}

var _ slog.LogValuer = PasswordCheck{}

func (check PasswordCheck) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ fmt.Formatter = PasswordCheck{}

func (check PasswordCheck) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}

func VerifyCurrentPassword(ctx context.Context, check PasswordCheck) (string, error) {
	user, err := check.Users.UserByID(ctx, check.UserID)
	if err != nil {
		return "", err
	}
	if user == nil || user.Deleted {
		return "", LogRefused(ctx, check.Logger, check.RefusedEvent, MissingUserReason, check.UserID, ErrUserNotFound)
	}
	verifiedHash := user.PasswordHash
	match, err := check.Passwords.Verify(ctx, check.CurrentPassword, verifiedHash)
	if err != nil {
		return "", err
	}
	if !match.Matches {
		return "", LogRefused(ctx, check.Logger, check.RefusedEvent, "wrong password", check.UserID, ErrWrongPassword)
	}
	return verifiedHash, nil
}

func IsLockedRefusal(reason string, err error) bool {
	return (reason == MissingUserReason && errors.Is(err, ErrUserNotFound)) ||
		(reason == CredentialsChangedReason && errors.Is(err, ErrWrongPassword))
}
