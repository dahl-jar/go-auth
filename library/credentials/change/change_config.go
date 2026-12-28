package change

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/password"
)

const (
	privateValue          = "[redacted]"
	defaultNoticeLifetime = 24 * time.Hour
	minDuration           = time.Second
)

type Store interface {
	UserByID(ctx context.Context, userID int64) (*credentials.StoredUser, error)
	InTransaction(ctx context.Context, work func(transaction credentials.Tx) error) error
}

type Config struct {
	Store          Store
	Passwords      *password.Hasher
	Policy         *password.Policy
	TokenHashKey   []byte
	NoticeLifetime time.Duration
	Now            func() time.Time
	Logger         *slog.Logger
}

type Input struct {
	UserID          int64
	CurrentPassword string `json:"-"`
	NewPassword     string `json:"-"`
	RefreshToken    string `json:"-"`
}

var _ slog.LogValuer = Config{}

func (config Config) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

var _ fmt.Formatter = Config{}

func (config Config) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, privateValue)
}

var _ slog.LogValuer = Input{}

func (input Input) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

var _ fmt.Formatter = Input{}

func (input Input) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, privateValue)
}

func (config Config) validate() error {
	switch {
	case config.Store == nil:
		return errors.New("change: missing credential store")
	case config.Passwords == nil:
		return errors.New("change: missing password hasher")
	case config.Policy == nil:
		return errors.New("change: missing password policy")
	case config.NoticeLifetime < minDuration:
		return errors.New("change: NoticeLifetime requires at least one second")
	}
	return nil
}
