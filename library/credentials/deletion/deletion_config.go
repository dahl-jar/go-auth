package deletion

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/password"
)

const privateValue = "[redacted]"

const (
	defaultGracePeriod    = 30 * 24 * time.Hour
	defaultNoticeLifetime = 24 * time.Hour
	defaultPurgeBatch     = 1000
	minDuration           = time.Second
)

type Config struct {
	Store          Store
	Passwords      *password.Hasher
	GracePeriod    time.Duration
	NoticeLifetime time.Duration
	PurgeBatch     int
	Now            func() time.Time
	Logger         *slog.Logger
}

type Input struct {
	UserID          int64
	CurrentPassword string `json:"-"`
}

var (
	_ slog.LogValuer = Config{}
	_ slog.LogValuer = Input{}
)

func (config Config) validate() error {
	switch {
	case config.Store == nil:
		return errors.New("deletion: missing credential store")
	case config.Passwords == nil:
		return errors.New("deletion: missing password hasher")
	case config.GracePeriod < minDuration:
		return errors.New("deletion: GracePeriod requires at least one second")
	case config.NoticeLifetime < minDuration:
		return errors.New("deletion: NoticeLifetime requires at least one second")
	case config.PurgeBatch < 1:
		return errors.New("deletion: PurgeBatch requires at least one account")
	}
	return nil
}

func (config Config) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

func (input Input) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

var _ fmt.Formatter = Input{}

func (input Input) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, privateValue)
}
