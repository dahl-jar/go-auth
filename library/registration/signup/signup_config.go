package signup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/registration"
)

const (
	privateValue          = "[redacted]"
	defaultTokenLifetime  = 24 * time.Hour
	defaultLinkCooldown   = time.Minute
	defaultNoticeCooldown = 24 * time.Hour
	defaultMinDuration    = 250 * time.Millisecond
	minWait               = time.Millisecond
	minDuration           = time.Second
)

type Store interface {
	InTransaction(ctx context.Context, work func(transaction registration.Tx) error) error
}

type Config struct {
	Store                                                    Store
	TokenHashKey                                             []byte
	TokenSealKeys                                            [][]byte
	TokenLifetime, LinkCooldown, NoticeCooldown, MinDuration time.Duration
	Now                                                      func() time.Time
	Logger                                                   *slog.Logger
}

var _ slog.LogValuer = Config{}

func (config Config) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

var _ fmt.Formatter = Config{}

func (config Config) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, privateValue)
}

func (config Config) validate() error {
	if config.Store == nil {
		return errors.New("signup: missing registration store")
	}
	for _, field := range []struct {
		name     string
		duration time.Duration
	}{
		{"TokenLifetime", config.TokenLifetime},
		{"LinkCooldown", config.LinkCooldown},
		{"NoticeCooldown", config.NoticeCooldown},
	} {
		if field.duration < minDuration {
			return fmt.Errorf("signup: %s requires at least one second", field.name)
		}
	}
	if config.TokenLifetime < config.LinkCooldown {
		return errors.New("signup: TokenLifetime requires at least LinkCooldown")
	}
	if config.MinDuration < minWait {
		return errors.New("signup: MinDuration requires at least one millisecond")
	}
	return nil
}
