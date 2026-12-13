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
	InTransaction(ctx context.Context, work func(tx registration.Tx) error) error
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

func (c Config) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

func (c Config) validate() error {
	if c.Store == nil {
		return errors.New("signup: missing registration store")
	}
	for _, field := range []struct {
		name     string
		duration time.Duration
	}{
		{"TokenLifetime", c.TokenLifetime},
		{"LinkCooldown", c.LinkCooldown},
		{"NoticeCooldown", c.NoticeCooldown},
	} {
		if field.duration < minDuration {
			return fmt.Errorf("signup: %s requires at least one second", field.name)
		}
	}
	if c.TokenLifetime < c.LinkCooldown {
		return errors.New("signup: TokenLifetime requires at least LinkCooldown")
	}
	if c.MinDuration < minWait {
		return errors.New("signup: MinDuration requires at least one millisecond")
	}
	return nil
}
