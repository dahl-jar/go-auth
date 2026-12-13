package verification

import (
	"errors"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/registration"
)

const (
	privateValue             = "[redacted]"
	defaultPurgeBatch        = 1000
	defaultMaxVerifyAttempts = 10
)

type Config struct {
	Store                         registration.Store
	Passwords                     *password.Hasher
	Policy                        *password.Policy
	TokenHashKey                  []byte
	MaxVerifyAttempts, PurgeBatch int
	Now                           func() time.Time
	Logger                        *slog.Logger
}

func (c Config) validate() error {
	switch {
	case c.Store == nil:
		return errors.New("verification: missing registration store")
	case c.Passwords == nil:
		return errors.New("verification: missing password hasher")
	case c.Policy == nil:
		return errors.New("verification: missing password policy")
	case c.PurgeBatch < 1:
		return errors.New("verification: PurgeBatch requires at least one link")
	case c.MaxVerifyAttempts < 1:
		return errors.New("verification: MaxVerifyAttempts requires at least one attempt")
	}
	return nil
}

var _ slog.LogValuer = Config{}

func (c Config) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}
