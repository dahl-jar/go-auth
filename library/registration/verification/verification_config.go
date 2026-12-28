package verification

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/registration"
)

const (
	privateValue             = "[redacted]"
	defaultPurgeBatch        = 1000
	defaultMaxVerifyAttempts = 10
	maxAttemptLimit          = math.MaxInt32 - 1
)

type Store interface {
	MarkAttempt(ctx context.Context, digest string, limit int) (*registration.StoredVerification, error)
	UsernameTaken(ctx context.Context, username string) (bool, error)
	InTransaction(ctx context.Context, work func(transaction registration.Tx) error) error
	DeleteExpiredVerifications(ctx context.Context, expiredBefore time.Time, limit int) (int64, error)
}

type Config struct {
	Store                         Store
	Passwords                     *password.Hasher
	Policy                        *password.Policy
	TokenHashKey                  []byte
	MaxVerifyAttempts, PurgeBatch int
	Now                           func() time.Time
	Logger                        *slog.Logger
}

func (config Config) validate() error {
	switch {
	case config.Store == nil:
		return errors.New("verification: missing registration store")
	case config.Passwords == nil:
		return errors.New("verification: missing password hasher")
	case config.Policy == nil:
		return errors.New("verification: missing password policy")
	case config.PurgeBatch < 1:
		return errors.New("verification: PurgeBatch requires at least one link")
	case config.MaxVerifyAttempts < 1:
		return errors.New("verification: MaxVerifyAttempts requires at least one attempt")
	case config.MaxVerifyAttempts > maxAttemptLimit:
		return errors.New("verification: MaxVerifyAttempts exceeds 2147483646")
	}
	return nil
}

var _ slog.LogValuer = Config{}

func (config Config) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

var _ fmt.Formatter = Config{}

func (config Config) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, privateValue)
}
