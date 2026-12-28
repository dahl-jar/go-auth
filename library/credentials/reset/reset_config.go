package reset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/password"
)

const (
	privateValue            = "[redacted]"
	defaultTokenLifetime    = 15 * time.Minute
	defaultRequestCooldown  = time.Minute
	defaultNoticeLifetime   = 24 * time.Hour
	defaultMinDuration      = 250 * time.Millisecond
	defaultMaxResetAttempts = 10
	defaultPurgeBatch       = 1000
	maxAttemptLimit         = math.MaxInt32 - 1
	minDuration             = time.Second
	minWait                 = time.Millisecond
)

type Store interface {
	MarkResetAttempt(ctx context.Context, digest string, limit int) (*credentials.StoredResetToken, error)
	InTransaction(ctx context.Context, work func(transaction credentials.Tx) error) error
	DeleteExpiredResetTokens(ctx context.Context, expiredBefore time.Time, limit int) (int64, error)
}

type Config struct {
	Store                                                       Store
	Passwords                                                   *password.Hasher
	Policy                                                      *password.Policy
	TokenHashKey                                                []byte
	TokenSealKeys                                               [][]byte
	TokenLifetime, RequestCooldown, NoticeLifetime, MinDuration time.Duration
	MaxResetAttempts, PurgeBatch                                int
	Now                                                         func() time.Time
	Logger                                                      *slog.Logger
}

type Input struct {
	Token       string `json:"-"`
	NewPassword string `json:"-"`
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
		return errors.New("reset: missing credential store")
	case config.Passwords == nil:
		return errors.New("reset: missing password hasher")
	case config.Policy == nil:
		return errors.New("reset: missing password policy")
	case config.TokenLifetime < minDuration:
		return errors.New("reset: TokenLifetime requires at least one second")
	case config.RequestCooldown < minDuration:
		return errors.New("reset: RequestCooldown requires at least one second")
	case config.NoticeLifetime < minDuration:
		return errors.New("reset: NoticeLifetime requires at least one second")
	case config.TokenLifetime < config.RequestCooldown:
		return errors.New("reset: TokenLifetime requires at least RequestCooldown")
	case config.MinDuration < minWait:
		return errors.New("reset: MinDuration requires at least one millisecond")
	}
	return config.validateLimits()
}

func (config Config) validateLimits() error {
	switch {
	case config.PurgeBatch < 1:
		return errors.New("reset: PurgeBatch requires at least one token")
	case config.MaxResetAttempts < 1:
		return errors.New("reset: MaxResetAttempts requires at least one attempt")
	case config.MaxResetAttempts > maxAttemptLimit:
		return fmt.Errorf("reset: MaxResetAttempts exceeds %d", maxAttemptLimit)
	}
	return nil
}
