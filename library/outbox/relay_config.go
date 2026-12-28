package outbox

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"time"
)

const (
	defaultPollInterval   = time.Second
	defaultInitialRetry   = time.Second
	defaultMaxRetry       = 5 * time.Minute
	defaultPublishTimeout = 30 * time.Second
	defaultPauseAfter     = 3
	minimumDuration       = time.Millisecond
	maxPublishTimeout     = time.Duration(math.MaxInt64) - holdMargin
	retryFactor           = 2
	privateValue          = "[redacted]"
)

type RelayConfig struct {
	Store                                                Store
	Publisher                                            Publisher
	TokenSealKeys                                        [][]byte
	PollInterval, InitialRetry, MaxRetry, PublishTimeout time.Duration
	PauseAfter                                           int
	Jitter                                               func(time.Duration) time.Duration
	Logger                                               *slog.Logger
}

var _ slog.LogValuer = RelayConfig{}

func (config RelayConfig) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

var _ fmt.Formatter = RelayConfig{}

func (config RelayConfig) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, privateValue)
}

func jitter(retryDelay time.Duration) time.Duration {
	halfDelay := retryDelay / 2
	sample, err := rand.Int(rand.Reader, big.NewInt(int64(retryDelay-halfDelay+1)))
	if err != nil {
		return retryDelay
	}
	return halfDelay + time.Duration(sample.Int64())
}

func (config RelayConfig) validate() error {
	switch {
	case config.Store == nil:
		return errors.New("outbox: store is required")
	case config.Publisher == nil:
		return errors.New("outbox: publisher is required")
	case config.PollInterval < minimumDuration:
		return errors.New("outbox: poll interval must be at least 1ms")
	case config.InitialRetry < minimumDuration:
		return errors.New("outbox: initial retry must be at least 1ms")
	case config.MaxRetry < minimumDuration:
		return errors.New("outbox: maximum retry must be at least 1ms")
	case config.PublishTimeout < minimumDuration:
		return errors.New("outbox: publish timeout must be at least 1ms")
	case config.PublishTimeout > maxPublishTimeout:
		return errors.New("outbox: publish timeout must be at most 2562047h47m6.854775807s")
	case config.MaxRetry < config.InitialRetry:
		return errors.New("outbox: maximum retry must equal or exceed initial retry")
	case config.PauseAfter < 1:
		return errors.New("outbox: pause after must be at least 1")
	}
	return nil
}
