package outbox

import (
	"crypto/rand"
	"errors"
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

func (c RelayConfig) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

func jitter(wait time.Duration) time.Duration {
	half := wait / 2
	sample, err := rand.Int(rand.Reader, big.NewInt(int64(wait-half+1)))
	if err != nil {
		return wait
	}
	return half + time.Duration(sample.Int64())
}

func (c RelayConfig) validate() error {
	switch {
	case c.Store == nil:
		return errors.New("outbox: store is required")
	case c.Publisher == nil:
		return errors.New("outbox: publisher is required")
	case c.PollInterval < minimumDuration:
		return errors.New("outbox: poll interval must be at least 1ms")
	case c.InitialRetry < minimumDuration:
		return errors.New("outbox: initial retry must be at least 1ms")
	case c.MaxRetry < minimumDuration:
		return errors.New("outbox: maximum retry must be at least 1ms")
	case c.PublishTimeout < minimumDuration:
		return errors.New("outbox: publish timeout must be at least 1ms")
	case c.PublishTimeout > maxPublishTimeout:
		return errors.New("outbox: publish timeout must be at most 2562047h47m6.854775807s")
	case c.MaxRetry < c.InitialRetry:
		return errors.New("outbox: maximum retry must equal or exceed initial retry")
	case c.PauseAfter < 1:
		return errors.New("outbox: pause after must be at least 1")
	}
	return nil
}
