package ratelimit

import (
	"context"
	"log/slog"
	"net/netip"
	"time"
)

const (
	defaultPurgeBatch   = 1000
	minimumRefillPeriod = time.Second
	privateValue        = "[redacted]"
)

type Config struct {
	Store          Store
	Limits         map[Action]Limit
	TrustedProxies []netip.Prefix
	PurgeBatch     int
	Now            func() time.Time
	Logger         *slog.Logger
	OnError        func(ctx context.Context, err error)
}

var _ slog.LogValuer = Config{}

func (config Config) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

func (config Config) validate() error {
	if config.Store == nil {
		return errMissingStore
	}
	if config.PurgeBatch < 1 {
		return errInvalidPurgeBatch
	}
	for _, prefix := range config.TrustedProxies {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			return errInvalidTrustedProxy
		}
	}
	return nil
}

func (limit Limit) validate() error {
	if limit.Capacity < 1 {
		return errInvalidCapacity
	}
	if limit.RefillTokens < 1 {
		return errInvalidRefillTokens
	}
	if limit.RefillPeriod < minimumRefillPeriod {
		return errInvalidRefillPeriod
	}
	return nil
}
