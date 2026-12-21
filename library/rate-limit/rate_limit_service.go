package ratelimit

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"time"
)

type Service struct {
	config Config
}

func NewService(config Config) (*Service, error) {
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	config.PurgeBatch = cmp.Or(config.PurgeBatch, defaultPurgeBatch)
	if err := config.validate(); err != nil {
		return nil, err
	}
	limits := defaultLimits()
	for action, limit := range config.Limits {
		if _, ok := limits[action]; !ok {
			return nil, errUnknownAction
		}
		if err := limit.validate(); err != nil {
			return nil, err
		}
		limits[action] = limit
	}
	config.Limits = limits
	config.TrustedProxies = slices.Clone(config.TrustedProxies)
	return &Service{config: config}, nil
}

func (service *Service) nowUTC() time.Time {
	return service.config.Now().UTC().Truncate(time.Microsecond)
}

func (service *Service) PurgeExpired(ctx context.Context) (int64, error) {
	if service == nil || service.config.Store == nil {
		return 0, ErrUninitialized
	}
	count, err := service.config.Store.DeleteFull(ctx, service.config.Limits, service.nowUTC(), service.config.PurgeBatch)
	if err != nil {
		return 0, err
	}
	service.config.Logger.InfoContext(ctx, "purged full buckets", "count", count)
	return count, nil
}
