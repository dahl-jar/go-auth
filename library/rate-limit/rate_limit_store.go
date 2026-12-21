package ratelimit

import (
	"context"
	"time"
)

type Limit struct {
	Capacity     int64
	RefillTokens int64
	RefillPeriod time.Duration
}

type Decision struct {
	Allowed    bool
	RetryAfter time.Duration
}

type Store interface {
	Take(ctx context.Context, key string, limit Limit, now time.Time) (Decision, error)
	DeleteFull(ctx context.Context, limits map[Action]Limit, now time.Time, batch int) (int64, error)
}
