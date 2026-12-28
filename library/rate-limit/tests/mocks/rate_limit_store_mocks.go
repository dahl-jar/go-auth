package mocks

import (
	"context"
	"time"

	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
)

type ObservedStore struct {
	Store              ratelimit.Store
	Limits             map[ratelimit.Action]ratelimit.Limit
	Key                string
	Limit              ratelimit.Limit
	TakenAt, DeletedAt time.Time
	Batch              int
	ZeroWait           bool
	Failure            error
}

var _ ratelimit.Store = (*ObservedStore)(nil)

func (store *ObservedStore) Take(ctx context.Context, key string, limit ratelimit.Limit, now time.Time) (ratelimit.Decision, error) {
	store.Key, store.Limit, store.TakenAt = key, limit, now
	if store.Failure != nil {
		return ratelimit.Decision{}, store.Failure
	}
	decision, err := store.Store.Take(ctx, key, limit, now)
	if err == nil && !decision.Allowed && store.ZeroWait {
		decision.RetryAfter = 0
	}
	return decision, err
}

func (store *ObservedStore) DeleteFull(ctx context.Context, limits map[ratelimit.Action]ratelimit.Limit, now time.Time, batch int) (int64, error) {
	store.Limits = limits
	store.DeletedAt, store.Batch = now, batch
	return store.Store.DeleteFull(ctx, limits, now, batch)
}
