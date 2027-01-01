package postgresstore

import (
	"context"
	_ "embed"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
)

type RateLimitStore struct{ pool *pgxpool.Pool }

var _ ratelimit.Store = (*RateLimitStore)(nil)

//go:embed queries/rate-limit/take_rate_limit_token.sql
var takeRateLimitToken string

//go:embed queries/rate-limit/delete_full_buckets.sql
var deleteFullBuckets string

func takeMailToken(ctx context.Context, transaction pgx.Tx, key string, now time.Time) (bool, error) {
	const capacity = 5
	const refillPeriod = 24 * time.Hour
	var wait int64
	err := transaction.QueryRow(ctx, takeRateLimitToken, key, capacity, 1, refillPeriod.Nanoseconds(), now).Scan(&wait)
	return wait == 0, err
}

func NewRateLimitStore(pool *pgxpool.Pool) *RateLimitStore {
	return &RateLimitStore{pool: pool}
}

func (store *RateLimitStore) Take(ctx context.Context, key string, limit ratelimit.Limit, now time.Time) (ratelimit.Decision, error) {
	if store == nil || store.pool == nil {
		return ratelimit.Decision{}, errUninitializedStore
	}
	if err := ctx.Err(); err != nil {
		return ratelimit.Decision{}, err
	}
	var wait int64
	err := store.pool.QueryRow(ctx, takeRateLimitToken,
		key, limit.Capacity, limit.RefillTokens, limit.RefillPeriod.Nanoseconds(), now,
	).Scan(&wait)
	if err != nil {
		return ratelimit.Decision{}, err
	}
	return ratelimit.Decision{Allowed: wait == 0, RetryAfter: time.Duration(wait)}, nil
}

func (store *RateLimitStore) DeleteFull(ctx context.Context, limits map[ratelimit.Action]ratelimit.Limit, now time.Time, batch int) (int64, error) {
	if store == nil || store.pool == nil {
		return 0, errUninitializedStore
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	actions := make([]string, 0, len(limits))
	tokens := make([]int64, 0, len(limits))
	periods := make([]int64, 0, len(limits))
	for action, limit := range limits {
		actions = append(actions, string(action))
		tokens = append(tokens, limit.RefillTokens)
		periods = append(periods, limit.RefillPeriod.Nanoseconds())
	}
	tag, err := store.pool.Exec(ctx, deleteFullBuckets, now, batch, actions, tokens, periods)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
