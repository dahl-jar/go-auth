package ratelimitstoretests

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
)

const (
	loginKey          = "login:192.0.2.1"
	otherLoginKey     = "login:192.0.2.2"
	signupKey         = "signup:192.0.2.1"
	attemptsPerServer = 10
	loginPeriod       = 6 * time.Second
	slowerPeriod      = 12 * time.Second
	singleToken       = 1
	purgeBatch        = 1
	partialWait       = time.Second
	serverConnections = 1
)

func anotherPool(t *testing.T, pool *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	config := pool.Config()
	config.MaxConns = serverConnections
	client, err := pgxpool.NewWithConfig(t.Context(), config)
	testlogs.Must(t, err)
	t.Cleanup(client.Close)
	return client
}

func upgradedBucketPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := postgresstoretest.NewEmptyPool(t)
	for _, name := range postgresstoretest.Upgrades(t) {
		_, err := pool.Exec(t.Context(), postgresstoretest.ScriptText(t, name))
		testlogs.Must(t, err)
	}
	return pool
}

func holdBucketWrites(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, arguments ...any) pgx.Tx {
	t.Helper()
	transaction, err := pool.Begin(ctx)
	testlogs.Must(t, err)
	t.Cleanup(func() { postgresstoretest.Rollback(t, ctx, transaction) })
	_, err = transaction.Exec(ctx, query, arguments...)
	testlogs.Must(t, err)
	return transaction
}

func wantBucketDecision(t *testing.T, got, want ratelimit.Decision, err error) {
	t.Helper()
	testlogs.Must(t, err)
	if got != want {
		t.Fatalf("decision %+v, want %+v", got, want)
	}
}

func requireSpentToken(t *testing.T, store ratelimit.Store, key string, limit ratelimit.Limit, now time.Time) {
	t.Helper()
	decision, err := store.Take(t.Context(), key, limit, now)
	wantBucketDecision(t, decision, ratelimit.Decision{Allowed: true}, err)
}

func wantSharedAllowance(t *testing.T, decisions []ratelimit.Decision) {
	t.Helper()
	counts := make(map[ratelimit.Decision]int)
	for _, decision := range decisions {
		counts[decision]++
	}
	if counts[ratelimit.Decision{Allowed: true}] != attemptsPerServer || counts[ratelimit.Decision{RetryAfter: loginPeriod}] != attemptsPerServer {
		t.Fatalf("login decisions %+v, want equal admissions and denials", counts)
	}
}

func requireExhausted(t *testing.T, store ratelimit.Store, key string, limit ratelimit.Limit, now time.Time) {
	t.Helper()
	for range limit.Capacity {
		requireSpentToken(t, store, key, limit, now)
	}
}
