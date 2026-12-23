package ratelimitstoretests

import (
	"context"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
)

func TestShouldShareLoginAttemptsAcrossServers(t *testing.T) {
	control := postgresstoretest.NewPool(t)
	first, second := anotherPool(t, control), anotherPool(t, control)
	servers := []ratelimit.Store{postgresstore.NewRateLimitStore(first), postgresstore.NewRateLimitStore(second)}
	ctx := postgresstoretest.BoundedContext(t, control)
	holder := holdBucketWrites(t, ctx, control, mocks.LockBucketTable)
	now := time.Unix(0, 0).UTC()
	limit := ratelimit.Limit{Capacity: attemptsPerServer, RefillTokens: singleToken, RefillPeriod: loginPeriod}
	decisions := make([]ratelimit.Decision, len(servers)*attemptsPerServer)
	workers := make([]testlocks.Work, len(decisions))
	finished := make(chan int, len(workers))

	for i := range workers {
		store := servers[i%len(servers)]
		workers[i] = testlocks.Start(t, ctx, func(ctx context.Context) error {
			decision, err := store.Take(ctx, loginKey, limit, now)
			decisions[i] = decision
			finished <- i
			return err
		})
	}
	testlocks.WaitForBlocked(t, ctx, control, mocks.BucketWritersWaiting, finished)
	testlogs.Must(t, holder.Commit(ctx))
	for _, worker := range workers {
		testlogs.Must(t, <-worker.Result)
	}
	first.Close()
	second.Close()
	restarted := postgresstore.NewRateLimitStore(anotherPool(t, control))
	decision, err := restarted.Take(ctx, loginKey, limit, now)

	wantSharedAllowance(t, decisions)
	wantBucketDecision(t, decision, ratelimit.Decision{RetryAfter: loginPeriod}, err)
}

func TestShouldRefillContinuouslyUpToCapacity(t *testing.T) {
	const (
		capacity     = 2
		refillTokens = 3
		refillPeriod = 2 * time.Second
	)
	store := postgresstore.NewRateLimitStore(postgresstoretest.NewPool(t))
	now := time.Unix(0, 0).UTC()
	limit := ratelimit.Limit{Capacity: capacity, RefillTokens: refillTokens, RefillPeriod: refillPeriod}

	for _, step := range mocks.RefillSteps {
		decision, err := store.Take(t.Context(), loginKey, limit, now.Add(step.Offset))

		wantBucketDecision(t, decision, ratelimit.Decision{Allowed: step.Wait == 0, RetryAfter: step.Wait}, err)
	}
	for _, row := range []struct {
		name, key string
		before    ratelimit.Limit
		period    time.Duration
	}{
		{"should apply slower refill period", otherLoginKey, ratelimit.Limit{Capacity: attemptsPerServer, RefillTokens: singleToken, RefillPeriod: loginPeriod}, slowerPeriod},
		{"should apply new refill rate", signupKey, ratelimit.Limit{Capacity: attemptsPerServer, RefillTokens: attemptsPerServer, RefillPeriod: time.Minute}, loginPeriod},
	} {
		t.Run(row.name, func(t *testing.T) {
			requireExhausted(t, store, row.key, row.before, now)
			after := ratelimit.Limit{Capacity: row.before.Capacity, RefillTokens: singleToken, RefillPeriod: row.period}

			denied, deniedErr := store.Take(t.Context(), row.key, after, now)
			refilled, refilledErr := store.Take(t.Context(), row.key, after, now.Add(row.period))
			again, againErr := store.Take(t.Context(), row.key, after, now.Add(row.period))

			wantBucketDecision(t, denied, ratelimit.Decision{RetryAfter: row.period}, deniedErr)
			wantBucketDecision(t, refilled, ratelimit.Decision{Allowed: true}, refilledErr)
			wantBucketDecision(t, again, ratelimit.Decision{RetryAfter: row.period}, againErr)
		})
	}
}

func TestShouldKeepFractionalCreditAcrossPeriods(t *testing.T) {
	const (
		capacity     = 3
		firstPeriod  = 3 * time.Second
		secondPeriod = 2 * time.Second
		expectedWait = 2 * time.Second
	)
	store := postgresstore.NewRateLimitStore(postgresstoretest.NewPool(t))
	now := time.Unix(0, 0).UTC()
	first := ratelimit.Limit{Capacity: capacity, RefillTokens: singleToken, RefillPeriod: firstPeriod}
	second := ratelimit.Limit{Capacity: capacity, RefillTokens: singleToken, RefillPeriod: secondPeriod}
	requireSpentToken(t, store, loginKey, first, now)
	requireSpentToken(t, store, loginKey, first, now.Add(partialWait))
	requireSpentToken(t, store, loginKey, second, now.Add(partialWait))

	denied, deniedErr := store.Take(t.Context(), loginKey, first, now.Add(partialWait))
	refilled, refilledErr := store.Take(t.Context(), loginKey, first, now.Add(firstPeriod))

	wantBucketDecision(t, denied, ratelimit.Decision{RetryAfter: expectedWait}, deniedErr)
	wantBucketDecision(t, refilled, ratelimit.Decision{Allowed: true}, refilledErr)
}

const noDeletions = 0

func TestShouldKeepWaitingBucket(t *testing.T) {
	store := postgresstore.NewRateLimitStore(postgresstoretest.NewPool(t))
	now := time.Unix(0, 0).UTC()
	limit := ratelimit.Limit{Capacity: singleToken, RefillTokens: singleToken, RefillPeriod: loginPeriod}
	requireSpentToken(t, store, loginKey, limit, now)
	limit.RefillPeriod = slowerPeriod
	limits := map[ratelimit.Action]ratelimit.Limit{ratelimit.ActionLogin: limit}

	early, earlyErr := store.DeleteFull(t.Context(), limits, now.Add(loginPeriod), purgeBatch)
	full, fullErr := store.DeleteFull(t.Context(), limits, now.Add(slowerPeriod), purgeBatch)

	postgresstoretest.WantPurge(t, early, earlyErr, noDeletions)
	postgresstoretest.WantPurge(t, full, fullErr, purgeBatch)
}

func TestShouldCountOnlyFullBuckets(t *testing.T) {
	store := postgresstore.NewRateLimitStore(postgresstoretest.NewPool(t))
	now := time.Unix(0, 0).UTC()
	limits := map[ratelimit.Action]ratelimit.Limit{
		ratelimit.ActionLogin:  {Capacity: singleToken, RefillTokens: singleToken, RefillPeriod: slowerPeriod},
		ratelimit.ActionSignup: {Capacity: singleToken, RefillTokens: singleToken, RefillPeriod: loginPeriod},
	}
	original := limits[ratelimit.ActionSignup]
	requireSpentToken(t, store, loginKey, original, now)
	requireSpentToken(t, store, signupKey, original, now.Add(partialWait))

	count, err := store.DeleteFull(t.Context(), limits, now.Add(loginPeriod+partialWait), purgeBatch)

	postgresstoretest.WantPurge(t, count, err, purgeBatch)
}

func TestShouldPurgeFullBucketsInBatches(t *testing.T) {
	pool := upgradedBucketPool(t)
	ctx := postgresstoretest.BoundedContext(t, pool)
	store := postgresstore.NewRateLimitStore(pool)
	now := time.Unix(0, 0).UTC()
	limit := ratelimit.Limit{Capacity: singleToken, RefillTokens: singleToken, RefillPeriod: loginPeriod}
	requireSpentToken(t, store, loginKey, limit, now)
	requireSpentToken(t, store, otherLoginKey, limit, now)
	requireSpentToken(t, store, signupKey, limit, now.Add(partialWait))
	boundary := now.Add(loginPeriod)

	first, firstErr := store.DeleteFull(ctx, map[ratelimit.Action]ratelimit.Limit{ratelimit.ActionSignup: limit}, boundary, purgeBatch)
	holder := holdBucketWrites(t, ctx, pool, mocks.LockFullBucket, signupKey)
	locked, lockedErr := store.DeleteFull(ctx, nil, boundary, purgeBatch)
	postgresstoretest.Rollback(t, ctx, holder)
	second, secondErr := store.DeleteFull(ctx, nil, boundary, purgeBatch)
	last, lastErr := store.DeleteFull(ctx, nil, boundary, purgeBatch)
	decision, err := store.Take(ctx, signupKey, limit, boundary)

	postgresstoretest.WantPurge(t, first, firstErr, purgeBatch)
	postgresstoretest.WantPurge(t, locked, lockedErr, noDeletions)
	postgresstoretest.WantPurge(t, second, secondErr, purgeBatch)
	postgresstoretest.WantPurge(t, last, lastErr, noDeletions)
	wantBucketDecision(t, decision, ratelimit.Decision{RetryAfter: partialWait}, err)
}

func TestShouldRejectUnavailableRateLimitStore(t *testing.T) {
	now := time.Unix(0, 0).UTC()
	limit := ratelimit.Limit{Capacity: attemptsPerServer, RefillTokens: singleToken, RefillPeriod: loginPeriod}
	for _, testCase := range []struct {
		name  string
		store *postgresstore.RateLimitStore
	}{
		{"should reject nil store", nil},
		{"should reject nil pool", postgresstore.NewRateLimitStore(nil)},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			decision, takeErr := testCase.store.Take(t.Context(), loginKey, limit, now)
			count, purgeErr := testCase.store.DeleteFull(t.Context(), nil, now, purgeBatch)

			if decision != (ratelimit.Decision{}) || count != 0 {
				t.Fatalf("unexpected results %+v, %d", decision, count)
			}
			postgresstoretest.WantUninitialized(t, takeErr)
			postgresstoretest.WantUninitialized(t, purgeErr)
		})
	}
}
