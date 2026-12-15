package registrationtest

import (
	"context"
	"sync"
	"testing"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

type (
	Call   func(context.Context) error
	Answer struct {
		Err error
	}
)

func Race(t *testing.T, first, second Call, coordinate func(context.Context, <-chan Answer)) [Contenders]Answer {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), RaceTimeout)
	var workers sync.WaitGroup
	t.Cleanup(func() { cancel(); workers.Wait() })
	var done [Contenders]chan Answer
	for i, run := range []Call{first, second} {
		answers := make(chan Answer, 1)
		done[i] = answers
		workers.Go(func() { answers <- Answer{Err: run(ctx)} })
	}
	coordinate(ctx, done[1])
	var results [Contenders]Answer
	for i, answers := range done {
		select {
		case results[i] = <-answers:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	workers.Wait()
	cancel()
	return results
}

type Operation func(context.Context, *signup.Service, *verification.Service) error

func Register(address string) Operation {
	return func(ctx context.Context, service *signup.Service, _ *verification.Service) error {
		return service.Register(ctx, address)
	}
}

func Verify(input verification.VerifyInput) Operation {
	return func(ctx context.Context, _ *signup.Service, service *verification.Service) error {
		return service.Verify(ctx, input)
	}
}

func (fixture *Fixture) caller(t *testing.T, operation Operation, store *Store) Call {
	t.Helper()
	signupService := fixture.NewSignup(t, store)
	verificationService := fixture.NewVerification(t, store)
	return func(ctx context.Context) error { return operation(ctx, signupService, verificationService) }
}

const (
	Together = "together"
	Blocked  = "blocked"
)

func (fixture *Fixture) Pair(t *testing.T, firstOperation, secondOperation Operation, order string) [Contenders]Answer {
	t.Helper()
	left, right, held := testlocks.NewBarrier(), testlocks.NewBarrier(), testlocks.NewBarrier()
	first := &Store{Before: left.Pause}
	if order != Together {
		first.After = held.Pause
	}
	return Race(t, fixture.caller(t, firstOperation, first), fixture.caller(t, secondOperation, &Store{Before: right.Pause}), func(ctx context.Context, done <-chan Answer) {
		left.WaitUntil(t, ctx, nil)
		right.WaitUntil(t, ctx, nil)
		left.Release()
		if order == Together {
			right.Release()
			return
		}
		held.WaitUntil(t, ctx, nil)
		right.Release()
		testlocks.WaitForBlocked(t, ctx, fixture.Pool, ReadWait, done)
		held.Release()
	})
}

func Both(t *testing.T, results [Contenders]Answer) {
	t.Helper()
	for _, result := range results {
		testlogs.Must(t, result.Err)
	}
}
