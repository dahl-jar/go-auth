package registrationtest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

type (
	Call   func(context.Context) (int64, error)
	Answer struct {
		Count int64
		Err   error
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
		workers.Go(func() { count, err := run(ctx); answers <- Answer{count, err} })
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

func (fixture *Fixture) observe(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), RaceTimeout)
	defer cancel()
	config := fixture.Pool.Config()
	connection, err := pgx.ConnectConfig(ctx, config.ConnConfig)
	Must(t, err)
	fixture.observer = connection
	t.Cleanup(func() {
		if err := connection.Close(context.WithoutCancel(ctx)); err != nil {
			t.Error(err)
		}
	})
}

func (fixture *Fixture) waitForLock(t *testing.T, ctx context.Context, secondDone <-chan Answer) {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case result := <-secondDone:
			t.Fatalf("second caller returned before blocking: count=%d error=%v", result.Count, result.Err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
			var waiting bool
			result := fixture.observer.QueryRow(ctx, ReadWait)
			err := result.Scan(&waiting)
			Must(t, err)
			if waiting {
				return
			}
		}
	}
}

type Barrier struct{ arrived, Release chan struct{} }

func Gate() Barrier { return Barrier{make(chan struct{}, 1), make(chan struct{}, 1)} }

func (barrier Barrier) Pause(ctx context.Context) error {
	select {
	case barrier.arrived <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-barrier.Release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (barrier Barrier) Wait(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-barrier.arrived:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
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
	return func(ctx context.Context) (int64, error) { return 0, operation(ctx, signupService, verificationService) }
}

const (
	Together     = "together"
	OrderedLocks = "ordered"
	Blocked      = "blocked"
)

func (fixture *Fixture) Pair(t *testing.T, firstOperation, secondOperation Operation, order string) [Contenders]Answer {
	t.Helper()
	left, right, held := Gate(), Gate(), Gate()
	first := &Store{Before: left.Pause}
	if order != Together {
		fixture.observe(t)
		first.After = held.Pause
	}
	return Race(t, fixture.caller(t, firstOperation, first), fixture.caller(t, secondOperation, &Store{Before: right.Pause}), func(ctx context.Context, done <-chan Answer) {
		left.Wait(t, ctx)
		right.Wait(t, ctx)
		close(left.Release)
		if order == Together {
			close(right.Release)
			return
		}
		held.Wait(t, ctx)
		if order == OrderedLocks {
			var granted bool
			result := fixture.observer.QueryRow(ctx, ReadEmailLock)
			err := result.Scan(&granted)
			Must(t, err)
			if !granted {
				t.Fatal("missing granted email lock")
			}
		}
		close(right.Release)
		if order == Blocked {
			fixture.waitForLock(t, ctx, done)
		}
		close(held.Release)
	})
}

func Both(t *testing.T, results [Contenders]Answer) {
	t.Helper()
	for _, result := range results {
		Must(t, result.Err)
	}
}
