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
		ch := make(chan Answer, 1)
		done[i] = ch
		workers.Go(func() { n, err := run(ctx); ch <- Answer{n, err} })
	}
	coordinate(ctx, done[1])
	var results [Contenders]Answer
	for i, ch := range done {
		select {
		case results[i] = <-ch:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	workers.Wait()
	cancel()
	return results
}

func (f *Fixture) observe(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), RaceTimeout)
	defer cancel()
	config := f.Pool.Config()
	conn, err := pgx.ConnectConfig(ctx, config.ConnConfig)
	Must(t, err)
	f.observer = conn
	t.Cleanup(func() {
		if err := conn.Close(context.WithoutCancel(ctx)); err != nil {
			t.Error(err)
		}
	})
}

func (f *Fixture) waitForLock(t *testing.T, ctx context.Context, secondDone <-chan Answer) {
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
			result := f.observer.QueryRow(ctx, ReadWait)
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

func (b Barrier) Pause(ctx context.Context) error {
	select {
	case b.arrived <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-b.Release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b Barrier) Wait(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-b.arrived:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

type Operation func(context.Context, *signup.Service, *verification.Service) error

func Register(address string) Operation {
	return func(ctx context.Context, s *signup.Service, _ *verification.Service) error {
		return s.Register(ctx, address)
	}
}

func Verify(in verification.VerifyInput) Operation {
	return func(ctx context.Context, _ *signup.Service, s *verification.Service) error { return s.Verify(ctx, in) }
}

func (f *Fixture) caller(t *testing.T, op Operation, store *Store) Call {
	t.Helper()
	sign := f.NewSignup(t, store)
	check := f.NewVerification(t, store)
	return func(ctx context.Context) (int64, error) { return 0, op(ctx, sign, check) }
}

const (
	Together     = "together"
	OrderedLocks = "ordered"
	Blocked      = "blocked"
)

func (f *Fixture) Pair(t *testing.T, a, b Operation, order string) [Contenders]Answer {
	t.Helper()
	left, right, held := Gate(), Gate(), Gate()
	first := &Store{Before: left.Pause}
	if order != Together {
		f.observe(t)
		first.After = held.Pause
	}
	return Race(t, f.caller(t, a, first), f.caller(t, b, &Store{Before: right.Pause}), func(ctx context.Context, done <-chan Answer) {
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
			result := f.observer.QueryRow(ctx, ReadEmailLock)
			err := result.Scan(&granted)
			Must(t, err)
			if !granted {
				t.Fatal("missing granted email lock")
			}
		}
		close(right.Release)
		if order == Blocked {
			f.waitForLock(t, ctx, done)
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
