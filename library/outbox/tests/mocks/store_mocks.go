package mocks

import (
	"context"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"
)

const (
	ClaimEnter  = "claim.enter"
	ClaimExit   = "claim.exit"
	RetryEnter  = "retry.enter"
	RetryExit   = "retry.exit"
	DeleteEnter = "delete.enter"
	DeleteExit  = "delete.exit"
)

type (
	Event struct {
		Phase        string
		At, Deadline time.Time
		HasDeadline  bool
		CtxErr, Err  error
		Hold         outbox.Hold
		Claim        outbox.Claim
		Found        bool
		ID, Attempt  int64
		Wait         time.Duration
	}
	Store struct {
		Base       outbox.Store
		FaultPhase string
		FaultErr   error
		Observe    func(Event)
	}
)

var _ outbox.Store = (*Store)(nil)

func (s *Store) emit(ctx context.Context, e Event) {
	e.At = time.Now()
	e.Deadline, e.HasDeadline = ctx.Deadline()
	e.CtxErr = ctx.Err()
	if s.Observe != nil {
		s.Observe(e)
	}
}

func (s *Store) enter(ctx context.Context, e Event) error {
	s.emit(ctx, e)
	if e.Phase == s.FaultPhase {
		s.FaultPhase = ""
		return s.FaultErr
	}
	return nil
}

func (s *Store) ClaimDue(ctx context.Context, hold outbox.Hold) (outbox.Claim, bool, error) {
	e := Event{Phase: ClaimEnter, Hold: hold}
	if e.Err = s.enter(ctx, e); e.Err == nil {
		e.Claim, e.Found, e.Err = s.Base.ClaimDue(ctx, hold)
	}
	e.Phase = ClaimExit
	s.emit(ctx, e)
	return e.Claim, e.Found, e.Err
}

func (s *Store) Delete(ctx context.Context, id int64) error {
	e := Event{Phase: DeleteEnter, ID: id}
	if e.Err = s.enter(ctx, e); e.Err == nil {
		e.Err = s.Base.Delete(ctx, id)
	}
	e.Phase = DeleteExit
	s.emit(ctx, e)
	return e.Err
}

func (s *Store) Reschedule(ctx context.Context, id, attempt int64, wait time.Duration) error {
	e := Event{Phase: RetryEnter, ID: id, Attempt: attempt, Wait: wait}
	if e.Err = s.enter(ctx, e); e.Err == nil {
		e.Err = s.Base.Reschedule(ctx, id, attempt, wait)
	}
	e.Phase = RetryExit
	s.emit(ctx, e)
	return e.Err
}
