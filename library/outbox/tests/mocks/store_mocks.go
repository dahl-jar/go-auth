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
		Phase             string
		At, Deadline      time.Time
		HasDeadline       bool
		ContextError, Err error
		Hold              outbox.Hold
		Claim             outbox.Claim
		Found             bool
		ID, Attempt       int64
		Wait              time.Duration
	}
	Store struct {
		Base       outbox.Store
		FaultPhase string
		FaultError error
		Observe    func(Event)
	}
)

var _ outbox.Store = (*Store)(nil)

func (store *Store) emit(ctx context.Context, event Event) {
	event.At = time.Now()
	event.Deadline, event.HasDeadline = ctx.Deadline()
	event.ContextError = ctx.Err()
	if store.Observe != nil {
		store.Observe(event)
	}
}

func (store *Store) enter(ctx context.Context, event Event) error {
	store.emit(ctx, event)
	if event.Phase == store.FaultPhase {
		store.FaultPhase = ""
		return store.FaultError
	}
	return nil
}

func (store *Store) ClaimDue(ctx context.Context, hold outbox.Hold) (outbox.Claim, bool, error) {
	event := Event{Phase: ClaimEnter, Hold: hold}
	if event.Err = store.enter(ctx, event); event.Err == nil {
		event.Claim, event.Found, event.Err = store.Base.ClaimDue(ctx, hold)
	}
	event.Phase = ClaimExit
	store.emit(ctx, event)
	return event.Claim, event.Found, event.Err
}

func (store *Store) ConfirmClaim(ctx context.Context, messageID, attempt int64) (bool, error) {
	return store.Base.ConfirmClaim(ctx, messageID, attempt)
}

func (store *Store) Delete(ctx context.Context, messageID int64) error {
	event := Event{Phase: DeleteEnter, ID: messageID}
	if event.Err = store.enter(ctx, event); event.Err == nil {
		event.Err = store.Base.Delete(ctx, messageID)
	}
	event.Phase = DeleteExit
	store.emit(ctx, event)
	return event.Err
}

func (store *Store) Reschedule(ctx context.Context, messageID, attempt int64, retryDelay time.Duration) error {
	event := Event{Phase: RetryEnter, ID: messageID, Attempt: attempt, Wait: retryDelay}
	if event.Err = store.enter(ctx, event); event.Err == nil {
		event.Err = store.Base.Reschedule(ctx, messageID, attempt, retryDelay)
	}
	event.Phase = RetryExit
	store.emit(ctx, event)
	return event.Err
}
