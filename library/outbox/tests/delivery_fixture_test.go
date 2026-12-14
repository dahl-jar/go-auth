package outboxtests

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

const half = time.Second / 2

func (fixture *relayFixture) relayUntil(t *testing.T, phase string, count int) *outbox.Relay {
	t.Helper()
	fixture.stopAfter(phase, count)
	return fixture.newRelay(t)
}

func (fixture *relayFixture) useDefaults(t *testing.T) {
	t.Helper()
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(fixture.config.Logger)
	fixture.config.Logger = nil
	fixture.config.Jitter = nil
	fixture.publisher.OnPublish = reject
}

func (fixture *relayFixture) wantDefaults(t *testing.T, messageRow row) {
	t.Helper()
	if fixture.event(t, mocks.ClaimEnter, 0).Hold != (outbox.Hold{Base: defaultBase, InitialRetry: time.Second, MaxRetry: retryCap}) {
		t.Fatal("wrong default hold")
	}
	wait := fixture.event(t, mocks.RetryExit, 0).Wait
	if wait < half || wait > time.Second {
		t.Fatal("wrong jitter")
	}
	fixture.wantRetry(t, messageRow, wait)
	fixture.wantLogs(t, warning(messageRow, unavailable))
}

func (fixture *relayFixture) sampleRetries(t *testing.T) []row {
	t.Helper()
	const samples = 32
	fixture.config.Jitter = nil
	fixture.config.PauseAfter = samples + 1
	fixture.publisher.OnPublish = reject
	var messages []row
	for range samples {
		messages = append(messages, fixture.link(t))
	}
	return messages
}

func (fixture *relayFixture) wantVariedRetries(t *testing.T, messages []row) {
	t.Helper()
	fixture.wantSent(t, messages...)
	var shortened bool
	for i, event := range fixture.phase(mocks.RetryExit) {
		if event.Err != nil || event.ID != messages[i].ID || event.Attempt != 1 || event.Wait < half || event.Wait > time.Second {
			t.Fatalf("invalid default retry %d: %v, %v", i, event.Wait, event.Err)
		}
		shortened = shortened || event.Wait < time.Second
	}
	if !shortened {
		t.Fatal("all retries used the full delay")
	}
}

type gate struct{ ready, release chan struct{} }

func (fixture *relayFixture) newGate() (gate, func()) {
	barrier := gate{make(chan struct{}), make(chan struct{})}
	block := sync.OnceFunc(func() {
		close(barrier.ready)
		select {
		case <-barrier.release:
		case <-fixture.parent.Done():
		}
	})
	return barrier, block
}

func (fixture *relayFixture) onIdle(notify func()) {
	observe := fixture.store.Observe
	fixture.store.Observe = func(event mocks.Event) {
		if observe != nil {
			observe(event)
		}
		if event.Phase == mocks.ClaimExit && !event.Found && event.Err == nil {
			notify()
		}
	}
}

func (fixture *relayFixture) idleGate() gate {
	fixture.config.PollInterval = poll
	fixture.store.Observe = stopAt(fixture.cancel, mocks.ClaimEnter, 3)
	barrier, block := fixture.newGate()
	fixture.onIdle(block)
	return barrier
}

func (fixture *relayFixture) queueWhileIdle(t *testing.T, barrier gate) (row, time.Time) {
	t.Helper()
	await(t, barrier.ready, fixture.done)
	messageRow := fixture.link(t)
	released := time.Now()
	close(barrier.release)
	return messageRow, released
}

func (fixture *relayFixture) failFirstClaim() {
	fixture.config.PollInterval = poll
	fixture.store.FaultPhase = mocks.ClaimEnter
	fixture.store.FaultError = errors.Join(mocks.ErrFault, context.DeadlineExceeded)
}

func (fixture *relayFixture) wantPollDelay(t *testing.T, start time.Time) {
	t.Helper()
	if fixture.event(t, mocks.ClaimEnter, 1).At.Sub(start) < poll {
		t.Fatal("short poll wait")
	}
}

type signalHandler struct {
	slog.Handler
	signal func()
}

func (handler signalHandler) Handle(ctx context.Context, record slog.Record) error {
	if err := handler.Handler.Handle(ctx, record); err != nil {
		return err
	}
	if record.Message == leaseFailure {
		handler.signal()
	}
	return nil
}

func (fixture *relayFixture) pollSignal() (<-chan struct{}, func()) {
	fixture.config.PollInterval = storeLimit
	signal := make(chan struct{})
	return signal, sync.OnceFunc(func() { close(signal) })
}

func (fixture *relayFixture) failClaimWithSignal(notify func()) {
	fixture.store.FaultPhase = mocks.ClaimEnter
	fixture.config.Logger = slog.New(signalHandler{fixture.config.Logger.Handler(), notify})
}

func (fixture *relayFixture) interruptAfter(t *testing.T, signals ...<-chan struct{}) {
	t.Helper()
	for _, signal := range signals {
		await(t, signal, fixture.done)
	}
	fixture.cancel()
}

func (fixture *relayFixture) wantInterrupted(t *testing.T) {
	t.Helper()
	fixture.wantResult(t, time.Second, context.Canceled)
	if len(fixture.phase(mocks.ClaimEnter)) != 1 {
		t.Fatal("extra claim")
	}
}

func (fixture *relayFixture) wantUnchanged(t *testing.T, messageRow row) {
	t.Helper()
	fixture.wantLogs(t)
	fixture.wantSent(t)
	wantRow(t, fixture.wantRows(t, 1)[0], messageRow, messageRow.NextAttemptAt, messageRow.NextAttemptAt)
}

func (fixture *relayFixture) wantClaimed(t *testing.T, messageRow row) {
	t.Helper()
	event := fixture.event(t, mocks.ClaimExit, 0)
	if !event.Found || event.Err != nil || event.Claim.Message.ID != messageRow.ID {
		t.Fatal("missing successful claim")
	}
	fixture.wantSent(t)
	fixture.wantLogs(t)
	fixture.wantHeld(t, messageRow)
}

func (fixture *relayFixture) blockPublisher(result error) gate {
	barrier, block := fixture.newGate()
	fixture.publisher.OnPublish = func(context.Context) error { block(); return result }
	return barrier
}

func (fixture *relayFixture) dueMail(t *testing.T) (row, row, gate) {
	t.Helper()
	verification, notice := fixture.link(t), fixture.notice(t)
	fixture.config.PollInterval = storeLimit
	fixture.store.Observe = stopAt(fixture.cancel, mocks.ClaimEnter, 3)
	return verification, notice, fixture.blockPublisher(nil)
}

func (fixture *relayFixture) wantVerificationHeld(t *testing.T, verification row) {
	t.Helper()
	held := verification
	held.AttemptCount = 1
	wantRow(t, fixture.wantRows(t, 2)[0], held, fixture.before.Add(defaultLease), fixture.clock(t).Add(defaultLease))
}

func (fixture *relayFixture) wantDrained(t *testing.T, verification, notice row) {
	t.Helper()
	fixture.wantStopped(t)
	for i, messageRow := range []row{verification, notice} {
		event := fixture.event(t, mocks.ClaimExit, i)
		claim := event.Claim
		if !event.Found || event.Err != nil || claim.Message.ID != messageRow.ID || claim.Message.Token != "" || (claim.SealedToken == nil) != (messageRow.SealedToken == nil) || !bytes.Equal(claim.SealedToken, messageRow.SealedToken) {
			t.Fatal("wrong sealed claim")
		}
	}
	fixture.wantSent(t, verification, notice)
	fixture.wantRows(t, 0)
	fixture.wantLogs(t, noticeLine(verification, published), noticeLine(notice, published))
}

func (fixture *relayFixture) expiredMail(t *testing.T, kind string, age time.Duration) row {
	t.Helper()
	messageRow := mocks.Verification(fixture.now, fixture.sealer)
	messageRow.ExpiresAt = fixture.now.Add(-age)
	messageRow.Kind = kind
	if kind == outbox.KindSignupAttempt {
		messageRow.SealedToken = nil
	} else {
		messageRow.Recipient = mocks.OtherRecipient
	}
	if age == 0 {
		fixture.store.Base = mocks.AtExpiry{Store: fixture.store.Base}
	}
	return fixture.seed(t, messageRow)
}

func (fixture *relayFixture) wantDiscarded(t *testing.T, messageRow row) {
	t.Helper()
	fixture.wantSent(t)
	fixture.wantRows(t, 0)
	fixture.wantLogs(t, noticeLine(messageRow, expired))
}

func (fixture *relayFixture) shutdownDuring(phase string) {
	if phase == "publication" {
		fixture.publisher.OnPublish = func(context.Context) error { fixture.cancel(); return nil }
	} else {
		fixture.store.Observe = stopAt(fixture.cancel, mocks.DeleteEnter, 1)
	}
}

func (fixture *relayFixture) wantCleanup(t *testing.T) {
	t.Helper()
	fixture.wantStopped(t)
	if len(fixture.phase(mocks.ClaimEnter)) != 1 || fixture.event(t, mocks.DeleteExit, 0).ContextError != nil {
		t.Fatal("cleanup canceled or extra claim")
	}
}

func (fixture *relayFixture) wantDeleteFailure(t *testing.T, messageRow row) {
	t.Helper()
	fixture.wantSent(t, messageRow)
	fixture.wantHeld(t, messageRow)
	fixture.wantLogs(t, operationWarning(messageRow, cleanupFailure))
}

func (fixture *relayFixture) wantCanceledSend(t *testing.T, messageRow row) {
	t.Helper()
	if len(fixture.phase(mocks.RetryEnter)) != 0 {
		t.Fatal("unexpected retry")
	}
	fixture.wantSent(t, messageRow)
	fixture.wantHeld(t, messageRow)
	fixture.wantLogs(t)
}

func (fixture *relayFixture) cancelSend(ctx context.Context) error {
	fixture.cancel()
	return failOnTimeout(ctx)
}

func failOnTimeout(ctx context.Context) error { <-ctx.Done(); return mocks.ErrFault }

func (fixture *relayFixture) deadline(t *testing.T) {
	t.Helper()
	parent, cancel := context.WithTimeout(t.Context(), time.Second)
	t.Cleanup(cancel)
	fixture.parent = parent
	fixture.cancel = cancel
	fixture.publisher.OnPublish = failOnTimeout
}

func (fixture *relayFixture) halfRetry(t *testing.T, count int64) (row, gate, *time.Duration) {
	t.Helper()
	messageRow := mocks.Verification(fixture.now, fixture.sealer)
	messageRow.AttemptCount = count
	messageRow = fixture.seed(t, messageRow)
	var input time.Duration
	fixture.config.Jitter = func(duration time.Duration) time.Duration { input = duration; return duration / 2 }
	fixture.store.Observe = stopAt(fixture.cancel, mocks.RetryExit, 1)
	return messageRow, fixture.blockPublisher(mocks.ErrFault), &input
}

func (fixture *relayFixture) releaseFailure(t *testing.T, barrier gate) {
	t.Helper()
	await(t, barrier.ready, fixture.done)
	fixture.before = fixture.clock(t)
	close(barrier.release)
}

func (fixture *relayFixture) wantHalfRetry(t *testing.T, messageRow row, input, delay time.Duration) {
	t.Helper()
	if input != delay {
		t.Fatal("wrong jitter input", input)
	}
	fixture.wantRetry(t, messageRow, delay/2)
	fixture.wantLogs(t, warning(messageRow, unavailable))
}

func (fixture *relayFixture) longRetry(t *testing.T) row {
	t.Helper()
	const (
		initial = 1 << 62
		years   = 400
	)
	messageRow := mocks.Verification(fixture.now, fixture.sealer)
	messageRow.AttemptCount = 1
	messageRow.ExpiresAt = fixture.now.AddDate(years, 0, 0)
	fixture.config.InitialRetry = initial
	fixture.config.MaxRetry = math.MaxInt64
	fixture.publisher.OnPublish = reject
	return fixture.seed(t, messageRow)
}

func (fixture *relayFixture) wantExpiryRetry(t *testing.T, messageRow row) {
	t.Helper()
	retry := fixture.event(t, mocks.RetryExit, 0)
	claim := fixture.event(t, mocks.ClaimExit, 1).Claim
	if retry.Err != nil || retry.Wait != time.Second || retry.ID != messageRow.ID || retry.Attempt != 1 || claim.Attempt != 2 || claim.Remaining > 0 {
		t.Fatal("wrong expiry retry")
	}
	fixture.wantSent(t, messageRow)
	fixture.wantRows(t, 0)
	fixture.wantLogs(t, warning(messageRow, timedOut), noticeLine(messageRow, expired))
}

func expiredLink(t *testing.T, fixture *relayFixture) row {
	t.Helper()
	messageRow := mocks.Verification(fixture.now, fixture.sealer)
	messageRow.ExpiresAt = fixture.now.Add(-time.Microsecond)
	return fixture.seed(t, messageRow)
}

func shortLink(t *testing.T, fixture *relayFixture) row {
	t.Helper()
	messageRow := mocks.Verification(fixture.now, fixture.sealer)
	messageRow.ExpiresAt = fixture.now.Add(shortLife)
	fixture.config.PublishTimeout = sendLimit
	fixture.publisher.OnPublish = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	return fixture.seed(t, messageRow)
}

func (fixture *relayFixture) pauseSignals() (<-chan struct{}, <-chan struct{}) {
	fixture.publisher.OnPublish = reject
	fixture.config.InitialRetry = storeLimit
	fixture.config.MaxRetry = storeLimit
	fixture.config.PauseAfter = 1
	retried, jittered := make(chan struct{}), make(chan struct{})
	notify := sync.OnceFunc(func() { close(retried) })
	fixture.store.Observe = func(event mocks.Event) {
		if event.Phase == mocks.RetryExit {
			notify()
		}
	}
	calls := 0
	fixture.config.Jitter = func(duration time.Duration) time.Duration {
		calls++
		if calls == 2 {
			close(jittered)
		}
		return duration
	}
	return retried, jittered
}

func (fixture *relayFixture) seedRetained(t *testing.T, keys [][]byte, messageRow row) row {
	t.Helper()
	fixture.config.TokenSealKeys = keys
	messageRow.AttemptCount = 1
	messageRow.NextAttemptAt = fixture.now
	return fixture.seed(t, messageRow)
}
