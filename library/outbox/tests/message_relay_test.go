package outboxtests

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

const (
	otherRecipient    = "other@example.com"
	panicked          = "publisher panicked"
	rejected          = "message rejected"
	unreadable        = "token unreadable"
	pauseThreshold    = 3
	half              = time.Second / 2
	maxPublishTimeout = time.Duration(math.MaxInt64) - 2*storeLimit
	pauseStart        = 10 * time.Millisecond
	pauseCap          = 25 * time.Millisecond
)

func TestShouldRejectInvalidSettings(t *testing.T) {
	base := outbox.RelayConfig{TokenSealKeys: [][]byte{sealKey(t)}, Store: &mocks.Store{}, Publisher: &mocks.Publisher{}}
	verify := func(c outbox.RelayConfig, want string) {
		t.Helper()
		r, err := outbox.NewRelay(c)
		if want == "" {
			if err != nil || r == nil {
				t.Fatal("valid settings refused", err)
			}
			return
		}
		if r != nil || err == nil || err.Error() != want {
			t.Fatalf("want %s, got %v", want, err)
		}
	}
	c := base
	c.Store = nil
	verify(c, "outbox: store is required")
	c = base
	c.Publisher = nil
	verify(c, "outbox: publisher is required")
	c = base
	c.TokenSealKeys = nil
	verify(c, "opaquetoken: seal key list is empty")
	c.TokenSealKeys = [][]byte{sealKey(t), sealKey(t)[:opaquetoken.SealKeyBytes-1]}
	verify(c, "opaquetoken: seal key requires exactly 32 bytes")
	for _, d := range []time.Duration{-time.Nanosecond, time.Millisecond - time.Nanosecond} {
		c := base
		c.PollInterval = d
		verify(c, "outbox: poll interval must be at least 1ms")
		c = base
		c.InitialRetry = d
		verify(c, "outbox: initial retry must be at least 1ms")
		c = base
		c.MaxRetry = d
		verify(c, "outbox: maximum retry must be at least 1ms")
		c = base
		c.PublishTimeout = d
		verify(c, "outbox: publish timeout must be at least 1ms")
	}
	c = base
	c.PublishTimeout = maxPublishTimeout + 1
	verify(c, "outbox: publish timeout must be at most 2562047h47m6.854775807s")
	c.PublishTimeout = maxPublishTimeout
	verify(c, "")
	c = base
	c.InitialRetry = 2 * time.Millisecond
	c.MaxRetry = time.Millisecond
	verify(c, "outbox: maximum retry must equal or exceed initial retry")
	c = base
	c.PauseAfter = -1
	verify(c, "outbox: pause after must be at least 1")
	c.PauseAfter = 1
	c.InitialRetry = time.Millisecond
	c.MaxRetry = time.Millisecond
	c.PollInterval = time.Millisecond
	c.PublishTimeout = time.Millisecond
	verify(c, "")
}

func TestShouldRejectUninitializedRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, r := range []*outbox.Relay{nil, {}} {
		if err := r.Run(ctx); err == nil || err.Error() != "outbox: uninitialized relay" {
			t.Fatal(err)
		}
	}
}

func TestShouldUseDefaults(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	slog.SetDefault(f.config.Logger)
	f.config.Logger = nil
	f.config.Jitter = nil
	f.publisher.OnPublish = reject
	f.run(t, mocks.RetryExit, 1)
	if f.event(t, mocks.ClaimEnter, 0).Hold != (outbox.Hold{Base: defaultBase, InitialRetry: time.Second, MaxRetry: retryCap}) {
		t.Fatal("wrong default hold")
	}
	wait := f.event(t, mocks.RetryExit, 0).Wait
	if wait < half || wait > time.Second {
		t.Fatal("wrong jitter")
	}
	f.retry(t, r, wait)
	f.logged(t, warning(r, unavailable))
}

func TestShouldVaryDefaultJitter(t *testing.T) {
	const samples = 32
	f := newFixture(t)
	f.config.Jitter = nil
	f.config.PauseAfter = samples + 1
	f.publisher.OnPublish = reject
	var messages []row
	for range samples {
		messages = append(messages, f.link(t))
	}
	f.run(t, mocks.RetryExit, samples)
	f.sent(t, messages...)
	var shortened bool
	for i, e := range f.phase(mocks.RetryExit) {
		if e.Err != nil || e.ID != messages[i].ID || e.Attempt != 1 || e.Wait < half || e.Wait > time.Second {
			t.Fatalf("invalid default retry %d: %v, %v", i, e.Wait, e.Err)
		}
		shortened = shortened || e.Wait < time.Second
	}
	if !shortened {
		t.Fatal("all retries used the full delay")
	}
}

func TestShouldStopBeforeClaimWhenCanceled(t *testing.T) {
	f := newFixture(t)
	parent, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	cancel()
	done, result := f.start(t, parent)
	f.join(t, done, result, handshake, context.Canceled)
	if len(f.events) != 0 {
		t.Fatal("unexpected claim")
	}
	f.logged(t)
}

func TestShouldWaitWhenIdle(t *testing.T) {
	f := newFixture(t)
	f.config.PollInterval = poll
	parent, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	idle, release := make(chan struct{}), make(chan struct{})
	stop := stopAt(cancel, mocks.ClaimEnter, 3)
	once := sync.OnceFunc(func() {
		close(idle)
		select {
		case <-release:
		case <-parent.Done():
		}
	})
	f.store.Observe = func(e mocks.Event) {
		stop(e)
		if e.Phase == mocks.ClaimExit && !e.Found && e.Err == nil {
			once()
		}
	}
	done, result := f.start(t, parent)
	await(t, idle, done)
	r := f.link(t)
	at := time.Now()
	close(release)
	f.join(t, done, result, handshake, context.Canceled)
	if f.event(t, mocks.ClaimEnter, 1).At.Sub(at) < poll {
		t.Fatal("short idle wait")
	}
	f.accepted(t, r)
}

func TestShouldResumeAfterClaimFailure(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.config.PollInterval = poll
	f.store.FaultPhase = mocks.ClaimEnter
	f.store.FaultErr = errors.Join(errFault, context.DeadlineExceeded)
	f.run(t, mocks.ClaimEnter, 3)
	if f.event(t, mocks.ClaimEnter, 1).At.Sub(f.event(t, mocks.ClaimExit, 0).At) < poll {
		t.Fatal("short failure wait")
	}
	f.accepted(t, r, operationWarning(row{}, leaseFailure))
}

type signalHandler struct {
	slog.Handler
	signal func()
}

func (h signalHandler) Handle(ctx context.Context, r slog.Record) error {
	if err := h.Handler.Handle(ctx, r); err != nil {
		return err
	}
	if r.Message == leaseFailure {
		h.signal()
	}
	return nil
}

func TestShouldStopDuringEitherWait(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "should interrupt idle poll", true: "should interrupt poll after claim failure"}[failed], func(t *testing.T) {
			f := newFixture(t)
			parent, cancel := context.WithTimeout(t.Context(), guard)
			defer cancel()
			signal := make(chan struct{})
			notify := sync.OnceFunc(func() { close(signal) })
			f.config.PollInterval = storeLimit
			var logs []line
			if failed {
				f.store.FaultPhase = mocks.ClaimEnter
				f.config.Logger = slog.New(signalHandler{f.config.Logger.Handler(), notify})
				logs = append(logs, operationWarning(row{}, leaseFailure))
			} else {
				f.store.Observe = func(e mocks.Event) {
					if e.Phase == mocks.ClaimExit && !e.Found && e.Err == nil {
						notify()
					}
				}
			}
			done, result := f.start(t, parent)
			await(t, signal, done)
			cancel()
			f.join(t, done, result, time.Second, context.Canceled)
			if len(f.phase(mocks.ClaimEnter)) != 1 {
				t.Fatal("extra claim")
			}
			f.sent(t)
			f.logged(t, logs...)
		})
	}
}

func TestShouldStopDuringClaim(t *testing.T) {
	t.Run("should leave mail unchanged when claim starts", func(t *testing.T) {
		f := newFixture(t)
		r := f.link(t)
		f.run(t, mocks.ClaimEnter, 1)
		f.logged(t)
		f.sent(t)
		verifyRow(t, f.rows(t, 1)[0], r, r.NextAttemptAt, r.NextAttemptAt)
	})
	t.Run("should skip delivery when claim returns", func(t *testing.T) {
		f := newFixture(t)
		r := f.link(t)
		f.run(t, mocks.ClaimExit, 1)
		e := f.event(t, mocks.ClaimExit, 0)
		if !e.Found || e.Err != nil || e.Claim.Message.ID != r.ID {
			t.Fatal("missing successful claim")
		}
		f.sent(t)
		f.logged(t)
		f.held(t, r)
	})
}

func TestShouldDrainDueMail(t *testing.T) {
	t.Run("should publish with current key", func(t *testing.T) { drain(t, false) })
	t.Run("should publish with previous key after rotation", func(t *testing.T) { drain(t, true) })
}

func drain(t *testing.T, rotate bool) {
	t.Helper()
	f := newFixture(t)
	a, b := f.link(t), f.notice(t)
	if rotate {
		f.config.TokenSealKeys = append([][]byte{sealKey(t)}, f.config.TokenSealKeys...)
	}
	f.config.PollInterval = storeLimit
	parent, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	signal, release := make(chan struct{}), make(chan struct{})
	block := sync.OnceFunc(func() {
		close(signal)
		select {
		case <-release:
		case <-parent.Done():
		}
	})
	f.publisher.OnPublish = func(context.Context) error { block(); return nil }
	f.store.Observe = stopAt(cancel, mocks.ClaimEnter, 3)
	done, result := f.start(t, parent)
	await(t, signal, done)
	held := a
	held.AttemptCount = 1
	verifyRow(t, f.rows(t, 2)[0], held, f.before.Add(defaultLease), f.clock(t).Add(defaultLease))
	close(release)
	f.join(t, done, result, handshake, context.Canceled)
	for i, r := range []row{a, b} {
		e := f.event(t, mocks.ClaimExit, i)
		c := e.Claim
		if !e.Found || e.Err != nil || c.Message.ID != r.ID || c.Message.Token != "" || (c.SealedToken == nil) != (r.SealedToken == nil) || !bytes.Equal(c.SealedToken, r.SealedToken) {
			t.Fatal("wrong sealed claim")
		}
	}
	f.sent(t, a, b)
	f.rows(t, 0)
	f.logged(t, noticeLine(a, published), noticeLine(b, published))
}

func TestShouldDiscardExpiredMail(t *testing.T) {
	t.Run("should discard mail that expires during the claim", func(t *testing.T) {
		f := newFixture(t)
		r := mocks.Verification(f.now, f.sealer)
		r = f.seed(t, r)
		f.store.Base = mocks.AtExpiry{Store: f.store.Base, Remaining: time.Millisecond}
		f.run(t, mocks.ClaimEnter, 2)
		f.sent(t)
		f.rows(t, 0)
		f.logged(t, noticeLine(r, expired))
	})
	for _, k := range []string{outbox.KindEmailVerification, outbox.KindSignupAttempt} {
		for _, age := range []time.Duration{0, time.Microsecond} {
			t.Run(fmt.Sprintf("should delete %s without sending %s after expiry", k, age), func(t *testing.T) {
				f := newFixture(t)
				r := mocks.Verification(f.now, f.sealer)
				r.ExpiresAt = f.now.Add(-age)
				r.Kind = k
				if k == outbox.KindSignupAttempt {
					r.SealedToken = nil
				} else {
					r.Recipient = otherRecipient
				}
				if age == 0 {
					f.store.Base = mocks.AtExpiry{Store: f.store.Base}
				}
				r = f.seed(t, r)
				f.run(t, mocks.ClaimEnter, 2)
				f.sent(t)
				f.rows(t, 0)
				f.logged(t, noticeLine(r, expired))
			})
		}
	}
}

func expiredLink(t *testing.T, f *fixture) row {
	t.Helper()
	r := mocks.Verification(f.now, f.sealer)
	r.ExpiresAt = f.now.Add(-time.Microsecond)
	return f.seed(t, r)
}

func TestShouldWarnWhenExpiredDeleteFails(t *testing.T) {
	f := newFixture(t)
	r := expiredLink(t, f)
	f.store.FaultPhase = mocks.DeleteEnter
	f.run(t, mocks.ClaimEnter, 2)
	f.sent(t)
	f.held(t, r)
	f.logged(t, operationWarning(r, "expired message not deleted"))
}

func TestShouldStopDuringExpiredDelete(t *testing.T) {
	f := newFixture(t)
	r := expiredLink(t, f)
	f.run(t, mocks.DeleteEnter, 1)
	f.sent(t)
	f.held(t, r)
	f.logged(t)
}

func shortLink(t *testing.T, f *fixture) row {
	t.Helper()
	r := mocks.Verification(f.now, f.sealer)
	r.ExpiresAt = f.now.Add(shortLife)
	f.config.PublishTimeout = sendLimit
	f.publisher.OnPublish = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	return f.seed(t, r)
}

func TestShouldRetryAfterTimeout(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.config.PublishTimeout = shortSend
	f.publisher.OnPublish = func(ctx context.Context) error { <-ctx.Done(); return errFault }
	f.run(t, mocks.RetryExit, 1)
	f.retry(t, r, time.Second)
	f.logged(t, warning(r, timedOut))
}

func TestShouldAcceptLateSuccess(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.config.PublishTimeout = shortSend
	f.publisher.OnPublish = func(ctx context.Context) error { <-ctx.Done(); return nil }
	f.run(t, mocks.ClaimEnter, 2)
	f.accepted(t, r)
}

func TestShouldFinishAcceptedMailOnShutdown(t *testing.T) {
	for _, duringSend := range []bool{false, true} {
		for _, failed := range []bool{false, true} {
			action := map[bool]string{false: "delete accepted mail", true: "warn and retain accepted mail"}[failed]
			phase := map[bool]string{false: "deletion", true: "publication"}[duringSend]
			t.Run("should "+action+" on shutdown during "+phase, func(t *testing.T) {
				f := newFixture(t)
				r := f.link(t)
				parent, cancel := context.WithTimeout(t.Context(), guard)
				defer cancel()
				if failed {
					f.store.FaultPhase = mocks.DeleteEnter
				}
				if duringSend {
					f.publisher.OnPublish = func(context.Context) error { cancel(); return nil }
				} else {
					f.store.Observe = stopAt(cancel, mocks.DeleteEnter, 1)
				}
				done, result := f.start(t, parent)
				f.join(t, done, result, handshake, context.Canceled)
				if len(f.phase(mocks.ClaimEnter)) != 1 || f.event(t, mocks.DeleteExit, 0).CtxErr != nil {
					t.Fatal("cleanup canceled or extra claim")
				}
				if failed {
					f.sent(t, r)
					f.held(t, r)
					f.logged(t, operationWarning(r, cleanupFailure))
				} else {
					f.accepted(t, r)
				}
			})
		}
	}
}

func TestShouldRepeatAfterDeleteFailure(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.store.FaultPhase = mocks.DeleteEnter
	f.config.PollInterval = storeLimit
	f.run(t, mocks.ClaimExit, 2)
	if e := f.event(t, mocks.ClaimExit, 1); e.Found || e.Err != nil {
		t.Fatal("expected empty claim")
	}
	f.sent(t, r)
	f.held(t, r)
	f.logged(t, operationWarning(r, cleanupFailure))
	next := newFixture(t)
	next.config.TokenSealKeys = f.config.TokenSealKeys
	r.AttemptCount = 1
	r.NextAttemptAt = next.now
	r = next.seed(t, r)
	next.run(t, mocks.ClaimEnter, 2)
	next.accepted(t, r)
}

func TestShouldStopAfterCanceledSend(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "should skip retry on cancellation", true: "should skip retry at parent deadline"}[deadline], func(t *testing.T) {
			f := newFixture(t)
			r := f.link(t)
			limit, want := guard, context.Canceled
			if deadline {
				limit, want = time.Second, context.DeadlineExceeded
			}
			parent, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			f.publisher.OnPublish = func(ctx context.Context) error {
				if !deadline {
					cancel()
				}
				<-ctx.Done()
				return errFault
			}
			done, result := f.start(t, parent)
			f.join(t, done, result, handshake, want)
			if len(f.phase(mocks.RetryEnter)) != 0 {
				t.Fatal("unexpected retry")
			}
			f.sent(t, r)
			f.held(t, r)
			f.logged(t)
		})
	}
}

func TestShouldJitterRetriesFromFailureTime(t *testing.T) {
	const (
		lastUncapped = 8
		largeAttempt = 100
	)
	for _, tc := range []struct {
		count int64
		delay time.Duration
	}{{0, time.Second}, {1, 2 * time.Second}, {lastUncapped, time.Second << lastUncapped}, {lastUncapped + 1, retryCap}, {largeAttempt, retryCap}} {
		t.Run(fmt.Sprintf("should halve %s delay after %d attempts", tc.delay, tc.count), func(t *testing.T) {
			f := newFixture(t)
			r := mocks.Verification(f.now, f.sealer)
			r.AttemptCount = tc.count
			r = f.seed(t, r)
			parent, cancel := context.WithTimeout(t.Context(), guard)
			defer cancel()
			signal, release := make(chan struct{}), make(chan struct{})
			f.publisher.OnPublish = func(context.Context) error {
				close(signal)
				select {
				case <-release:
				case <-parent.Done():
				}
				return errFault
			}
			var input time.Duration
			f.config.Jitter = func(d time.Duration) time.Duration { input = d; return d / 2 }
			f.store.Observe = stopAt(cancel, mocks.RetryExit, 1)
			done, result := f.start(t, parent)
			await(t, signal, done)
			f.before = f.clock(t)
			close(release)
			f.join(t, done, result, handshake, context.Canceled)
			if input != tc.delay {
				t.Fatal("wrong jitter input", input)
			}
			f.retry(t, r, tc.delay/2)
			f.logged(t, warning(r, unavailable))
		})
	}
}

func TestShouldCapLongRetries(t *testing.T) {
	const (
		initial = 1 << 62
		years   = 400
	)
	f := newFixture(t)
	r := mocks.Verification(f.now, f.sealer)
	r.AttemptCount = 1
	r.ExpiresAt = f.now.AddDate(years, 0, 0)
	r = f.seed(t, r)
	f.config.InitialRetry = initial
	f.config.MaxRetry = math.MaxInt64
	f.publisher.OnPublish = reject
	f.run(t, mocks.RetryExit, 1)
	f.retry(t, r, math.MaxInt64)
	f.logged(t, warning(r, unavailable))
}

func TestShouldClampJitter(t *testing.T) {
	for _, d := range []time.Duration{-time.Millisecond, time.Second + time.Millisecond} {
		want := time.Duration(0)
		if d > time.Second {
			want = time.Second
		}
		t.Run(fmt.Sprintf("should clamp %s jitter to %s", d, want), func(t *testing.T) {
			f := newFixture(t)
			r := f.link(t)
			f.publisher.OnPublish = reject
			f.config.Jitter = func(time.Duration) time.Duration { return d }
			f.run(t, mocks.RetryExit, 1)
			f.retry(t, r, want)
			f.logged(t, warning(r, unavailable))
		})
	}
}

func TestShouldReclaimAtExpiry(t *testing.T) {
	f := newFixture(t)
	r := shortLink(t, f)
	f.run(t, mocks.ClaimEnter, 3)
	retry := f.event(t, mocks.RetryExit, 0)
	c := f.event(t, mocks.ClaimExit, 1).Claim
	if retry.Err != nil || retry.Wait != time.Second || retry.ID != r.ID || retry.Attempt != 1 || c.Attempt != 2 || c.Remaining > 0 {
		t.Fatal("wrong expiry retry")
	}
	f.sent(t, r)
	f.rows(t, 0)
	f.logged(t, warning(r, timedOut), noticeLine(r, expired))
}

func TestShouldKeepLeaseWhenRescheduleFails(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.publisher.OnPublish = reject
	f.store.FaultPhase = mocks.RetryEnter
	f.run(t, mocks.ClaimEnter, 2)
	f.sent(t, r)
	f.held(t, r)
	f.logged(t, warning(r, unavailable), warning(r, "reschedule failed"))
}

func TestShouldStopDuringReschedule(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.publisher.OnPublish = reject
	f.run(t, mocks.RetryEnter, 1)
	f.sent(t, r)
	f.held(t, r)
	f.logged(t, warning(r, unavailable))
}

func pauseLine(count int) line {
	return line{levelKey: failureLevel, textKey: "relay paused", "failures": float64(count)}
}

func pauses(t *testing.T, threshold int, initial, limit time.Duration, outcomes []error, waits []time.Duration) {
	t.Helper()
	f := newFixture(t)
	f.config.PauseAfter = threshold
	f.config.InitialRetry = initial
	f.config.MaxRetry = limit
	var inputs, expected []time.Duration
	var messages []row
	var logs []line
	count := 0
	for i, outcome := range outcomes {
		r := f.link(t)
		messages = append(messages, r)
		if outcome == nil {
			count = 0
			logs = append(logs, noticeLine(r, published))
			continue
		}
		count++
		logs = append(logs, warning(r, unavailable))
		expected = append(expected, initial)
		if waits[i] > 0 {
			logs = append(logs, pauseLine(count))
			expected = append(expected, waits[i])
		}
	}
	f.config.Jitter = func(d time.Duration) time.Duration { inputs = append(inputs, d); return d }
	f.publisher.OnPublish = func(context.Context) error { return outcomes[len(f.publisher.Calls)-1] }
	f.run(t, mocks.ClaimEnter, len(messages)+1)
	f.sent(t, messages...)
	f.logged(t, logs...)
	if !slices.Equal(inputs, expected) {
		t.Fatalf("jitter %v, want %v", inputs, expected)
	}
	verifyPauses(t, f, messages, outcomes, waits, initial)
}

func verifyPauses(t *testing.T, f *fixture, messages []row, outcomes []error, waits []time.Duration, initial time.Duration) {
	t.Helper()
	var failed []row
	for i, outcome := range outcomes {
		if outcome == nil {
			continue
		}
		e := f.event(t, mocks.RetryExit, len(failed))
		if f.event(t, mocks.ClaimEnter, i+1).At.Sub(e.At) < waits[i] {
			t.Fatal("short pause")
		}
		failed = append(failed, messages[i])
	}
	verifyRetries(t, f, failed, initial)
}

func TestShouldPauseAfterFailures(t *testing.T) {
	pauses(t, 0, shortSend, 4*shortSend, []error{errFault, errFault, errFault, nil}, []time.Duration{0, 0, shortSend, 0})
}

func TestShouldBindTokensToKindAndRecipient(t *testing.T) {
	m := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: mocks.Recipient}
	if m.TokenBinding() != "email_verification\nuser@example.com" {
		t.Fatal("wrong verification binding")
	}
}

type messageFault struct {
	name, reason string
	alter        func(*testing.T, *fixture, *row)
}

func messageFaults() []messageFault {
	return []messageFault{
		{name: "publisher panic", reason: panicked},
		{name: "wrapped rejection", reason: rejected},
		{name: "unknown key", reason: unreadable, alter: func(t *testing.T, _ *fixture, r *row) {
			t.Helper()
			sealer := newSealer(t, [][]byte{sealKey(t)})
			r.SealedToken = sealer.Seal(mocks.Token, message(*r).TokenBinding())
		}},
		{name: "wrong recipient", reason: unreadable, alter: func(_ *testing.T, _ *fixture, r *row) { r.Recipient = otherRecipient }},
		{name: "wrong kind", reason: unreadable, alter: func(_ *testing.T, f *fixture, r *row) {
			m := outbox.Message{Kind: outbox.KindSignupAttempt, Recipient: mocks.Recipient}
			r.SealedToken = f.sealer.Seal(mocks.Token, m.TokenBinding())
		}},
	}
}

func TestShouldSkipPauseOnMessageFailures(t *testing.T) {
	for _, fault := range messageFaults() {
		t.Run("should keep sending after repeated "+fault.name, func(t *testing.T) {
			messageFailures(t, fault, []string{fault.reason, fault.reason, fault.reason}, 0)
		})
	}
}

func TestShouldKeepFailureCountOnMessageFailures(t *testing.T) {
	for _, fault := range messageFaults() {
		t.Run("should pause on third outage after "+fault.name, func(t *testing.T) {
			messageFailures(t, fault, []string{unavailable, unavailable, fault.reason, unavailable}, 4)
		})
		t.Run("should skip further pause on "+fault.name, func(t *testing.T) {
			messageFailures(t, fault, []string{unavailable, unavailable, unavailable, fault.reason}, 3)
		})
	}
}

func messageFailures(t *testing.T, fault messageFault, reasons []string, pauseAt int) {
	t.Helper()
	f := newFixture(t)
	f.config.InitialRetry = shortSend
	f.config.MaxRetry = 4 * shortSend
	byID := make(map[int64]string)
	var failed, calls []row
	var logs []line
	var inputs, expected []time.Duration
	for i, reason := range reasons {
		r := mocks.Verification(f.now, f.sealer)
		if reason == fault.reason && fault.alter != nil {
			fault.alter(t, f, &r)
		}
		r = f.seed(t, r)
		failed = append(failed, r)
		byID[r.ID] = reason
		if reason != unreadable {
			calls = append(calls, r)
		}
		logs = append(logs, warning(r, reason))
		expected = append(expected, shortSend)
		if i+1 == pauseAt {
			logs = append(logs, pauseLine(pauseThreshold))
			expected = append(expected, shortSend)
		}
	}
	notice := f.notice(t)
	f.publisher.OnPublish = func(context.Context) error {
		id := f.publisher.Calls[len(f.publisher.Calls)-1].ID
		switch byID[id] {
		case panicked:
			panic("private panic user@example.com userToken")
		case rejected:
			return rejection()
		case unavailable:
			return errFault
		default:
			return nil
		}
	}
	f.config.Jitter = func(d time.Duration) time.Duration { inputs = append(inputs, d); return d }
	f.run(t, mocks.ClaimEnter, len(failed)+2)
	f.sent(t, append(calls, notice)...)
	f.logged(t, append(logs, noticeLine(notice, published))...)
	if !slices.Equal(inputs, expected) {
		t.Fatalf("jitter %v, want %v", inputs, expected)
	}
	verifyRetries(t, f, failed, shortSend)
}

func verifyRetries(t *testing.T, f *fixture, failed []row, initial time.Duration) {
	t.Helper()
	rows := f.rows(t, len(failed))
	retries := f.phase(mocks.RetryExit)
	if len(retries) != len(failed) {
		t.Fatalf("got %d retries, want %d", len(retries), len(failed))
	}
	for i, r := range failed {
		e := retries[i]
		if e.ID != r.ID || e.Attempt != 1 || e.Err != nil || e.Wait != initial {
			t.Fatalf("wrong retry for message %d", r.ID)
		}
		r.AttemptCount++
		verifyRow(t, rows[i], r, f.before.Add(initial), f.after.Add(initial))
	}
}

func rejection() error { return fmt.Errorf("private: %w", outbox.ErrMessageRejected) }

func TestShouldClassifyRejectionBeforeTimeout(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.config.PublishTimeout = shortSend
	f.config.PauseAfter = 1
	f.publisher.OnPublish = func(ctx context.Context) error { <-ctx.Done(); return rejection() }
	f.run(t, mocks.ClaimEnter, 2)
	f.retry(t, r, time.Second)
	f.logged(t, warning(r, rejected))
}

func TestShouldGrowPause(t *testing.T) {
	pauses(t, 1, pauseStart, pauseCap, []error{errFault, errFault, errFault, errFault, nil}, []time.Duration{pauseStart, shortSend, pauseCap, pauseCap, 0})
}

func TestShouldResetPauseOnAcceptance(t *testing.T) {
	pauses(t, 2, pauseStart, poll, []error{errFault, errFault, nil, errFault, nil}, []time.Duration{0, pauseStart, 0, 0, 0})
}

func TestShouldInterruptPause(t *testing.T) {
	f := newFixture(t)
	r := f.link(t)
	f.publisher.OnPublish = reject
	f.config.InitialRetry = storeLimit
	f.config.MaxRetry = storeLimit
	f.config.PauseAfter = 1
	parent, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	retried, jittered := make(chan struct{}), make(chan struct{})
	notify := sync.OnceFunc(func() { close(retried) })
	f.store.Observe = func(e mocks.Event) {
		if e.Phase == mocks.RetryExit {
			notify()
		}
	}
	calls := 0
	f.config.Jitter = func(d time.Duration) time.Duration {
		calls++
		if calls == 2 {
			close(jittered)
		}
		return d
	}
	done, result := f.start(t, parent)
	await(t, retried, done)
	await(t, jittered, done)
	cancel()
	f.join(t, done, result, time.Second, context.Canceled)
	if len(f.phase(mocks.ClaimEnter)) != 1 {
		t.Fatal("extra claim")
	}
	f.retry(t, r, storeLimit)
	f.logged(t, warning(r, unavailable), pauseLine(1))
}

func TestShouldRedactMail(t *testing.T) {
	f := newFixture(t)
	r := mocks.Verification(f.now, f.sealer)
	r.ID = 1
	m := message(r)
	c := outbox.Claim{Message: m, SealedToken: r.SealedToken, Attempt: 1, Remaining: time.Hour}
	c.Message.Token = ""
	f.config.Logger.InfoContext(t.Context(), "mail", slog.Any("message", m), slog.Any("claim", c))
	checkPrivate(t, f.logs.Bytes(), r.SealedToken)
	fields := func() line {
		return line{idKey: float64(1), kindKey: m.Kind, "expires_at": m.ExpiresAt.Format(time.RFC3339Nano)}
	}
	claim := fields()
	claim[attemptKey] = float64(1)
	f.logged(t, line{levelKey: successLevel, textKey: "mail", "message": fields(), "claim": claim})
}

func checkPrivate(t *testing.T, data, secret []byte) {
	t.Helper()
	if bytes.Contains(data, secret) {
		t.Fatal("raw secret in log")
	}
	for _, encoded := range []string{hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret)} {
		if bytes.Contains(data, []byte(encoded)) {
			t.Fatal("encoded secret in log")
		}
	}
}

func TestShouldRedactRelayConfig(t *testing.T) {
	f := newFixture(t)
	f.config.TokenSealKeys = append(f.config.TokenSealKeys, sealKey(t))
	f.config.Logger.InfoContext(t.Context(), "settings", slog.Any("config", f.config))
	for _, key := range f.config.TokenSealKeys {
		checkPrivate(t, f.logs.Bytes(), key)
	}
	f.logged(t, line{levelKey: successLevel, textKey: "settings", "config": "[redacted]"})
}
