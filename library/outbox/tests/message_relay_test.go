package outboxtests

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

func TestShouldUseDefaults(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	fixture.useDefaults(t)
	relay := fixture.relayUntil(t, mocks.RetryExit, 1)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantDefaults(t, messageRow)
}

func TestShouldVaryDefaultJitter(t *testing.T) {
	fixture := newFixture(t)
	messages := fixture.sampleRetries(t)
	relay := fixture.relayUntil(t, mocks.RetryExit, len(messages))

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantVariedRetries(t, messages)
}

func TestShouldStopBeforeClaimWhenCanceled(t *testing.T) {
	fixture := newFixture(t)
	fixture.cancel()
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	if len(fixture.events) != 0 {
		t.Fatal("unexpected claim")
	}
	fixture.wantLogs(t)
}

func TestShouldWaitWhenIdle(t *testing.T) {
	fixture := newFixture(t)
	barrier := fixture.idleGate()
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)
	messageRow, released := fixture.queueWhileIdle(t, barrier)

	fixture.wantStopped(t)
	fixture.wantPollDelay(t, released)
	fixture.wantAccepted(t, messageRow)
}

func TestShouldResumeAfterClaimFailure(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	fixture.failFirstClaim()
	relay := fixture.relayUntil(t, mocks.ClaimEnter, 3)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantPollDelay(t, fixture.event(t, mocks.ClaimExit, 0).At)
	fixture.wantAccepted(t, messageRow, operationWarning(row{}, leaseFailure))
}

func TestShouldStopDuringEitherWait(t *testing.T) {
	t.Run("should interrupt idle poll", func(t *testing.T) {
		fixture := newFixture(t)
		signal, notify := fixture.pollSignal()
		fixture.onIdle(notify)
		relay := fixture.newRelay(t)

		fixture.start(t, relay.Run)
		fixture.interruptAfter(t, signal)

		fixture.wantInterrupted(t)
		fixture.wantSent(t)
		fixture.wantLogs(t)
	})

	t.Run("should interrupt poll after claim failure", func(t *testing.T) {
		fixture := newFixture(t)
		signal, notify := fixture.pollSignal()
		fixture.failClaimWithSignal(notify)
		relay := fixture.newRelay(t)

		fixture.start(t, relay.Run)
		fixture.interruptAfter(t, signal)

		fixture.wantInterrupted(t)
		fixture.wantSent(t)
		fixture.wantLogs(t, operationWarning(row{}, leaseFailure))
	})
}

func TestShouldStopDuringClaim(t *testing.T) {
	t.Run("should leave mail unchanged when claim starts", func(t *testing.T) {
		fixture := newFixture(t)
		messageRow := fixture.link(t)
		relay := fixture.relayUntil(t, mocks.ClaimEnter, 1)

		fixture.start(t, relay.Run)

		fixture.wantStopped(t)
		fixture.wantUnchanged(t, messageRow)
	})

	t.Run("should skip delivery when claim returns", func(t *testing.T) {
		fixture := newFixture(t)
		messageRow := fixture.link(t)
		relay := fixture.relayUntil(t, mocks.ClaimExit, 1)

		fixture.start(t, relay.Run)

		fixture.wantStopped(t)
		fixture.wantClaimed(t, messageRow)
	})
}

func TestShouldDrainDueMail(t *testing.T) {
	t.Run("should publish with current key", func(t *testing.T) {
		fixture := newFixture(t)
		verification, notice, barrier := fixture.dueMail(t)
		relay := fixture.newRelay(t)

		fixture.start(t, relay.Run)
		await(t, barrier.ready, fixture.done)

		fixture.wantVerificationHeld(t, verification)

		close(barrier.release)

		fixture.wantDrained(t, verification, notice)
	})

	t.Run("should publish with previous key after rotation", func(t *testing.T) {
		fixture := newFixture(t)
		verification, notice, barrier := fixture.dueMail(t)
		fixture.config.TokenSealKeys = append([][]byte{sealKey(t)}, fixture.config.TokenSealKeys...)
		relay := fixture.newRelay(t)

		fixture.start(t, relay.Run)
		await(t, barrier.ready, fixture.done)

		fixture.wantVerificationHeld(t, verification)

		close(barrier.release)

		fixture.wantDrained(t, verification, notice)
	})
}

func TestShouldDiscardExpiredMail(t *testing.T) {
	t.Run("should discard mail that expires during the claim", func(t *testing.T) {
		fixture := newFixture(t)
		messageRow := fixture.link(t)
		fixture.store.Base = mocks.AtExpiry{Store: fixture.store.Base, Remaining: time.Millisecond}
		relay := fixture.relayUntil(t, mocks.ClaimEnter, 2)

		fixture.start(t, relay.Run)

		fixture.wantStopped(t)
		fixture.wantDiscarded(t, messageRow)
	})
	for _, kind := range []string{outbox.KindEmailVerification, outbox.KindSignupAttempt} {
		for _, age := range []time.Duration{0, time.Microsecond} {
			t.Run(fmt.Sprintf("should delete %s without sending %s after expiry", kind, age), func(t *testing.T) {
				fixture := newFixture(t)
				messageRow := fixture.expiredMail(t, kind, age)
				relay := fixture.relayUntil(t, mocks.ClaimEnter, 2)

				fixture.start(t, relay.Run)

				fixture.wantStopped(t)
				fixture.wantDiscarded(t, messageRow)
			})
		}
	}
}

func TestShouldWarnWhenExpiredDeleteFails(t *testing.T) {
	fixture := newFixture(t)
	messageRow := expiredLink(t, fixture)
	fixture.store.FaultPhase = mocks.DeleteEnter
	relay := fixture.relayUntil(t, mocks.ClaimEnter, 2)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantSent(t)
	fixture.wantHeld(t, messageRow)
	fixture.wantLogs(t, operationWarning(messageRow, "expired message not deleted"))
}

func TestShouldStopDuringExpiredDelete(t *testing.T) {
	fixture := newFixture(t)
	messageRow := expiredLink(t, fixture)
	relay := fixture.relayUntil(t, mocks.DeleteEnter, 1)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantSent(t)
	fixture.wantHeld(t, messageRow)
	fixture.wantLogs(t)
}

func TestShouldRetryAfterTimeout(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	fixture.config.PublishTimeout = shortSend
	fixture.publisher.OnPublish = failOnTimeout
	relay := fixture.relayUntil(t, mocks.RetryExit, 1)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantRetry(t, messageRow, time.Second)
	fixture.wantLogs(t, warning(messageRow, timedOut))
}

func TestShouldAcceptLateSuccess(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	fixture.config.PublishTimeout = shortSend
	fixture.publisher.OnPublish = func(ctx context.Context) error { <-ctx.Done(); return nil }
	relay := fixture.relayUntil(t, mocks.ClaimEnter, 2)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantAccepted(t, messageRow)
}

func TestShouldFinishAcceptedMailOnShutdown(t *testing.T) {
	for _, phase := range []string{"deletion", "publication"} {

		t.Run("should delete accepted mail on shutdown during "+phase, func(t *testing.T) {
			fixture := newFixture(t)
			messageRow := fixture.link(t)
			fixture.shutdownDuring(phase)
			relay := fixture.newRelay(t)

			fixture.start(t, relay.Run)

			fixture.wantCleanup(t)
			fixture.wantAccepted(t, messageRow)
		})

		t.Run("should warn and retain accepted mail on shutdown during "+phase, func(t *testing.T) {
			fixture := newFixture(t)
			messageRow := fixture.link(t)
			fixture.shutdownDuring(phase)
			fixture.store.FaultPhase = mocks.DeleteEnter
			relay := fixture.newRelay(t)

			fixture.start(t, relay.Run)

			fixture.wantCleanup(t)
			fixture.wantDeleteFailure(t, messageRow)
		})
	}
}

func TestShouldRepeatAfterDeleteFailure(t *testing.T) {
	original := newFixture(t)
	messageRow := original.link(t)
	t.Run("should retain accepted mail until the lease expires", func(t *testing.T) {
		original.store.FaultPhase = mocks.DeleteEnter
		original.config.PollInterval = storeLimit
		relay := original.relayUntil(t, mocks.ClaimExit, 2)

		original.start(t, relay.Run)

		original.wantStopped(t)
		if event := original.event(t, mocks.ClaimExit, 1); event.Found || event.Err != nil {
			t.Fatal("expected empty claim")
		}
		original.wantDeleteFailure(t, messageRow)
	})

	t.Run("should publish retained mail when due again", func(t *testing.T) {
		fixture := newFixture(t)
		retained := fixture.seedRetained(t, original.config.TokenSealKeys, messageRow)
		relay := fixture.relayUntil(t, mocks.ClaimEnter, 2)

		fixture.start(t, relay.Run)

		fixture.wantStopped(t)
		fixture.wantAccepted(t, retained)
	})
}

func TestShouldStopAfterCanceledSend(t *testing.T) {
	t.Run("should skip retry on cancellation", func(t *testing.T) {
		fixture := newFixture(t)
		messageRow := fixture.link(t)
		fixture.publisher.OnPublish = fixture.cancelSend
		relay := fixture.newRelay(t)

		fixture.start(t, relay.Run)

		fixture.wantStopped(t)
		fixture.wantCanceledSend(t, messageRow)
	})

	t.Run("should skip retry at parent deadline", func(t *testing.T) {
		fixture := newFixture(t)
		messageRow := fixture.link(t)
		fixture.deadline(t)
		relay := fixture.newRelay(t)

		fixture.start(t, relay.Run)

		fixture.wantResult(t, handshake, context.DeadlineExceeded)
		fixture.wantCanceledSend(t, messageRow)
	})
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
			fixture := newFixture(t)
			messageRow, barrier, input := fixture.halfRetry(t, tc.count)
			relay := fixture.newRelay(t)

			fixture.start(t, relay.Run)
			fixture.releaseFailure(t, barrier)

			fixture.wantStopped(t)
			fixture.wantHalfRetry(t, messageRow, *input, tc.delay)
		})
	}
}

func TestShouldCapLongRetries(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.longRetry(t)
	relay := fixture.relayUntil(t, mocks.RetryExit, 1)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantRetry(t, messageRow, math.MaxInt64)
	fixture.wantLogs(t, warning(messageRow, unavailable))
}

func TestShouldClampJitter(t *testing.T) {
	for _, tc := range []struct{ jitter, want time.Duration }{{-time.Millisecond, 0}, {time.Second + time.Millisecond, time.Second}} {
		t.Run(fmt.Sprintf("should clamp %s jitter to %s", tc.jitter, tc.want), func(t *testing.T) {
			fixture := newFixture(t)
			messageRow := fixture.link(t)
			fixture.publisher.OnPublish = reject
			fixture.config.Jitter = func(time.Duration) time.Duration { return tc.jitter }
			relay := fixture.relayUntil(t, mocks.RetryExit, 1)

			fixture.start(t, relay.Run)

			fixture.wantStopped(t)
			fixture.wantRetry(t, messageRow, tc.want)
			fixture.wantLogs(t, warning(messageRow, unavailable))
		})
	}
}

func TestShouldReclaimAtExpiry(t *testing.T) {
	fixture := newFixture(t)
	messageRow := shortLink(t, fixture)
	relay := fixture.relayUntil(t, mocks.ClaimEnter, 3)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantExpiryRetry(t, messageRow)
}

func TestShouldKeepLeaseWhenRescheduleFails(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	fixture.publisher.OnPublish = reject
	fixture.store.FaultPhase = mocks.RetryEnter
	relay := fixture.relayUntil(t, mocks.ClaimEnter, 2)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantSent(t, messageRow)
	fixture.wantHeld(t, messageRow)
	fixture.wantLogs(t, warning(messageRow, unavailable), warning(messageRow, "reschedule failed"))
}

func TestShouldStopDuringReschedule(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	fixture.publisher.OnPublish = reject
	relay := fixture.relayUntil(t, mocks.RetryEnter, 1)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantSent(t, messageRow)
	fixture.wantHeld(t, messageRow)
	fixture.wantLogs(t, warning(messageRow, unavailable))
}

func TestShouldClassifyRejectionBeforeTimeout(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	fixture.config.PublishTimeout = shortSend
	fixture.config.PauseAfter = 1
	fixture.publisher.OnPublish = func(ctx context.Context) error { <-ctx.Done(); return rejection() }
	relay := fixture.relayUntil(t, mocks.ClaimEnter, 2)

	fixture.start(t, relay.Run)

	fixture.wantStopped(t)
	fixture.wantRetry(t, messageRow, time.Second)
	fixture.wantLogs(t, warning(messageRow, rejected))
}

func TestShouldInterruptPause(t *testing.T) {
	fixture := newFixture(t)
	messageRow := fixture.link(t)
	retried, jittered := fixture.pauseSignals()
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)
	fixture.interruptAfter(t, retried, jittered)

	fixture.wantInterrupted(t)
	fixture.wantRetry(t, messageRow, storeLimit)
	fixture.wantLogs(t, warning(messageRow, unavailable), pauseLine(1))
}
