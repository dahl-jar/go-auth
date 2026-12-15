package outboxtests

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

const (
	panicked       = "publisher panicked"
	rejected       = "message rejected"
	unreadable     = "token unreadable"
	pauseThreshold = 3
	pauseStart     = 10 * time.Millisecond
	pauseCap       = 25 * time.Millisecond
)

type deliveryBatch struct {
	messages, failed []row
	logs             []line
	inputs, expected []time.Duration
	waits            []time.Duration
	claimIndexes     []int
	initial          time.Duration
}

func (batch *deliveryBatch) jitter(duration time.Duration) time.Duration {
	batch.inputs = append(batch.inputs, duration)
	return duration
}

func (fixture *relayFixture) wantBatch(t *testing.T, batch *deliveryBatch) {
	t.Helper()
	fixture.wantStopped(t)
	fixture.wantSent(t, batch.messages...)
	fixture.wantLogs(t, batch.logs...)
	if !slices.Equal(batch.inputs, batch.expected) {
		t.Fatalf("jitter %v, want %v", batch.inputs, batch.expected)
	}
	wantRetries(t, fixture, batch.failed, batch.initial)
}

func (fixture *relayFixture) wantPauses(t *testing.T, batch *deliveryBatch) {
	t.Helper()
	fixture.wantBatch(t, batch)
	for i, wait := range batch.waits {
		event := fixture.event(t, mocks.RetryExit, i)
		if fixture.event(t, mocks.ClaimEnter, batch.claimIndexes[i]).At.Sub(event.At) < wait {
			t.Fatal("short pause")
		}
	}
}

func pauseLine(count int) line {
	return line{levelKey: failureLevel, textKey: "relay paused", "failures": float64(count)}
}

func (fixture *relayFixture) preparePauses(t *testing.T, threshold int, limit time.Duration, outcomes []error, waits []time.Duration) *deliveryBatch {
	t.Helper()
	batch := &deliveryBatch{initial: pauseStart}
	fixture.config.PauseAfter = threshold
	fixture.config.InitialRetry = pauseStart
	fixture.config.MaxRetry = limit
	var expected []time.Duration
	var messages []row
	var logs []line
	count := 0
	for i, outcome := range outcomes {
		messageRow := fixture.link(t)
		messages = append(messages, messageRow)
		if outcome == nil {
			count = 0
			logs = append(logs, noticeLine(messageRow, published))
			continue
		}
		count++
		batch.failed = append(batch.failed, messageRow)
		batch.waits = append(batch.waits, waits[i])
		batch.claimIndexes = append(batch.claimIndexes, i+1)
		logs = append(logs, warning(messageRow, unavailable))
		expected = append(expected, pauseStart)
		if waits[i] > 0 {
			logs = append(logs, pauseLine(count))
			expected = append(expected, waits[i])
		}
	}

	batch.messages, batch.logs, batch.expected = messages, logs, expected
	fixture.config.Jitter = batch.jitter
	fixture.publisher.OnPublish = func(context.Context) error { return outcomes[len(fixture.publisher.Calls)-1] }
	fixture.stopAfter(mocks.ClaimEnter, len(messages)+1)
	return batch
}

type messageFault struct {
	name, reason string
	alter        func(*testing.T, *row)
}

func messageFaults() []messageFault {
	return []messageFault{
		{name: "publisher panic", reason: panicked},
		{name: "wrapped rejection", reason: rejected},
		{name: "unknown key", reason: unreadable, alter: func(t *testing.T, messageRow *row) {
			t.Helper()
			sealer := testsetup.NewRandomTokenSealer(t)
			messageRow.SealedToken = sealer.Seal(mocks.Token, newMessage(*messageRow).TokenBinding())
		}},
	}
}

func (fixture *relayFixture) prepareFailures(t *testing.T, fault messageFault) *deliveryBatch {
	t.Helper()

	fixture.config.InitialRetry = shortSend
	fixture.config.MaxRetry = 4 * shortSend
	reasons := []string{unavailable, unavailable, fault.reason, unavailable}
	byID := make(map[int64]string)
	var failed, calls []row
	var logs []line
	var expected []time.Duration
	for i, reason := range reasons {
		messageRow := mocks.Verification(fixture.now, fixture.sealer)
		if reason == fault.reason && fault.alter != nil {
			fault.alter(t, &messageRow)
		}
		messageRow = fixture.seed(t, messageRow)
		failed = append(failed, messageRow)
		byID[messageRow.ID] = reason
		if reason != unreadable {
			calls = append(calls, messageRow)
		}
		logs = append(logs, warning(messageRow, reason))
		expected = append(expected, shortSend)
		if i+1 == len(reasons) {
			logs = append(logs, pauseLine(pauseThreshold))
			expected = append(expected, shortSend)
		}
	}
	notice := fixture.notice(t)
	fixture.publisher.OnPublish = func(context.Context) error {
		messageID := fixture.publisher.Calls[len(fixture.publisher.Calls)-1].ID
		switch byID[messageID] {
		case panicked:
			panic(mocks.PublisherPanic)
		case rejected:
			return rejection()
		case unavailable:
			return mocks.ErrFault
		default:
			return nil
		}
	}

	batch := &deliveryBatch{messages: append(calls, notice), failed: failed, logs: append(logs, noticeLine(notice, published)), initial: shortSend, expected: expected}
	fixture.config.Jitter = batch.jitter
	fixture.stopAfter(mocks.ClaimEnter, len(failed)+2)
	return batch
}

func wantRetries(t *testing.T, fixture *relayFixture, failed []row, initial time.Duration) {
	t.Helper()
	storedRows := fixture.wantRows(t, len(failed))
	retries := fixture.phase(mocks.RetryExit)
	if len(retries) != len(failed) {
		t.Fatalf("got %d retries, want %d", len(retries), len(failed))
	}
	for i, messageRow := range failed {
		event := retries[i]
		if event.ID != messageRow.ID || event.Attempt != 1 || event.Err != nil || event.Wait != initial {
			t.Fatalf("wrong retry for message %d", messageRow.ID)
		}
		messageRow.AttemptCount++
		wantRow(t, storedRows[i], messageRow, fixture.before.Add(initial), fixture.after.Add(initial))
	}
}

func rejection() error { return fmt.Errorf("private: %w", outbox.ErrMessageRejected) }
