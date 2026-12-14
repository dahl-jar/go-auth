package outboxtests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

const (
	guard        = 10 * time.Second
	handshake    = 3 * time.Second
	storeLimit   = 5 * time.Second
	defaultBase  = 40 * time.Second
	defaultLease = defaultBase + time.Second
	poll         = 40 * time.Millisecond
	shortSend    = 20 * time.Millisecond
	shortLife    = 2 * time.Second
	sendLimit    = 30 * time.Second
	retryCap     = 5 * time.Minute
)

const (
	unavailable    = "publisher unavailable"
	timedOut       = "publish timeout"
	cleanupFailure = "published message not deleted"
	leaseFailure   = "outbox claim failed"
	published      = "published message"
	expired        = "deleted expired message"
)

const (
	levelKey     = "level"
	textKey      = "msg"
	reasonKey    = "reason"
	messageIDKey = "message_id"
	kindKey      = "kind"
	attemptKey   = "attempt"
	successLevel = "INFO"
	failureLevel = "WARN"
)

type (
	row          = postgresstoretest.OutboxRow
	line         = map[string]any
	relayFixture struct {
		sealer        *opaquetoken.Sealer
		pool          *pgxpool.Pool
		store         *mocks.Store
		config        outbox.RelayConfig
		publisher     mocks.Publisher
		logs          bytes.Buffer
		now           time.Time
		events        []mocks.Event
		before, after time.Time
		parent        context.Context
		cancel        context.CancelFunc
		stopPhase     string
		stopCount     int
		done          chan struct{}
		result        error
	}
)

func sealKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, opaquetoken.SealKeyBytes)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func newSealer(t *testing.T, keys [][]byte) *opaquetoken.Sealer {
	t.Helper()
	sealer, err := opaquetoken.NewSealer(keys)
	if err != nil {
		t.Fatal(err)
	}
	return sealer
}

func newFixture(t *testing.T) *relayFixture {
	t.Helper()
	fixture := &relayFixture{pool: postgresstoretest.NewPool(t)}
	fixture.now = fixture.clock(t)
	fixture.before = fixture.now
	fixture.parent, fixture.cancel = context.WithTimeout(t.Context(), guard)
	t.Cleanup(fixture.cancel)
	fixture.done = make(chan struct{})
	fixture.store = &mocks.Store{Base: postgresstore.NewOutboxStore(fixture.pool), FaultError: mocks.ErrFault}
	keys := [][]byte{sealKey(t)}
	fixture.sealer = newSealer(t, keys)
	fixture.config = outbox.RelayConfig{TokenSealKeys: keys, Store: fixture.store, Publisher: &fixture.publisher, Jitter: func(duration time.Duration) time.Duration { return duration }, Logger: slog.New(slog.NewJSONHandler(&fixture.logs, nil))}
	return fixture
}

func (fixture *relayFixture) clock(t *testing.T) time.Time {
	t.Helper()
	return postgresstoretest.DatabaseNow(t, fixture.pool)
}

func (fixture *relayFixture) seed(t *testing.T, messageRow row) row {
	t.Helper()
	messageRow.ID = postgresstoretest.InsertOutboxRow(t, fixture.pool, messageRow)
	return messageRow
}

func (fixture *relayFixture) link(t *testing.T) row {
	t.Helper()
	return fixture.seed(t, mocks.Verification(fixture.now, fixture.sealer))
}

func (fixture *relayFixture) notice(t *testing.T) row {
	t.Helper()
	messageRow := mocks.Verification(fixture.now, fixture.sealer)
	messageRow.Kind = outbox.KindSignupAttempt
	messageRow.SealedToken = nil
	return fixture.seed(t, messageRow)
}

func (fixture *relayFixture) stopAfter(phase string, count int) {
	fixture.stopPhase, fixture.stopCount = phase, count
	fixture.store.Observe = stopAt(fixture.cancel, phase, count)
}

func (fixture *relayFixture) newRelay(t *testing.T) *outbox.Relay {
	t.Helper()
	relay, err := outbox.NewRelay(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	observe := fixture.store.Observe
	fixture.store.Observe = func(event mocks.Event) {
		fixture.events = append(fixture.events, event)
		if observe != nil {
			observe(event)
		}
	}
	return relay
}

func (fixture *relayFixture) start(t *testing.T, run func(context.Context) error) {
	t.Helper()
	go func() {
		defer close(fixture.done)
		fixture.result = run(fixture.parent)
	}()
	t.Cleanup(func() { fixture.cancel(); <-fixture.done })
}

func (fixture *relayFixture) wantStopped(t *testing.T) {
	t.Helper()
	fixture.wantResult(t, handshake, context.Canceled)
}

func (fixture *relayFixture) wantResult(t *testing.T, limit time.Duration, want error) {
	t.Helper()
	select {
	case <-fixture.done:
	case <-time.After(limit):
		t.Fatal("relay did not stop")
	}
	if !errors.Is(fixture.result, want) {
		t.Fatalf("relay returned %v, want %v", fixture.result, want)
	}
	fixture.after = fixture.clock(t)
	if fixture.stopPhase != "" && len(fixture.phase(fixture.stopPhase)) != fixture.stopCount {
		t.Fatalf("wrong number of %s events", fixture.stopPhase)
	}
	for _, event := range fixture.events {
		if !strings.HasSuffix(event.Phase, ".enter") {
			continue
		}
		if !event.HasDeadline || event.Deadline.Sub(event.At) > storeLimit || event.ContextError != nil || !event.At.Before(event.Deadline) {
			t.Fatalf("invalid context at %s", event.Phase)
		}
	}
}

func await(t *testing.T, signal, done <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-done:
		t.Fatal("relay stopped early")
	case <-time.After(handshake):
		t.Fatal("missing signal")
	}
}

func stopAt(cancel context.CancelFunc, phase string, count int) func(mocks.Event) {
	return func(event mocks.Event) {
		if event.Phase == phase {
			count--
			if count == 0 {
				cancel()
			}
		}
	}
}

func (fixture *relayFixture) phase(name string) []mocks.Event {
	var events []mocks.Event
	for _, event := range fixture.events {
		if event.Phase == name {
			events = append(events, event)
		}
	}
	return events
}

func (fixture *relayFixture) event(t *testing.T, name string, index int) mocks.Event {
	t.Helper()
	events := fixture.phase(name)
	if index >= len(events) {
		t.Fatalf("missing %s %d", name, index)
	}
	return events[index]
}

func noticeLine(messageRow row, text string) line {
	return line{levelKey: successLevel, textKey: text, messageIDKey: float64(messageRow.ID), kindKey: messageRow.Kind}
}

func warning(messageRow row, text string) line {
	entry := operationWarning(messageRow, "message delivery failed")
	entry[reasonKey] = text
	return entry
}

func operationWarning(messageRow row, text string) line {
	entry := line{levelKey: failureLevel, textKey: text}
	if messageRow.ID > 0 {
		entry[messageIDKey] = float64(messageRow.ID)
		entry[kindKey] = messageRow.Kind
		entry[attemptKey] = float64(messageRow.AttemptCount + 1)
	}
	return entry
}

func (fixture *relayFixture) wantLogs(t *testing.T, want ...line) {
	t.Helper()
	for _, sensitive := range []string{"private", mocks.Recipient, mocks.OtherRecipient, mocks.Token, mocks.ErrFault.Error()} {
		if strings.Contains(fixture.logs.String(), sensitive) {
			t.Fatal("unsafe log")
		}
	}
	decoder := json.NewDecoder(&fixture.logs)
	for i, expected := range want {
		var got line
		if err := decoder.Decode(&got); err != nil {
			t.Fatalf("missing log %d: %v", i, err)
		}
		delete(got, "time")
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("log %d: %v, want %v", i, got, expected)
		}
	}
	if decoder.More() {
		t.Fatal("extra log")
	}
}

func newMessage(messageRow row) outbox.Message {
	payload := outbox.Message{ID: messageRow.ID, Kind: messageRow.Kind, Recipient: messageRow.Recipient, ExpiresAt: messageRow.ExpiresAt}
	if messageRow.Kind == outbox.KindEmailVerification {
		payload.Token = mocks.Token
	}
	return payload
}

func (fixture *relayFixture) wantSent(t *testing.T, want ...row) {
	t.Helper()
	if len(fixture.publisher.Calls) != len(want) {
		t.Fatalf("got %d sends, want %d", len(fixture.publisher.Calls), len(want))
	}
	for i, messageRow := range want {
		got := fixture.publisher.Calls[i]
		if !got.ExpiresAt.Equal(messageRow.ExpiresAt) || got.ExpiresAt.Location() != time.UTC {
			t.Fatal("wrong expiry")
		}
		got.ExpiresAt = messageRow.ExpiresAt
		if got != newMessage(messageRow) {
			t.Fatal("wrong published payload")
		}
	}
}

func (fixture *relayFixture) wantRows(t *testing.T, count int) []row {
	t.Helper()
	stored := postgresstoretest.ReadOutboxRows(t, fixture.pool)
	if len(stored) != count {
		t.Fatalf("got %d rows, want %d", len(stored), count)
	}
	return stored
}

func wantSeal(t *testing.T, got, want row) {
	t.Helper()
	if (got.SealedToken == nil) != (want.SealedToken == nil) {
		t.Fatal("wrong token presence")
	}
	if !bytes.Equal(got.SealedToken, want.SealedToken) {
		t.Fatal("stored ciphertext changed")
	}
}

func wantRow(t *testing.T, got, want row, lower, upper time.Time) {
	t.Helper()
	if got.NextAttemptAt.Before(lower) || got.NextAttemptAt.After(upper) {
		t.Fatalf("due %v outside %v to %v", got.NextAttemptAt, lower, upper)
	}
	wantSeal(t, got, want)
	if got.ID != want.ID || got.Kind != want.Kind || got.Recipient != want.Recipient || !got.CreatedAt.Equal(want.CreatedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) || got.AttemptCount != want.AttemptCount {
		t.Fatal("wrong stored message")
	}
}

func (fixture *relayFixture) wantHeld(t *testing.T, messageRow row) {
	t.Helper()
	messageRow.AttemptCount++
	wantRow(t, fixture.wantRows(t, 1)[0], messageRow, fixture.before.Add(defaultLease), fixture.after.Add(defaultLease))
}

func (fixture *relayFixture) wantRetry(t *testing.T, messageRow row, wait time.Duration) {
	t.Helper()
	fixture.wantSent(t, messageRow)
	event := fixture.event(t, mocks.RetryExit, 0)
	messageRow.AttemptCount++
	if event.Err != nil || event.ID != messageRow.ID || event.Attempt != messageRow.AttemptCount || event.Wait != wait {
		t.Fatalf("wrong retry: %v, %v", event.Wait, event.Err)
	}
	lower, upper := fixture.before.Add(wait), fixture.after.Add(wait)
	if messageRow.ExpiresAt.Before(lower) {
		lower = messageRow.ExpiresAt
	}
	if messageRow.ExpiresAt.Before(upper) {
		upper = messageRow.ExpiresAt
	}
	if wait == time.Duration(1<<63-1) {
		lower = lower.Add(-time.Microsecond)
		upper = upper.Add(time.Microsecond)
	}
	wantRow(t, fixture.wantRows(t, 1)[0], messageRow, lower, upper)
}
func reject(context.Context) error { return mocks.ErrFault }
func (fixture *relayFixture) wantAccepted(t *testing.T, messageRow row, prior ...line) {
	t.Helper()
	fixture.wantSent(t, messageRow)
	fixture.wantRows(t, 0)
	fixture.wantLogs(t, append(prior, noticeLine(messageRow, published))...)
}
