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
	idKey        = "message_id"
	kindKey      = "kind"
	attemptKey   = "attempt"
	successLevel = "INFO"
	failureLevel = "WARN"
)

var errFault = errors.New("private failure user@example.com userToken")

type (
	row     = postgresstoretest.OutboxRow
	line    = map[string]any
	fixture struct {
		sealer        *opaquetoken.Sealer
		pool          *pgxpool.Pool
		store         *mocks.Store
		config        outbox.RelayConfig
		publisher     mocks.Publisher
		logs          bytes.Buffer
		now           time.Time
		events        []mocks.Event
		before, after time.Time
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

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{pool: postgresstoretest.NewPool(t)}
	f.now = f.clock(t)
	f.store = &mocks.Store{Base: postgresstore.NewOutboxStore(f.pool), FaultErr: errFault}
	keys := [][]byte{sealKey(t)}
	f.sealer = newSealer(t, keys)
	f.config = outbox.RelayConfig{TokenSealKeys: keys, Store: f.store, Publisher: &f.publisher, Jitter: func(d time.Duration) time.Duration { return d }, Logger: slog.New(slog.NewJSONHandler(&f.logs, nil))}
	return f
}

func (f *fixture) clock(t *testing.T) time.Time {
	t.Helper()
	return postgresstoretest.DatabaseNow(t, f.pool)
}

func (f *fixture) seed(t *testing.T, r row) row {
	t.Helper()
	r.ID = postgresstoretest.InsertOutboxRow(t, f.pool, r)
	return r
}

func (f *fixture) link(t *testing.T) row {
	t.Helper()
	return f.seed(t, mocks.Verification(f.now, f.sealer))
}

func (f *fixture) notice(t *testing.T) row {
	t.Helper()
	r := mocks.Verification(f.now, f.sealer)
	r.Kind = outbox.KindSignupAttempt
	r.SealedToken = nil
	return f.seed(t, r)
}

func (f *fixture) start(t *testing.T, parent context.Context) (<-chan struct{}, *error) {
	t.Helper()
	relay, err := outbox.NewRelay(f.config)
	if err != nil {
		t.Fatal(err)
	}
	observe := f.store.Observe
	f.store.Observe = func(e mocks.Event) {
		f.events = append(f.events, e)
		if observe != nil {
			observe(e)
		}
	}
	f.before = f.now
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	var result error
	go func() { defer close(done); result = relay.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return done, &result
}

func (f *fixture) join(t *testing.T, done <-chan struct{}, result *error, limit time.Duration, want error) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatal("relay did not stop")
	}
	if !errors.Is(*result, want) {
		t.Fatalf("relay returned %v, want %v", *result, want)
	}
	f.after = f.clock(t)
	for _, e := range f.events {
		if !strings.HasSuffix(e.Phase, ".enter") {
			continue
		}
		if !e.HasDeadline || e.Deadline.Sub(e.At) > storeLimit || e.CtxErr != nil || !e.At.Before(e.Deadline) {
			t.Fatalf("invalid context at %s", e.Phase)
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

func stopAt(cancel context.CancelFunc, phase string, n int) func(mocks.Event) {
	return func(e mocks.Event) {
		if e.Phase == phase {
			n--
			if n == 0 {
				cancel()
			}
		}
	}
}

func (f *fixture) run(t *testing.T, phase string, n int) {
	t.Helper()
	parent, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	f.store.Observe = stopAt(cancel, phase, n)
	done, result := f.start(t, parent)
	f.join(t, done, result, handshake, context.Canceled)
	if len(f.phase(phase)) != n {
		t.Fatalf("wrong number of %s events", phase)
	}
}

func (f *fixture) phase(name string) []mocks.Event {
	var events []mocks.Event
	for _, e := range f.events {
		if e.Phase == name {
			events = append(events, e)
		}
	}
	return events
}

func (f *fixture) event(t *testing.T, name string, index int) mocks.Event {
	t.Helper()
	events := f.phase(name)
	if index >= len(events) {
		t.Fatalf("missing %s %d", name, index)
	}
	return events[index]
}

func noticeLine(r row, text string) line {
	return line{levelKey: successLevel, textKey: text, idKey: float64(r.ID), kindKey: r.Kind}
}

func warning(r row, text string) line {
	l := operationWarning(r, "message delivery failed")
	l[reasonKey] = text
	return l
}

func operationWarning(r row, text string) line {
	l := line{levelKey: failureLevel, textKey: text}
	if r.ID > 0 {
		l[idKey] = float64(r.ID)
		l[kindKey] = r.Kind
		l[attemptKey] = float64(r.AttemptCount + 1)
	}
	return l
}

func (f *fixture) logged(t *testing.T, want ...line) {
	t.Helper()
	for _, s := range []string{"private", mocks.Recipient, otherRecipient, mocks.Token, errFault.Error()} {
		if strings.Contains(f.logs.String(), s) {
			t.Fatal("unsafe log")
		}
	}
	decoder := json.NewDecoder(&f.logs)
	for i, w := range want {
		var got line
		if err := decoder.Decode(&got); err != nil {
			t.Fatalf("missing log %d: %v", i, err)
		}
		delete(got, "time")
		if !reflect.DeepEqual(got, w) {
			t.Fatalf("log %d: %v, want %v", i, got, w)
		}
	}
	if decoder.More() {
		t.Fatal("extra log")
	}
}

func message(r row) outbox.Message {
	m := outbox.Message{ID: r.ID, Kind: r.Kind, Recipient: r.Recipient, ExpiresAt: r.ExpiresAt}
	if r.Kind == outbox.KindEmailVerification {
		m.Token = mocks.Token
	}
	return m
}

func (f *fixture) sent(t *testing.T, want ...row) {
	t.Helper()
	if len(f.publisher.Calls) != len(want) {
		t.Fatalf("got %d sends, want %d", len(f.publisher.Calls), len(want))
	}
	for i, r := range want {
		got := f.publisher.Calls[i]
		if !got.ExpiresAt.Equal(r.ExpiresAt) || got.ExpiresAt.Location() != time.UTC {
			t.Fatal("wrong expiry")
		}
		got.ExpiresAt = r.ExpiresAt
		if got != message(r) {
			t.Fatal("wrong published payload")
		}
	}
}

func (f *fixture) rows(t *testing.T, n int) []row {
	t.Helper()
	rows := postgresstoretest.ReadOutboxRows(t, f.pool)
	if len(rows) != n {
		t.Fatalf("got %d rows, want %d", len(rows), n)
	}
	return rows
}

func checkSeal(t *testing.T, got, want row) {
	t.Helper()
	if (got.SealedToken == nil) != (want.SealedToken == nil) {
		t.Fatal("wrong token presence")
	}
	if !bytes.Equal(got.SealedToken, want.SealedToken) {
		t.Fatal("stored ciphertext changed")
	}
}

func verifyRow(t *testing.T, got, want row, lower, upper time.Time) {
	t.Helper()
	if got.NextAttemptAt.Before(lower) || got.NextAttemptAt.After(upper) {
		t.Fatalf("due %v outside %v to %v", got.NextAttemptAt, lower, upper)
	}
	checkSeal(t, got, want)
	if got.ID != want.ID || got.Kind != want.Kind || got.Recipient != want.Recipient || !got.CreatedAt.Equal(want.CreatedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) || got.AttemptCount != want.AttemptCount {
		t.Fatal("wrong stored message")
	}
}

func (f *fixture) held(t *testing.T, r row) {
	t.Helper()
	r.AttemptCount++
	verifyRow(t, f.rows(t, 1)[0], r, f.before.Add(defaultLease), f.after.Add(defaultLease))
}

func (f *fixture) retry(t *testing.T, r row, wait time.Duration) {
	t.Helper()
	f.sent(t, r)
	e := f.event(t, mocks.RetryExit, 0)
	r.AttemptCount++
	if e.Err != nil || e.ID != r.ID || e.Attempt != r.AttemptCount || e.Wait != wait {
		t.Fatalf("wrong retry: %v, %v", e.Wait, e.Err)
	}
	lower, upper := f.before.Add(wait), f.after.Add(wait)
	if r.ExpiresAt.Before(lower) {
		lower = r.ExpiresAt
	}
	if r.ExpiresAt.Before(upper) {
		upper = r.ExpiresAt
	}
	if wait == time.Duration(1<<63-1) {
		lower = lower.Add(-time.Microsecond)
		upper = upper.Add(time.Microsecond)
	}
	verifyRow(t, f.rows(t, 1)[0], r, lower, upper)
}
func reject(context.Context) error { return errFault }
func (f *fixture) accepted(t *testing.T, r row, prior ...line) {
	t.Helper()
	f.sent(t, r)
	f.rows(t, 0)
	f.logged(t, append(prior, noticeLine(r, published))...)
}
