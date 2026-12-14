package postgresstoretests

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"math"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const (
	leaseDuration   = time.Minute
	retryDelay      = 10 * time.Second
	retryCap        = 35 * time.Second
	messageLifetime = time.Hour

	claimPath = "../queries/outbox/claim_due_message.sql"
)

type (
	mailRow     = postgresstoretest.OutboxRow
	claimResult struct {
		claim outbox.Claim
		found bool
		err   error
	}
	outboxFixture struct {
		pool  *pgxpool.Pool
		store *postgresstore.OutboxStore
		ctx   context.Context
		now   time.Time
	}
)

func newMailbox(t *testing.T) outboxFixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), mocks.TestTimeout)
	t.Cleanup(cancel)
	return outboxFixture{pool, postgresstore.NewOutboxStore(pool), ctx, postgresstoretest.DatabaseNow(t, pool)}
}

func verificationRow(now time.Time) postgresstoretest.OutboxRow {
	return mailRow{
		Kind:          outbox.KindEmailVerification,
		Recipient:     mocks.RegistrationEmail,
		SealedToken:   append([]byte{0}, rand.Text()...),
		ExpiresAt:     now.Add(messageLifetime),
		NextAttemptAt: now.Add(-time.Second),
		CreatedAt:     now.Add(-leaseDuration),
	}
}

func (fixture outboxFixture) seed(t *testing.T, row mailRow) mailRow {
	t.Helper()
	row.ID = postgresstoretest.InsertOutboxRow(t, fixture.pool, row)
	return row
}

func (fixture outboxFixture) requireSeededNotice(t *testing.T, row mailRow) mailRow {
	t.Helper()
	selected := fixture.seed(t, row)
	fixture.wantRows(t, selected)
	return selected
}

func (fixture outboxFixture) leased(t *testing.T) mailRow {
	t.Helper()
	row := verificationRow(fixture.now)
	row.AttemptCount = 1
	row.NextAttemptAt = fixture.now.Add(leaseDuration)
	return fixture.seed(t, row)
}

func (fixture outboxFixture) wantRows(t *testing.T, want ...mailRow) {
	t.Helper()
	rows := postgresstoretest.ReadOutboxRows(t, fixture.pool)
	if len(rows) != len(want) {
		t.Fatalf("got %d rows, want %d", len(rows), len(want))
	}
	for i, row := range rows {
		expected := want[i]
		if row.ID != expected.ID || row.Kind != expected.Kind || row.Recipient != expected.Recipient || !sameSeal(row.SealedToken, expected.SealedToken) || row.AttemptCount != expected.AttemptCount || !sameTimes(row, expected) {
			t.Fatalf("unexpected row at %d", i)
		}
	}
}

func sameSeal(actual, expected []byte) bool {
	return (actual == nil) == (expected == nil) && bytes.Equal(actual, expected)
}

func sameTimes(row, expected mailRow) bool {
	return utc(row.ExpiresAt, expected.ExpiresAt) && utc(row.CreatedAt, expected.CreatedAt) && utc(row.NextAttemptAt, expected.NextAttemptAt)
}

func utc(actual, expected time.Time) bool {
	return actual.Location() == time.UTC && actual.Equal(expected)
}

func hold() outbox.Hold {
	return outbox.Hold{Base: leaseDuration, InitialRetry: retryDelay, MaxRetry: retryCap}
}

func (fixture outboxFixture) claimDue(ctx context.Context) claimResult {
	claim, found, err := fixture.store.ClaimDue(ctx, hold())
	return claimResult{claim, found, err}
}

func zeroClaim(claim outbox.Claim) bool {
	return claim.Message == (outbox.Message{}) && claim.Attempt == 0 && claim.Remaining == 0 && claim.SealedToken == nil
}

func wantEmptyClaim(t *testing.T, row claimResult, want error) {
	t.Helper()
	if row.found || !zeroClaim(row.claim) || !errors.Is(row.err, want) {
		t.Fatal("expected empty claim", row.err)
	}
}

func wantMessage(t *testing.T, result claimResult, row mailRow) {
	t.Helper()
	message := result.claim.Message
	if !sameSeal(result.claim.SealedToken, row.SealedToken) {
		t.Fatal("wrong sealed token")
	}
	if !result.found || message.ID != row.ID || message.Kind != row.Kind || message.Recipient != row.Recipient || message.Token != "" || !utc(message.ExpiresAt, row.ExpiresAt) {
		t.Fatal("wrong claimed message")
	}
}

func claimTime(t *testing.T, claim outbox.Claim, before, after time.Time) time.Time {
	t.Helper()
	instant := claim.Message.ExpiresAt.Add(-claim.Remaining)
	if instant.Before(before) || instant.After(after) || claim.Message.ExpiresAt.After(after) && claim.Remaining <= 0 || claim.Message.ExpiresAt.Before(before) && claim.Remaining >= 0 {
		t.Fatal("incorrect remaining lifetime")
	}

	return instant
}

func wantClaim(t *testing.T, result claimResult, row mailRow, before, after time.Time) mailRow {
	t.Helper()
	check(t, result.err)
	claim := result.claim
	wantMessage(t, result, row)
	instant := claimTime(t, claim, before, after)
	if row.AttemptCount < math.MaxInt64 {
		row.AttemptCount++
	}
	if claim.Attempt != row.AttemptCount {
		t.Fatal("wrong attempt")
	}
	delay := retryCap
	switch claim.Attempt {
	case 1:
		delay = retryDelay
	case 2:
		delay = 2 * retryDelay
	}
	row.NextAttemptAt = instant.Add(leaseDuration + delay)
	return row
}

func (fixture outboxFixture) clock(t *testing.T) time.Time {
	t.Helper()
	return postgresstoretest.DatabaseNow(t, fixture.pool)
}

func rollback(t *testing.T, ctx context.Context, transaction pgx.Tx) {
	t.Helper()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), mocks.TestTimeout)
	defer cancel()
	if err := transaction.Rollback(cleanup); !errors.Is(err, pgx.ErrTxClosed) {
		check(t, err)
	}
}

func (fixture outboxFixture) requireWorkerPool(t *testing.T) {
	t.Helper()
	if fixture.pool.Config().MaxConns != mocks.Contenders {
		t.Fatal("wrong pool size")
	}
}

func (fixture outboxFixture) claimConcurrently(t *testing.T, claim func(context.Context) claimResult) ([]claimResult, time.Time, time.Time) {
	t.Helper()
	ctx, cancel := context.WithTimeout(fixture.ctx, mocks.TestTimeout)
	var workers sync.WaitGroup
	t.Cleanup(func() { cancel(); workers.Wait() })
	ready := make(chan struct{}, mocks.Contenders)
	start := make(chan struct{})
	results := make(chan claimResult, mocks.Contenders)
	for range mocks.Contenders {
		workers.Go(func() {
			ready <- struct{}{}
			select {
			case <-start:
			case <-ctx.Done():
			}
			results <- claim(ctx)
		})
	}
	for range mocks.Contenders {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	before := fixture.clock(t)
	close(start)
	var batch []claimResult
	for range mocks.Contenders {
		select {
		case result := <-results:
			batch = append(batch, result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	workers.Wait()
	after := fixture.clock(t)
	return batch, before, after
}

func wantBatch(t *testing.T, batch []claimResult, rows []mailRow, before, after time.Time) {
	t.Helper()
	pending := map[int64]int{}
	for i, row := range rows {
		pending[row.ID] = i
	}
	for _, result := range batch {
		if !result.found {
			wantEmptyClaim(t, result, nil)
			continue
		}
		messageID := result.claim.Message.ID
		i, ok := pending[messageID]
		if !ok {
			t.Fatal("duplicate or unknown claim")
		}
		delete(pending, messageID)
		rows[i] = wantClaim(t, result, rows[i], before, after)
	}
	if len(pending) != 0 {
		t.Fatal("missing claim")
	}
}

func canceled(ctx context.Context) context.Context {
	child, cancel := context.WithCancel(ctx)
	cancel()
	return child
}

func (fixture outboxFixture) wantClaimedRow(t *testing.T, result claimResult, row mailRow, before time.Time) mailRow {
	t.Helper()
	return wantClaim(t, result, row, before, fixture.clock(t))
}

func (fixture outboxFixture) seedOlder(t *testing.T) mailRow {
	t.Helper()
	row := verificationRow(fixture.now)
	row.NextAttemptAt = fixture.now.Add(-retryDelay)
	return fixture.seed(t, row)
}

func (fixture outboxFixture) lockRow(t *testing.T, selected mailRow) pgx.Tx {
	t.Helper()
	transaction, err := fixture.pool.Begin(fixture.ctx)
	check(t, err)
	t.Cleanup(func() { rollback(t, fixture.ctx, transaction) })
	var messageID int64
	err = transaction.QueryRow(fixture.ctx, mocks.LockOutboxRow, selected.ID).Scan(&messageID)
	check(t, err)
	if messageID != selected.ID {
		t.Fatal("wrong locked row")
	}
	return transaction
}

func (fixture outboxFixture) wantRetry(t *testing.T, selected, other mailRow, before time.Time, delay time.Duration) mailRow {
	t.Helper()
	after := fixture.clock(t)
	rows := postgresstoretest.ReadOutboxRows(t, fixture.pool)
	if len(rows) != mocks.Contenders {
		t.Fatal("wrong count")
	}
	selected.NextAttemptAt = rows[0].NextAttemptAt
	if selected.NextAttemptAt.Before(before.Add(delay)) || selected.NextAttemptAt.After(after.Add(delay)) {
		t.Fatal("wrong retry time")
	}
	fixture.wantRows(t, selected, other)
	return selected
}

func wantUninitialized(t *testing.T, failure error) {
	t.Helper()
	if failure == nil || failure.Error() != "postgresstore: uninitialized store" {
		t.Fatal("wrong initialization error", failure)
	}
}

func (fixture outboxFixture) boundary(t *testing.T) (mailRow, string, pgx.Tx, time.Time) {
	t.Helper()
	row := verificationRow(fixture.now)
	row.NextAttemptAt = fixture.now
	selected := fixture.seed(t, row)
	claimQuery, err := os.ReadFile(claimPath)
	check(t, err)
	transaction, err := fixture.pool.Begin(fixture.ctx)
	check(t, err)
	t.Cleanup(func() { rollback(t, fixture.ctx, transaction) })
	var instant time.Time
	err = transaction.QueryRow(fixture.ctx, mocks.SetOutboxBoundary, selected.ID).Scan(&instant)
	check(t, err)
	return selected, string(claimQuery), transaction, instant
}

func (fixture outboxFixture) wantBoundary(t *testing.T, transaction pgx.Tx, claimedRow, selected mailRow, instant time.Time, remainingMicroseconds int64) {
	t.Helper()
	if claimedRow.ID != selected.ID || claimedRow.Kind != selected.Kind || claimedRow.Recipient != selected.Recipient || !sameSeal(claimedRow.SealedToken, selected.SealedToken) || !claimedRow.ExpiresAt.Equal(instant) || claimedRow.AttemptCount != 1 || remainingMicroseconds != 0 {
		t.Fatal("wrong boundary claim")
	}
	err := transaction.Commit(fixture.ctx)
	check(t, err)
	selected.ExpiresAt = instant
	selected.AttemptCount = 1
	selected.NextAttemptAt = instant.Add(leaseDuration + retryDelay)
	fixture.wantRows(t, selected)
}
