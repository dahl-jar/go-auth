package postgresstoretests

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"math"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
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
		if !testrows.EqualOutboxRow(row, want[i]) {
			t.Fatalf("unexpected row at %d", i)
		}
	}
}

func sameSeal(actual, expected []byte) bool {
	return (actual == nil) == (expected == nil) && bytes.Equal(actual, expected)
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

func (fixture outboxFixture) clock(t *testing.T) time.Time {
	t.Helper()
	return postgresstoretest.DatabaseNow(t, fixture.pool)
}

func rollback(t *testing.T, ctx context.Context, transaction pgx.Tx) {
	t.Helper()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), mocks.TestTimeout)
	defer cancel()
	if err := transaction.Rollback(cleanup); !errors.Is(err, pgx.ErrTxClosed) {
		testlogs.Must(t, err)
	}
}

func canceled(ctx context.Context) context.Context {
	child, cancel := context.WithCancel(ctx)
	cancel()
	return child
}

func (fixture outboxFixture) wantClaimedRow(t *testing.T, result claimResult, row mailRow, before time.Time) mailRow {
	t.Helper()
	testlogs.Must(t, result.err)
	claim := result.claim
	wantMessage(t, result, row)
	instant := claimTime(t, claim, before, fixture.clock(t))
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

func (fixture outboxFixture) seedOlder(t *testing.T) mailRow {
	t.Helper()
	row := verificationRow(fixture.now)
	row.NextAttemptAt = fixture.now.Add(-retryDelay)
	return fixture.seed(t, row)
}

func (fixture outboxFixture) lockRow(t *testing.T, selected mailRow) pgx.Tx {
	t.Helper()
	transaction, err := fixture.pool.Begin(fixture.ctx)
	testlogs.Must(t, err)
	t.Cleanup(func() { rollback(t, fixture.ctx, transaction) })
	var messageID int64
	err = transaction.QueryRow(fixture.ctx, mocks.LockOutboxRow, selected.ID).Scan(&messageID)
	testlogs.Must(t, err)
	if messageID != selected.ID {
		t.Fatal("wrong locked row")
	}
	return transaction
}

func (fixture outboxFixture) wantRetry(t *testing.T, selected, other mailRow, before time.Time) {
	t.Helper()
	after := fixture.clock(t)
	rows := postgresstoretest.ReadOutboxRows(t, fixture.pool)
	if len(rows) != mocks.Contenders {
		t.Fatal("wrong count")
	}
	selected.NextAttemptAt = rows[0].NextAttemptAt
	if selected.NextAttemptAt.Before(before.Add(retryDelay)) || selected.NextAttemptAt.After(after.Add(retryDelay)) {
		t.Fatal("wrong retry time")
	}
	fixture.wantRows(t, selected, other)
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
	testlogs.Must(t, err)
	transaction, err := fixture.pool.Begin(fixture.ctx)
	testlogs.Must(t, err)
	t.Cleanup(func() { rollback(t, fixture.ctx, transaction) })
	var instant time.Time
	err = transaction.QueryRow(fixture.ctx, mocks.SetOutboxBoundary, selected.ID).Scan(&instant)
	testlogs.Must(t, err)
	return selected, string(claimQuery), transaction, instant
}

func (fixture outboxFixture) wantBoundary(t *testing.T, transaction pgx.Tx, claimedRow, selected mailRow, instant time.Time, remainingMicroseconds int64) {
	t.Helper()
	if claimedRow.ID != selected.ID || claimedRow.Kind != selected.Kind || claimedRow.Recipient != selected.Recipient || !sameSeal(claimedRow.SealedToken, selected.SealedToken) || !claimedRow.ExpiresAt.Equal(instant) || claimedRow.AttemptCount != 1 || remainingMicroseconds != 0 {
		t.Fatal("wrong boundary claim")
	}
	err := transaction.Commit(fixture.ctx)
	testlogs.Must(t, err)
	selected.ExpiresAt = instant
	selected.AttemptCount = 1
	selected.NextAttemptAt = instant.Add(leaseDuration + retryDelay)
	fixture.wantRows(t, selected)
}
