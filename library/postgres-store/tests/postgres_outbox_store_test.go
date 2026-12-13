package postgresstoretests

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const (
	leaseDuration         = time.Minute
	retryDelay            = 10 * time.Second
	retryCap              = 35 * time.Second
	messageLifetime       = time.Hour
	userEmail             = "user@example.com"
	claimPath             = "../queries/outbox/claim_due_message.sql"
	sealedTokenConstraint = "chk_outbox_sealed_token"
)

type (
	mailRow     = postgresstoretest.OutboxRow
	claimResult struct {
		claim outbox.Claim
		found bool
		err   error
	}
	mailbox struct {
		pool  *pgxpool.Pool
		store *postgresstore.OutboxStore
		ctx   context.Context
		now   time.Time
	}
)

func newMailbox(t *testing.T) mailbox {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), mocks.TestTimeout)
	t.Cleanup(cancel)
	return mailbox{pool, postgresstore.NewOutboxStore(pool), ctx, postgresstoretest.DatabaseNow(t, pool)}
}

func verificationRow(now time.Time) postgresstoretest.OutboxRow {
	return mailRow{
		Kind:          outbox.KindEmailVerification,
		Recipient:     userEmail,
		SealedToken:   append([]byte{0}, rand.Text()...),
		ExpiresAt:     now.Add(messageLifetime),
		NextAttemptAt: now.Add(-time.Second),
		CreatedAt:     now.Add(-leaseDuration),
	}
}

func (m mailbox) seed(t *testing.T, r mailRow) mailRow {
	t.Helper()
	r.ID = postgresstoretest.InsertOutboxRow(t, m.pool, r)
	return r
}

func (m mailbox) leased(t *testing.T) mailRow {
	t.Helper()
	r := verificationRow(m.now)
	r.AttemptCount = 1
	r.NextAttemptAt = m.now.Add(leaseDuration)
	return m.seed(t, r)
}

func (m mailbox) rows(t *testing.T, want ...mailRow) {
	t.Helper()
	got := postgresstoretest.ReadOutboxRows(t, m.pool)
	if len(got) != len(want) {
		t.Fatalf("got %d rows, want %d", len(got), len(want))
	}
	for i, r := range got {
		w := want[i]
		if r.ID != w.ID || r.Kind != w.Kind || r.Recipient != w.Recipient || !sameSeal(r.SealedToken, w.SealedToken) || r.AttemptCount != w.AttemptCount || !sameTimes(r, w) {
			t.Fatalf("unexpected row at %d", i)
		}
	}
}

func sameSeal(a, b []byte) bool {
	return (a == nil) == (b == nil) && bytes.Equal(a, b)
}

func sameTimes(r, w mailRow) bool {
	return utc(r.ExpiresAt, w.ExpiresAt) && utc(r.CreatedAt, w.CreatedAt) && utc(r.NextAttemptAt, w.NextAttemptAt)
}
func utc(a, b time.Time) bool { return a.Location() == time.UTC && a.Equal(b) }
func hold() outbox.Hold {
	return outbox.Hold{Base: leaseDuration, InitialRetry: retryDelay, MaxRetry: retryCap}
}

func (m mailbox) take(ctx context.Context) claimResult {
	c, found, err := m.store.ClaimDue(ctx, hold())
	return claimResult{c, found, err}
}

func zeroClaim(c outbox.Claim) bool {
	return c.Message == (outbox.Message{}) && c.Attempt == 0 && c.Remaining == 0 && c.SealedToken == nil
}

func empty(t *testing.T, r claimResult, want error) {
	t.Helper()
	if r.found || !zeroClaim(r.claim) || !errors.Is(r.err, want) {
		t.Fatal("expected empty claim", r.err)
	}
}

func checkMessage(t *testing.T, result claimResult, row mailRow) {
	t.Helper()
	msg := result.claim.Message
	if !sameSeal(result.claim.SealedToken, row.SealedToken) {
		t.Fatal("wrong sealed token")
	}
	if !result.found || msg.ID != row.ID || msg.Kind != row.Kind || msg.Recipient != row.Recipient || msg.Token != "" || !utc(msg.ExpiresAt, row.ExpiresAt) {
		t.Fatal("wrong claimed message")
	}
}

func claimTime(t *testing.T, c outbox.Claim, before, after time.Time) time.Time {
	t.Helper()
	instant := c.Message.ExpiresAt.Add(-c.Remaining)
	if instant.Before(before) || instant.After(after) || c.Message.ExpiresAt.After(after) && c.Remaining <= 0 || c.Message.ExpiresAt.Before(before) && c.Remaining >= 0 {
		t.Fatal("incorrect remaining lifetime")
	}

	return instant
}

func claimed(t *testing.T, result claimResult, row mailRow, before, after time.Time) mailRow {
	t.Helper()
	check(t, result.err)
	c := result.claim
	checkMessage(t, result, row)
	instant := claimTime(t, c, before, after)
	if row.AttemptCount < math.MaxInt64 {
		row.AttemptCount++
	}
	if c.Attempt != row.AttemptCount {
		t.Fatal("wrong attempt")
	}
	delay := retryCap
	switch c.Attempt {
	case 1:
		delay = retryDelay
	case 2:
		delay = 2 * retryDelay
	}
	row.NextAttemptAt = instant.Add(leaseDuration + delay)
	return row
}

func (m mailbox) clock(t *testing.T) time.Time {
	t.Helper()
	return postgresstoretest.DatabaseNow(t, m.pool)
}

func (m mailbox) claim(t *testing.T, row mailRow) mailRow {
	t.Helper()
	before := m.clock(t)
	r := m.take(m.ctx)
	after := m.clock(t)
	return claimed(t, r, row, before, after)
}

func TestShouldReturnVerificationMail(t *testing.T) {
	m := newMailbox(t)
	a := m.seed(t, verificationRow(m.now))
	a = m.claim(t, a)
	m.rows(t, a)
}

func TestShouldClaimExpiredNotice(t *testing.T) {
	m := newMailbox(t)
	r := verificationRow(m.now)
	r.Kind = outbox.KindSignupAttempt
	r.SealedToken = nil
	r.ExpiresAt = m.now.Add(-retryDelay)
	a := m.seed(t, r)
	m.rows(t, a)
	a = m.claim(t, a)
	m.rows(t, a)
}

func TestShouldRejectEmptySealedToken(t *testing.T) {
	m := newMailbox(t)
	r := verificationRow(m.now)
	r.SealedToken = []byte{}

	_, err := postgresstoretest.TryInsertOutboxRow(t, m.pool, r)

	failure, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || failure.ConstraintName != sealedTokenConstraint {
		t.Fatal("expected sealed token constraint violation")
	}
	m.rows(t)
}

func rollback(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), mocks.TestTimeout)
	defer cancel()
	if err := tx.Rollback(cleanup); !errors.Is(err, pgx.ErrTxClosed) {
		check(t, err)
	}
}

func TestShouldClaimAtBoundary(t *testing.T) {
	m := newMailbox(t)
	r := verificationRow(m.now)
	r.NextAttemptAt = m.now
	a := m.seed(t, r)
	sql, err := os.ReadFile(claimPath)
	check(t, err)
	tx, err := m.pool.Begin(m.ctx)
	check(t, err)
	defer rollback(t, m.ctx, tx)
	var instant time.Time
	err = tx.QueryRow(m.ctx, mocks.SetOutboxBoundary, a.ID).Scan(&instant)
	check(t, err)
	var got mailRow
	var micros int64
	err = tx.QueryRow(m.ctx, string(sql), int64(leaseDuration), int64(retryDelay), int64(retryCap)).Scan(&got.ID, &got.Kind, &got.Recipient, &got.SealedToken, &got.ExpiresAt, &got.AttemptCount, &micros)
	check(t, err)
	if got.ID != a.ID || got.Kind != a.Kind || got.Recipient != a.Recipient || !sameSeal(got.SealedToken, a.SealedToken) || !got.ExpiresAt.Equal(instant) || got.AttemptCount != 1 || micros != 0 {
		t.Fatal("wrong boundary claim")
	}
	err = tx.Commit(m.ctx)
	check(t, err)
	a.ExpiresAt = instant
	a.AttemptCount = 1
	a.NextAttemptAt = instant.Add(leaseDuration + retryDelay)
	m.rows(t, a)
}

func TestShouldWaitUntilDue(t *testing.T) {
	m := newMailbox(t)
	r := verificationRow(m.now)
	r.NextAttemptAt = m.now.Add(retryDelay)
	a := m.seed(t, r)
	result := m.take(m.ctx)
	empty(t, result, nil)
	m.rows(t, a)
}

func TestShouldClaimOldestMailFirst(t *testing.T) {
	m := newMailbox(t)
	a := m.seed(t, verificationRow(m.now))
	older := func() mailRow {
		r := verificationRow(m.now)
		r.NextAttemptAt = m.now.Add(-retryDelay)
		return m.seed(t, r)
	}
	b := older()
	c := older()
	b = m.claim(t, b)
	c = m.claim(t, c)
	a = m.claim(t, a)
	m.rows(t, a, b, c)
}

func (m mailbox) race(t *testing.T, rows ...mailRow) {
	t.Helper()
	if m.pool.Config().MaxConns != mocks.Contenders {
		t.Fatal("wrong pool size")
	}
	ctx, cancel := context.WithTimeout(m.ctx, mocks.TestTimeout)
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
			results <- m.take(ctx)
		})
	}
	for range mocks.Contenders {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	before := m.clock(t)
	close(start)
	var batch []claimResult
	for range mocks.Contenders {
		select {
		case r := <-results:
			batch = append(batch, r)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	workers.Wait()
	after := m.clock(t)
	verifyBatch(t, batch, rows, before, after)
	m.rows(t, rows...)
}

func verifyBatch(t *testing.T, batch []claimResult, rows []mailRow, before, after time.Time) {
	t.Helper()
	pending := map[int64]int{}
	for i, r := range rows {
		pending[r.ID] = i
	}
	for _, result := range batch {
		if !result.found {
			empty(t, result, nil)
			continue
		}
		id := result.claim.Message.ID
		i, ok := pending[id]
		if !ok {
			t.Fatal("duplicate or unknown claim")
		}
		delete(pending, id)
		rows[i] = claimed(t, result, rows[i], before, after)
	}
	if len(pending) != 0 {
		t.Fatal("missing claim")
	}
}

func TestShouldShareDueMail(t *testing.T) {
	m := newMailbox(t)
	a := m.seed(t, verificationRow(m.now))
	b := m.seed(t, verificationRow(m.now))
	m.race(t, a, b)
	result := m.take(m.ctx)
	empty(t, result, nil)
}

func TestShouldSkipLockedMail(t *testing.T) {
	m := newMailbox(t)
	a := m.seed(t, verificationRow(m.now))
	b := m.seed(t, verificationRow(m.now))
	tx, err := m.pool.Begin(m.ctx)
	check(t, err)
	defer rollback(t, m.ctx, tx)
	var id int64
	err = tx.QueryRow(m.ctx, mocks.LockOutboxRow, a.ID).Scan(&id)
	check(t, err)
	if id != a.ID {
		t.Fatal("wrong locked row")
	}
	b = m.claim(t, b)
	result := m.take(m.ctx)
	empty(t, result, nil)
	err = tx.Rollback(m.ctx)
	check(t, err)
	m.rows(t, a, b)
}

func TestShouldGrowHold(t *testing.T) {
	for _, count := range []int64{0, 1, 2, math.MaxInt64 - 1, math.MaxInt64} {
		t.Run(fmt.Sprintf("should grow after %d attempts", count), func(t *testing.T) {
			m := newMailbox(t)
			r := verificationRow(m.now)
			r.AttemptCount = count
			a := m.seed(t, r)
			a = m.claim(t, a)
			m.rows(t, a)
		})
	}
}

func canceled(ctx context.Context) context.Context {
	child, cancel := context.WithCancel(ctx)
	cancel()
	return child
}

func TestShouldReportClaimFailure(t *testing.T) {
	m := newMailbox(t)
	a := m.seed(t, verificationRow(m.now))
	ctx := canceled(m.ctx)
	result := m.take(ctx)
	empty(t, result, context.Canceled)
	m.rows(t, a)
}

func TestShouldDeleteOnlySelectedMail(t *testing.T) {
	m := newMailbox(t)
	a := m.leased(t)
	b := m.leased(t)
	for range mocks.Contenders {
		err := m.store.Delete(m.ctx, a.ID)
		check(t, err)
		m.rows(t, b)
	}
}

func TestShouldMoveOnlyTheFailedAttempt(t *testing.T) {
	m := newMailbox(t)
	a := m.leased(t)
	b := m.leased(t)
	for _, delay := range []time.Duration{retryDelay, 0} {
		before := m.clock(t)
		err := m.store.Reschedule(m.ctx, a.ID, 1, delay)
		check(t, err)
		after := m.clock(t)
		rows := postgresstoretest.ReadOutboxRows(t, m.pool)
		if len(rows) != mocks.Contenders {
			t.Fatal("wrong count")
		}
		a.NextAttemptAt = rows[0].NextAttemptAt
		if a.NextAttemptAt.Before(before.Add(delay)) || a.NextAttemptAt.After(after.Add(delay)) {
			t.Fatal("wrong retry time")
		}
		m.rows(t, a, b)
	}
	a = m.claim(t, a)
	m.rows(t, a, b)
}

func TestShouldCapRetryAtExpiry(t *testing.T) {
	m := newMailbox(t)
	a := m.leased(t)
	err := m.store.Reschedule(m.ctx, a.ID, 1, messageLifetime+retryDelay)
	check(t, err)
	a.NextAttemptAt = a.ExpiresAt
	m.rows(t, a)
}

func TestShouldKeepTheNewLease(t *testing.T) {
	m := newMailbox(t)
	r := verificationRow(m.now)
	r.AttemptCount = 1
	a := m.seed(t, r)
	a = m.claim(t, a)
	m.rows(t, a)
	err := m.store.Reschedule(m.ctx, a.ID, 1, retryDelay)
	check(t, err)
	m.rows(t, a)
}

func TestShouldReturnWriteErrors(t *testing.T) {
	for _, operation := range []string{"delete", "retry"} {
		t.Run("should cancel "+operation, func(t *testing.T) {
			m := newMailbox(t)
			a := m.leased(t)
			ctx := canceled(m.ctx)
			var err error
			if operation == "delete" {
				err = m.store.Delete(ctx, a.ID)
			} else {
				err = m.store.Reschedule(ctx, a.ID, 1, retryDelay)
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatal("missing cancellation")
			}
			m.rows(t, a)
		})
	}
}

func TestShouldRejectUninitializedStore(t *testing.T) {
	ctx := canceled(t.Context())
	for _, store := range []*postgresstore.OutboxStore{nil, {}, postgresstore.NewOutboxStore(nil)} {
		c, found, err := store.ClaimDue(ctx, hold())
		if found || !zeroClaim(c) {
			t.Fatal("unexpected claim")
		}
		deleteErr := store.Delete(ctx, 1)
		retryErr := store.Reschedule(ctx, 1, 1, retryDelay)
		for _, failure := range []error{err, deleteErr, retryErr} {
			if failure == nil || failure.Error() != "postgresstore: uninitialized store" {
				t.Fatal("wrong initialization error", failure)
			}
		}
	}
}
