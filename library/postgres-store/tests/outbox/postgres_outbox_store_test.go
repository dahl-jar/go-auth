package outboxstoretests

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldClaimExpiredNotice(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.Kind = outbox.KindSignupAttempt
	row.SealedToken = nil
	row.ExpiresAt = fixture.now.Add(-retryDelay)
	selected := fixture.requireSeededNotice(t, row)
	before := fixture.clock(t)

	result := fixture.claimDue(fixture.ctx)

	selected = fixture.wantClaimedRow(t, result, selected, before)
	testrows.WantOutboxRows(t, fixture.pool, selected)
}

func TestShouldRejectEmptySealedToken(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.SealedToken = []byte{}

	_, err := postgresstoretest.TryInsertOutboxRow(t, fixture.pool, row)

	if !testlocks.HasConstraint(err, mocks.SealedCheck) {
		t.Fatal("expected sealed token constraint violation")
	}
	testrows.WantOutboxRows(t, fixture.pool)
}

func TestShouldClaimAtBoundary(t *testing.T) {
	fixture := newMailbox(t)
	selected, claimQuery, transaction, instant := fixture.boundary(t)
	var claimedRow mailRow
	var remainingMicroseconds int64

	err := transaction.QueryRow(fixture.ctx, claimQuery, int64(leaseDuration), int64(retryDelay), int64(retryCap)).Scan(&claimedRow.ID, &claimedRow.Kind, &claimedRow.Recipient, &claimedRow.SealedToken, &claimedRow.ExpiresAt, &claimedRow.AttemptCount, &remainingMicroseconds)

	testlogs.Must(t, err)
	fixture.wantBoundary(t, transaction, claimedRow, selected, instant, remainingMicroseconds)
}

func TestShouldWaitUntilDue(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.NextAttemptAt = fixture.now.Add(retryDelay)
	selected := fixture.seed(t, row)

	result := fixture.claimDue(fixture.ctx)

	wantEmptyClaim(t, result, nil)
	testrows.WantOutboxRows(t, fixture.pool, selected)
}

func TestShouldClaimOldestMailFirst(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	first, second := fixture.seedOlder(t), fixture.seedOlder(t)
	before := fixture.clock(t)

	result := fixture.claimDue(fixture.ctx)

	first = fixture.wantClaimedRow(t, result, first, before)
	testrows.WantOutboxRows(t, fixture.pool, selected, first, second)
}

func TestShouldSkipLockedMail(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	other := fixture.seed(t, verificationRow(fixture.now))
	transaction := fixture.lockRow(t, selected)
	before := fixture.clock(t)

	result := fixture.claimDue(fixture.ctx)

	other = fixture.wantClaimedRow(t, result, other, before)
	err := transaction.Rollback(fixture.ctx)
	testlogs.Must(t, err)
	testrows.WantOutboxRows(t, fixture.pool, selected, other)
}

func TestShouldGrowHold(t *testing.T) {
	for _, count := range []int64{1, 2, math.MaxInt64 - 1, math.MaxInt64} {
		t.Run(fmt.Sprintf("should grow after %d attempts", count), func(t *testing.T) {
			fixture := newMailbox(t)
			row := verificationRow(fixture.now)
			row.AttemptCount = count
			selected := fixture.seed(t, row)
			before := fixture.clock(t)

			result := fixture.claimDue(fixture.ctx)

			selected = fixture.wantClaimedRow(t, result, selected, before)
			testrows.WantOutboxRows(t, fixture.pool, selected)
		})
	}
}

func TestShouldReportClaimFailure(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	ctx := postgresstoretest.Canceled(fixture.ctx)

	result := fixture.claimDue(ctx)

	wantEmptyClaim(t, result, context.Canceled)
	testrows.WantOutboxRows(t, fixture.pool, selected)
}

func TestShouldDeleteOnlySelectedMail(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.leased(t)
	other := fixture.leased(t)

	err := fixture.store.Delete(fixture.ctx, selected.ID)

	testlogs.Must(t, err)
	testrows.WantOutboxRows(t, fixture.pool, other)
}

func TestShouldMoveOnlyTheFailedAttempt(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.leased(t)
	other := fixture.leased(t)
	before := fixture.clock(t)

	err := fixture.store.Reschedule(fixture.ctx, selected.ID, 1, retryDelay)

	testlogs.Must(t, err)
	fixture.wantRetry(t, selected, other, before)
}

func TestShouldCapRetryAtExpiry(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.leased(t)

	err := fixture.store.Reschedule(fixture.ctx, selected.ID, 1, messageLifetime+retryDelay)

	testlogs.Must(t, err)
	selected.NextAttemptAt = selected.ExpiresAt
	testrows.WantOutboxRows(t, fixture.pool, selected)
}

func TestShouldKeepTheNewLease(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.AttemptCount = 2
	row.NextAttemptAt = fixture.now.Add(leaseDuration)
	selected := fixture.seed(t, row)

	err := fixture.store.Reschedule(fixture.ctx, selected.ID, 1, retryDelay)

	testlogs.Must(t, err)
	testrows.WantOutboxRows(t, fixture.pool, selected)
}

func TestShouldReturnWriteErrors(t *testing.T) {
	for _, operation := range []string{"delete", "retry"} {
		t.Run("should cancel "+operation, func(t *testing.T) {
			fixture := newMailbox(t)
			selected := fixture.leased(t)
			ctx := postgresstoretest.Canceled(fixture.ctx)
			var err error

			if operation == "delete" {
				err = fixture.store.Delete(ctx, selected.ID)
			} else {
				err = fixture.store.Reschedule(ctx, selected.ID, selected.AttemptCount, retryDelay)
			}

			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s returned %v, want cancellation", operation, err)
			}
			testrows.WantOutboxRows(t, fixture.pool, selected)
		})
	}
}

func TestShouldRejectUninitializedStore(t *testing.T) {
	ctx := postgresstoretest.Canceled(t.Context())
	for name, store := range map[string]*postgresstore.OutboxStore{"nil store": nil, "missing pool": postgresstore.NewOutboxStore(nil)} {
		t.Run("should reject claim on "+name, func(t *testing.T) {
			lease := hold()

			claim, found, err := store.ClaimDue(ctx, lease)

			if found || !zeroClaim(claim) {
				t.Fatal("unexpected claim")
			}
			postgresstoretest.WantUninitialized(t, err)
		})
		t.Run("should reject claim check on "+name, func(t *testing.T) {
			messageID := int64(1)

			current, err := store.ConfirmClaim(ctx, messageID, 1)

			if current {
				t.Fatal("unexpected current claim")
			}
			postgresstoretest.WantUninitialized(t, err)
		})
		t.Run("should reject delete on "+name, func(t *testing.T) {
			messageID := int64(1)

			err := store.Delete(ctx, messageID)

			postgresstoretest.WantUninitialized(t, err)
		})
		t.Run("should reject retry on "+name, func(t *testing.T) {
			messageID := int64(1)

			err := store.Reschedule(ctx, messageID, 1, retryDelay)

			postgresstoretest.WantUninitialized(t, err)
		})
	}
}

func TestShouldRejectSupersededClaim(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.AttemptCount = 2
	selected := fixture.seed(t, row)

	current, err := fixture.store.ConfirmClaim(fixture.ctx, selected.ID, selected.AttemptCount-1)

	testlogs.Must(t, err)
	if current {
		t.Fatal("confirmed a superseded claim")
	}
}
