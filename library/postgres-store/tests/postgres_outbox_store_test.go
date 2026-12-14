package postgresstoretests

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldReturnVerificationMail(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	before := fixture.clock(t)

	result := fixture.claimDue(fixture.ctx)

	selected = fixture.wantClaimedRow(t, result, selected, before)
	fixture.wantRows(t, selected)
}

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
	fixture.wantRows(t, selected)
}

func TestShouldRejectEmptySealedToken(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.SealedToken = []byte{}

	_, err := postgresstoretest.TryInsertOutboxRow(t, fixture.pool, row)

	failure, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || failure.ConstraintName != mocks.SealedCheck {
		t.Fatal("expected sealed token constraint violation")
	}
	fixture.wantRows(t)
}

func TestShouldClaimAtBoundary(t *testing.T) {
	fixture := newMailbox(t)
	selected, claimQuery, transaction, instant := fixture.boundary(t)
	var claimedRow mailRow
	var remainingMicroseconds int64

	err := transaction.QueryRow(fixture.ctx, claimQuery, int64(leaseDuration), int64(retryDelay), int64(retryCap)).Scan(&claimedRow.ID, &claimedRow.Kind, &claimedRow.Recipient, &claimedRow.SealedToken, &claimedRow.ExpiresAt, &claimedRow.AttemptCount, &remainingMicroseconds)

	check(t, err)
	fixture.wantBoundary(t, transaction, claimedRow, selected, instant, remainingMicroseconds)
}

func TestShouldWaitUntilDue(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.NextAttemptAt = fixture.now.Add(retryDelay)
	selected := fixture.seed(t, row)

	result := fixture.claimDue(fixture.ctx)

	wantEmptyClaim(t, result, nil)
	fixture.wantRows(t, selected)
}

func TestShouldClaimOldestMailFirst(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	first, second := fixture.seedOlder(t), fixture.seedOlder(t)
	for _, tc := range []struct {
		name string
		row  *mailRow
	}{
		{"should claim the first older message", &first},
		{"should claim the second older message", &second},
		{"should claim the newest message last", &selected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := fixture.clock(t)

			result := fixture.claimDue(fixture.ctx)

			*tc.row = fixture.wantClaimedRow(t, result, *tc.row, before)
		})
	}

	fixture.wantRows(t, selected, first, second)
}

func TestShouldShareDueMail(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	other := fixture.seed(t, verificationRow(fixture.now))
	t.Run("should distribute claims between workers", func(t *testing.T) {
		fixture.requireWorkerPool(t)
		expected := []mailRow{selected, other}

		batch, before, after := fixture.claimConcurrently(t, func(ctx context.Context) claimResult {
			claim, found, err := fixture.store.ClaimDue(ctx, hold())
			return claimResult{claim, found, err}
		})

		wantBatch(t, batch, expected, before, after)
		fixture.wantRows(t, expected...)
	})
	t.Run("should leave no due mail", func(t *testing.T) {
		ctx := fixture.ctx

		result := fixture.claimDue(ctx)

		wantEmptyClaim(t, result, nil)
	})
}

func TestShouldSkipLockedMail(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	other := fixture.seed(t, verificationRow(fixture.now))
	transaction := fixture.lockRow(t, selected)
	t.Run("should claim the unlocked message", func(t *testing.T) {
		before := fixture.clock(t)

		result := fixture.claimDue(fixture.ctx)

		other = fixture.wantClaimedRow(t, result, other, before)
	})
	t.Run("should leave the locked message alone", func(t *testing.T) {
		ctx := fixture.ctx

		result := fixture.claimDue(ctx)

		wantEmptyClaim(t, result, nil)
		err := transaction.Rollback(fixture.ctx)
		check(t, err)
		fixture.wantRows(t, selected, other)
	})
}

func TestShouldGrowHold(t *testing.T) {
	for _, count := range []int64{0, 1, 2, math.MaxInt64 - 1, math.MaxInt64} {
		t.Run(fmt.Sprintf("should grow after %d attempts", count), func(t *testing.T) {
			fixture := newMailbox(t)
			row := verificationRow(fixture.now)
			row.AttemptCount = count
			selected := fixture.seed(t, row)
			before := fixture.clock(t)

			result := fixture.claimDue(fixture.ctx)

			selected = fixture.wantClaimedRow(t, result, selected, before)
			fixture.wantRows(t, selected)
		})
	}
}

func TestShouldReportClaimFailure(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.seed(t, verificationRow(fixture.now))
	ctx := canceled(fixture.ctx)

	result := fixture.claimDue(ctx)

	wantEmptyClaim(t, result, context.Canceled)
	fixture.wantRows(t, selected)
}

func TestShouldDeleteOnlySelectedMail(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.leased(t)
	other := fixture.leased(t)
	for i := range mocks.Contenders {
		t.Run(fmt.Sprintf("should preserve other mail after delete %d", i+1), func(t *testing.T) {
			ctx := fixture.ctx

			err := fixture.store.Delete(ctx, selected.ID)

			check(t, err)
			fixture.wantRows(t, other)
		})
	}
}

func TestShouldMoveOnlyTheFailedAttempt(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.leased(t)
	other := fixture.leased(t)
	for _, delay := range []time.Duration{retryDelay, 0} {
		t.Run("should retry after "+delay.String(), func(t *testing.T) {
			before := fixture.clock(t)

			err := fixture.store.Reschedule(fixture.ctx, selected.ID, 1, delay)

			check(t, err)
			selected = fixture.wantRetry(t, selected, other, before, delay)
		})
	}
	t.Run("should claim the immediate retry", func(t *testing.T) {
		before := fixture.clock(t)

		result := fixture.claimDue(fixture.ctx)

		selected = fixture.wantClaimedRow(t, result, selected, before)
		fixture.wantRows(t, selected, other)
	})
}

func TestShouldCapRetryAtExpiry(t *testing.T) {
	fixture := newMailbox(t)
	selected := fixture.leased(t)

	err := fixture.store.Reschedule(fixture.ctx, selected.ID, 1, messageLifetime+retryDelay)

	check(t, err)
	selected.NextAttemptAt = selected.ExpiresAt
	fixture.wantRows(t, selected)
}

func TestShouldKeepTheNewLease(t *testing.T) {
	fixture := newMailbox(t)
	row := verificationRow(fixture.now)
	row.AttemptCount = 1
	selected := fixture.seed(t, row)
	t.Run("should renew the lease", func(t *testing.T) {
		before := fixture.clock(t)

		result := fixture.claimDue(fixture.ctx)

		selected = fixture.wantClaimedRow(t, result, selected, before)
		fixture.wantRows(t, selected)
	})
	t.Run("should ignore a stale retry", func(t *testing.T) {
		ctx := fixture.ctx

		err := fixture.store.Reschedule(ctx, selected.ID, 1, retryDelay)

		check(t, err)
		fixture.wantRows(t, selected)
	})
}

func TestShouldReturnWriteErrors(t *testing.T) {
	for _, operation := range []string{"delete", "retry"} {
		t.Run("should cancel "+operation, func(t *testing.T) {
			fixture := newMailbox(t)
			selected := fixture.leased(t)
			ctx := canceled(fixture.ctx)
			var err error

			if operation == "delete" {
				err = fixture.store.Delete(ctx, selected.ID)
			} else {
				err = fixture.store.Reschedule(ctx, selected.ID, 1, retryDelay)
			}

			if !errors.Is(err, context.Canceled) {
				t.Fatal("missing cancellation")
			}
			fixture.wantRows(t, selected)
		})
	}
}

func TestShouldRejectUninitializedStore(t *testing.T) {
	ctx := canceled(t.Context())
	for _, store := range []*postgresstore.OutboxStore{nil, {}, postgresstore.NewOutboxStore(nil)} {
		t.Run("should reject claim", func(t *testing.T) {
			lease := hold()

			claim, found, err := store.ClaimDue(ctx, lease)

			if found || !zeroClaim(claim) {
				t.Fatal("unexpected claim")
			}
			wantUninitialized(t, err)
		})
		t.Run("should reject delete", func(t *testing.T) {
			messageID := int64(1)

			err := store.Delete(ctx, messageID)

			wantUninitialized(t, err)
		})
		t.Run("should reject retry", func(t *testing.T) {
			messageID := int64(1)

			err := store.Reschedule(ctx, messageID, 1, retryDelay)

			wantUninitialized(t, err)
		})
	}
}
