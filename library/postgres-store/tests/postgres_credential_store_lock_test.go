package postgresstoretests

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldReadCredentialsWithoutWaiting(t *testing.T) {
	t.Run("should read committed credentials for live", func(t *testing.T) {
		fixture := newCredentialFixture(t)
		ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
		holder := fixture.holdCredentialOwner(t, ctx)
		_, err := holder.Exec(ctx, testrows.UpdateUserPasswordHashQuery, fixture.userID, mocks.ReplacementHash)
		testlogs.Must(t, err)

		owner, err := fixture.store.UserByID(ctx, fixture.userID)

		testlogs.Must(t, err)
		fixture.wantOwner(t, owner)
	})
}

func TestShouldLockOwnerBeforeResetLink(t *testing.T) {
	fixture := newCredentialFixture(t)
	ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
	link := fixture.firstLink()
	link.attempts = attemptLimit - 1
	fixture.seedLinks(t, link)
	var owner *credentials.StoredUser
	var token *credentials.StoredResetToken
	var ownerProbe, before, after error

	err := fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
		var err error
		owner, err = transaction.LockUserByID(ctx, fixture.userID)
		if err != nil {
			return err
		}
		ownerProbe = testlocks.Probe(ctx, fixture.accounts.pool, testlocks.ProbeUserLock, fixture.userID)
		before = testlocks.Probe(ctx, fixture.accounts.pool, mocks.ProbeResetToken, link.digest)
		token, err = transaction.LockResetToken(ctx, link.digest)
		after = testlocks.Probe(ctx, fixture.accounts.pool, mocks.ProbeResetToken, link.digest)
		return err
	})

	testlogs.Must(t, err)
	fixture.wantOwner(t, owner)
	wantLocked(t, ownerProbe)
	testlogs.Must(t, before)
	wantReset(t, token, link)
	wantLocked(t, after)
}

func waitForResetWriters(ctx context.Context, holder pgx.Tx, first, second <-chan struct{}) error {
	for {
		select {
		case <-first:
			return errors.New("first reset writer ended before blocking")
		case <-second:
			return errors.New("second reset writer ended before blocking")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		var waiting bool
		err := holder.QueryRow(ctx, mocks.WaitingResetWriters, mocks.Contenders).Scan(&waiting)
		if err != nil || waiting {
			return err
		}
	}
}

func TestShouldCapConcurrentResetAttempts(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		attempts int
	}{
		{"below limit", attemptLimit - 1}, {"at limit", attemptLimit},
	} {
		t.Run("should cap concurrent attempts for "+testCase.name, func(t *testing.T) {
			fixture := newCredentialFixture(t)
			ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
			link := fixture.firstLink()
			link.attempts = testCase.attempts
			fixture.seedLinks(t, link)
			holder := fixture.holdReset(t, ctx)
			var first, second *credentials.StoredResetToken

			firstWork := testlocks.Start(t, ctx, func(worker context.Context) error {
				var err error
				first, err = fixture.store.MarkResetAttempt(worker, link.digest, attemptLimit)
				return err
			})
			secondWork := testlocks.Start(t, ctx, func(worker context.Context) error {
				var err error
				second, err = fixture.store.MarkResetAttempt(worker, link.digest, attemptLimit)
				return err
			})
			testlogs.Must(t, waitForResetWriters(ctx, holder, firstWork.Done, secondWork.Done))
			testlogs.Must(t, holder.Commit(ctx))
			firstError, secondError := <-firstWork.Result, <-secondWork.Result

			testlogs.Must(t, firstError)
			testlogs.Must(t, secondError)
			if first == nil || second == nil {
				t.Fatal("missing counted attempts")
			}
			if first.Attempts > second.Attempts {
				first, second = second, first
			}
			link.attempts++
			wantReset(t, first, link)
			link.attempts = attemptLimit + 1
			wantReset(t, second, link)
			fixture.wantLinks(t, link)
		})
	}
}
