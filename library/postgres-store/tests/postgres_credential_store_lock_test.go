package postgresstoretests

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

const transactionLock = "transactionid"

func TestShouldReadCredentialsWithoutWaiting(t *testing.T) {
	for _, state := range []string{"live", "deleted", "missing"} {
		t.Run("should read committed credentials for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
			userID := fixture.prepareOwner(t, state)
			holder := fixture.holdCredentialOwner(t, ctx)
			_, err := holder.Exec(ctx, mocks.ChangeUserHash, fixture.userID, mocks.ReplacementHash)
			check(t, err)

			owner, err := fixture.store.UserByID(ctx, userID)

			check(t, err)
			fixture.wantOwner(t, owner, state == "missing")
		})
	}
}

func TestShouldLockEmailOwner(t *testing.T) {
	for _, state := range []string{"live", "deleted", "missing"} {
		t.Run("should lock only email owner for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, mocks.RegistrationEmail)
			ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
			email := fixture.user.email
			if fixture.prepareOwner(t, state) == mocks.MissingID {
				email = "missing@example.com"
			}
			var owner *credentials.StoredUser
			var lockError error

			err := fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
				var err error
				owner, err = transaction.LockUserByEmail(ctx, email)
				lockError = probe(ctx, fixture.accounts.pool, mocks.ProbeUser, fixture.userID)
				return err
			})

			check(t, err)
			fixture.wantOwner(t, owner, state == "missing")
			if state == "missing" {
				check(t, lockError)
			} else {
				wantLocked(t, lockError)
			}
			fixture.wantMail(t)
		})
	}
}

func TestShouldLockOwnerBeforeResetLink(t *testing.T) {
	fixture := newCredentialFixture(t, "")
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
		ownerProbe = probe(ctx, fixture.accounts.pool, mocks.ProbeUser, fixture.userID)
		before = probeReset(ctx, fixture.accounts.pool, link.digest)
		token, err = transaction.LockResetToken(ctx, link.digest)
		after = probeReset(ctx, fixture.accounts.pool, link.digest)
		return err
	})

	check(t, err)
	fixture.wantOwner(t, owner, false)
	wantLocked(t, ownerProbe)
	check(t, before)
	wantReset(t, token, link)
	wantLocked(t, after)
}

func TestShouldReadCommittedOwnerAfterWait(t *testing.T) {
	for _, state := range []string{"changed", "deleted", "missing"} {
		t.Run("should read committed owner for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
			holder := fixture.holdCredentialOwner(t, ctx)
			fixture.changeLockedOwner(t, ctx, holder, state)
			var owner *credentials.StoredUser

			done, join := startCredentialWork(t, ctx, func(worker context.Context) error {
				return fixture.store.InTransaction(worker, func(transaction credentials.Tx) error {
					var err error
					owner, err = transaction.LockUserByID(worker, fixture.userID)
					return err
				})
			})
			check(t, waitForWriter(ctx, holder, transactionLock, 1, done))
			check(t, holder.Commit(ctx))
			err := join()

			check(t, err)
			fixture.wantOwner(t, owner, state == "missing")
		})
	}
}

func TestShouldSeeConsumedLinkAfterWait(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
	link := fixture.firstLink()
	fixture.seedLinks(t, link)
	holder := fixture.holdCredentialOwner(t, ctx)
	_, err := holder.Exec(ctx, mocks.ConsumeResetToken, link.digest)
	check(t, err)
	var token *credentials.StoredResetToken

	done, join := startCredentialWork(t, ctx, func(worker context.Context) error {
		return fixture.withOwner(worker, func(transaction credentials.Tx) error {
			var err error
			token, err = transaction.LockResetToken(worker, link.digest)
			return err
		})
	})
	check(t, waitForWriter(ctx, holder, transactionLock, 1, done))
	check(t, holder.Commit(ctx))
	err = join()

	check(t, err)
	if token != nil {
		t.Fatal("consumed reset link returned")
	}
	fixture.wantLinks(t)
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
			fixture := newCredentialFixture(t, "")
			ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
			link := fixture.firstLink()
			link.attempts = testCase.attempts
			fixture.seedLinks(t, link)
			holder := fixture.holdReset(t, ctx)
			var first, second *credentials.StoredResetToken

			done, joinFirst := startCredentialWork(t, ctx, func(worker context.Context) error {
				var err error
				first, err = fixture.store.MarkResetAttempt(worker, link.digest, attemptLimit)
				return err
			})
			secondDone, joinSecond := startCredentialWork(t, ctx, func(worker context.Context) error {
				var err error
				second, err = fixture.store.MarkResetAttempt(worker, link.digest, attemptLimit)
				return err
			})
			check(t, waitForResetWriters(ctx, holder, done, secondDone))
			check(t, holder.Commit(ctx))
			firstError, secondError := joinFirst(), joinSecond()

			check(t, firstError)
			check(t, secondError)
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
