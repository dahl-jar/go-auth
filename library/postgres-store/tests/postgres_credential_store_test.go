package postgresstoretests

import (
	"cmp"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldReplaceOnlyLivePasswords(t *testing.T) {
	for _, state := range []string{"live", "deleted", "missing"} {
		t.Run("should replace only live passwords for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			userID := fixture.prepareOwner(t, state)
			ctx := fixture.accounts.ctx

			err := fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
				if _, err := transaction.LockUserByID(ctx, userID); err != nil {
					return err
				}
				return transaction.ReplacePasswordHash(ctx, userID, mocks.ReplacementHash)
			})

			if state == "live" {
				check(t, err)
				fixture.user.hash = mocks.ReplacementHash
			} else {
				fixture.wantMissingRow(t, err)
			}
			fixture.wantAccounts(t)
		})
	}
}

func TestShouldPreserveEarlierVerification(t *testing.T) {
	for _, state := range []string{"unverified", "verified"} {
		t.Run("should preserve verification for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			now := fixture.accounts.now
			expected := now
			if state == "verified" {
				expected = now.Add(-time.Minute)
				check(t, fixture.verify(expected))
			}

			err := fixture.verify(now)

			check(t, err)
			fixture.user.verified = &expected
			fixture.wantAccounts(t)
		})
	}
}

func TestShouldKeepOnlyAnActiveSession(t *testing.T) {
	for _, hash := range []string{activeSession, boundarySession, revokedSession, "", foreignSession, noSessions} {
		t.Run("should keep only active match for "+cmp.Or(hash, "empty hash"), func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx, now := fixture.accounts.ctx, fixture.accounts.now
			var expected []tokenRecord
			if hash == noSessions {
				hash = activeSession
			} else {
				expected = fixture.sessions(t)
			}
			fixture.expectRevocations(expected, hash)

			err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
				return transaction.RevokeSessions(ctx, fixture.userID, hash, now)
			})

			check(t, err)
			fixture.wantSessions(t, expected, mocks.Version+1)
		})
	}
}

func TestShouldRejectMissingSessionOwner(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	ctx := fixture.accounts.ctx

	err := fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
		if _, err := transaction.LockUserByID(ctx, mocks.MissingID); err != nil {
			return err
		}
		return transaction.RevokeSessions(ctx, mocks.MissingID, "", fixture.accounts.now)
	})

	fixture.wantMissingRow(t, err)
	fixture.wantAccounts(t)
}

func TestShouldQueueCredentialMail(t *testing.T) {
	for _, kind := range []string{outbox.KindPasswordReset, outbox.KindPasswordChanged} {
		t.Run("should queue exact payload for "+kind, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx := fixture.accounts.ctx
			row := fixture.mail(kind, fixture.user.email)

			err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
				return transaction.Enqueue(ctx, registrationMessage(row), row.SealedToken, row.CreatedAt)
			})

			check(t, err)
			fixture.accounts.wantOneMessage(t, row)
		})
	}
}

func TestShouldClearOnlyRecipientResetMail(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	ctx := fixture.accounts.ctx
	mailbox := outboxFixture{pool: fixture.accounts.pool}
	reset := fixture.mail(outbox.KindPasswordReset, fixture.user.email)
	mailbox.seed(t, reset)
	mailbox.seed(t, reset)
	notice := mailbox.seed(t, fixture.mail(outbox.KindPasswordChanged, fixture.user.email))
	other := mailbox.seed(t, fixture.mail("other", fixture.user.email))
	foreign := mailbox.seed(t, fixture.mail(outbox.KindPasswordReset, fixture.otherUser.email))

	err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
		return transaction.DeleteResetMail(ctx, fixture.user.email)
	})

	check(t, err)
	fixture.wantMail(t, notice, other, foreign)
}
