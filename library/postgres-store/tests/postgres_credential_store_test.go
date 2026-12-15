package postgresstoretests

import (
	"cmp"
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldReplaceOnlyLivePasswords(t *testing.T) {
	t.Run("should replace only live passwords for missing", func(t *testing.T) {
		fixture := newCredentialFixture(t)
		ctx := fixture.accounts.ctx

		err := fixture.withMissingOwner(ctx, func(transaction credentials.Tx) error {
			return transaction.ReplacePasswordHash(ctx, mocks.MissingID, mocks.ReplacementHash)
		})

		fixture.wantMissingRow(t, err)
		fixture.wantAccounts(t)
	})
}

func TestShouldKeepOnlyAnActiveSession(t *testing.T) {
	for _, hash := range []string{activeSession, boundarySession, "", foreignSession} {
		t.Run("should keep only active match for "+cmp.Or(hash, "empty hash"), func(t *testing.T) {
			fixture := newCredentialFixture(t)
			ctx, now := fixture.accounts.ctx, fixture.accounts.now
			expected := fixture.sessions(t)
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
	fixture := newCredentialFixture(t)
	ctx := fixture.accounts.ctx

	err := fixture.withMissingOwner(ctx, func(transaction credentials.Tx) error {
		return transaction.RevokeSessions(ctx, mocks.MissingID, "", fixture.accounts.now)
	})

	fixture.wantMissingRow(t, err)
	fixture.wantAccounts(t)
}
