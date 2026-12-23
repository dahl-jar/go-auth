package credentialstoretests

import (
	"cmp"
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldRejectMissingPasswordOwner(t *testing.T) {
	fixture := newCredentialFixture(t)
	ctx := fixture.ctx

	err := fixture.withMissingOwner(func(transaction credentials.Tx) error {
		return transaction.ReplacePasswordHash(ctx, mocks.MissingID, mocks.ReplacementHash)
	})

	fixture.wantMissingRow(t, err)
	fixture.wantAccounts(t)
}

func TestShouldKeepOnlyAnActiveSession(t *testing.T) {
	for _, hash := range []string{activeSession, boundarySession, ""} {
		t.Run("should keep only active match for "+cmp.Or(hash, "empty hash"), func(t *testing.T) {
			fixture := newCredentialFixture(t)
			ctx, now := fixture.ctx, fixture.now
			expected := fixture.sessions(t)
			fixture.expectRevocations(expected, hash)

			err := fixture.withOwner(func(transaction credentials.Tx) error {
				return transaction.RevokeSessions(ctx, fixture.userID, hash, now)
			})

			testlogs.Must(t, err)
			fixture.wantSessions(t, expected, mocks.Version+1)
		})
	}
}

func TestShouldRejectMissingSessionOwner(t *testing.T) {
	fixture := newCredentialFixture(t)
	ctx := fixture.ctx

	err := fixture.withMissingOwner(func(transaction credentials.Tx) error {
		return transaction.RevokeSessions(ctx, mocks.MissingID, "", fixture.now)
	})

	fixture.wantMissingRow(t, err)
	fixture.wantAccounts(t)
}
