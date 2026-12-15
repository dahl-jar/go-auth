package postgresstoretests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldRejectInvalidResetLinks(t *testing.T) {
	for _, testCase := range []struct{ name, code string }{
		{"missing owner", mocks.ForeignKey}, {"empty lifetime", mocks.CheckViolation},
	} {
		t.Run("should reject reset link for "+testCase.name, func(t *testing.T) {
			fixture := newCredentialFixture(t)
			ctx := fixture.accounts.ctx
			link := fixture.firstLink()
			switch testCase.code {
			case mocks.ForeignKey:
				link.userID = mocks.MissingID
			case mocks.CheckViolation:
				link.expires = link.issued
			}

			err := fixture.withOwner(ctx, func(transaction credentials.Tx) error { return link.insert(ctx, transaction) })

			wantDatabaseError(t, err, testCase.code)
			if testCase.code == mocks.CheckViolation {
				wantConstraint(t, err, mocks.ResetInterval)
			}
			fixture.wantLinks(t)
		})
	}
}

func TestShouldReadLatestResetTime(t *testing.T) {
	const cooldownElapsed = 30 * time.Second
	t.Run("should return latest owner time for owner links", func(t *testing.T) {
		fixture := newCredentialFixture(t)
		ctx := fixture.accounts.ctx
		first, prior, foreign := fixture.links()
		fixture.seedLinks(t, foreign, first, prior)
		now := fixture.accounts.now.Add(cooldownElapsed)
		var latest *time.Time

		err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
			var err error
			latest, err = transaction.LastResetAt(ctx, fixture.userID)
			return err
		})

		check(t, err)
		if latest == nil || !utc(*latest, first.issued) || now.Sub(*latest) >= mocks.LinkInterval {
			t.Fatalf("unexpected last reset: %v", latest)
		}
	})
}

func TestShouldPurgeUnlockedResetLinks(t *testing.T) {
	const batchLimit = 2
	const fullLimit = 6
	const unlockedCount = 4
	for _, testCase := range []struct {
		name  string
		limit int
		count int64
	}{
		{"limited batch", batchLimit, batchLimit}, {"full batch", fullLimit, unlockedCount},
	} {
		t.Run("should purge unlocked links for "+testCase.name, func(t *testing.T) {
			fixture := newCredentialFixture(t)
			ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
			expected := fixture.purgeLinks(t, ctx, testCase.limit == batchLimit)

			count, err := fixture.store.DeleteExpiredResetTokens(ctx, fixture.accounts.now, testCase.limit)

			wantPurge(t, count, err, testCase.count)
			fixture.wantLinks(t, expected...)
		})
	}
}
