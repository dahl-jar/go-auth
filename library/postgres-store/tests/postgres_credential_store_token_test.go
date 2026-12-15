package postgresstoretests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldReadLatestResetTime(t *testing.T) {
	const cooldownElapsed = 30 * time.Second
	t.Run("should return latest owner time for owner links", func(t *testing.T) {
		fixture := newCredentialFixture(t)
		ctx := fixture.accounts.ctx
		first, prior, foreign := fixture.links()
		fixture.seedLinks(t, foreign, first, prior)
		now := fixture.accounts.now.Add(cooldownElapsed)
		var latest *time.Time

		err := fixture.withOwner(func(transaction credentials.Tx) error {
			var err error
			latest, err = transaction.LastResetAt(ctx, fixture.userID)
			return err
		})

		testlogs.Must(t, err)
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
