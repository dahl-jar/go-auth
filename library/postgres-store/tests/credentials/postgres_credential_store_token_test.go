package credentialstoretests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldReadLatestResetTime(t *testing.T) {
	const cooldownElapsed = 30 * time.Second
	fixture := newCredentialFixture(t)
	ctx := fixture.ctx
	first, prior, foreign := fixture.links()
	fixture.seedLinks(t, foreign, first, prior)
	now := fixture.now.Add(cooldownElapsed)
	var latest *time.Time

	err := fixture.withOwner(func(transaction credentials.Tx) error {
		var err error
		latest, err = transaction.LastResetAt(ctx, fixture.userID)
		return err
	})

	testlogs.Must(t, err)
	if latest == nil || !postgresstoretest.UTC(*latest, first.issued) || now.Sub(*latest) >= mocks.LinkInterval {
		t.Fatalf("unexpected last reset: %v", latest)
	}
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
			ctx := postgresstoretest.BoundedContext(t, fixture.pool)
			expected := fixture.purgeLinks(t, ctx, testCase.limit == batchLimit)

			count, err := fixture.store.DeleteExpiredResetTokens(ctx, fixture.now, testCase.limit)

			postgresstoretest.WantPurge(t, count, err, testCase.count)
			fixture.wantLinks(t, expected...)
		})
	}
}
