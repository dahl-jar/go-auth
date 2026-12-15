package postgresstoretests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldCommitResetLinkOnce(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	link := fixture.firstLink()
	ctx := fixture.accounts.ctx
	calls := 0

	err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
		calls++
		return link.insert(ctx, transaction)
	})

	check(t, err)
	if calls != 1 {
		t.Fatalf("got %d callbacks", calls)
	}
	fixture.wantLinks(t, link)
}

func TestShouldRejectInvalidResetLinks(t *testing.T) {
	for _, testCase := range []struct{ name, code string }{
		{"duplicate", mocks.DuplicateKey}, {"missing owner", mocks.ForeignKey}, {"empty lifetime", mocks.CheckViolation},
	} {
		t.Run("should reject reset link for "+testCase.name, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx := fixture.accounts.ctx
			link := fixture.firstLink()
			var expected []resetRow
			switch testCase.code {
			case mocks.DuplicateKey:
				check(t, fixture.withOwner(ctx, func(transaction credentials.Tx) error { return link.insert(ctx, transaction) }))
				expected = append(expected, link)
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
			fixture.wantLinks(t, expected...)
		})
	}
}

func TestShouldReadLatestResetTime(t *testing.T) {
	const cooldownElapsed = 30 * time.Second
	for _, state := range []string{"owner links", "foreign only"} {
		t.Run("should return latest owner time for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx := fixture.accounts.ctx
			first, _ := fixture.seedOwnerLinks(t, state)
			now := fixture.accounts.now.Add(cooldownElapsed)
			var latest *time.Time

			err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
				var err error
				latest, err = transaction.LastResetAt(ctx, fixture.userID)
				return err
			})

			check(t, err)
			if state == "foreign only" {
				if latest != nil {
					t.Fatal("found foreign reset time")
				}
				return
			}
			if latest == nil || !utc(*latest, first.issued) || now.Sub(*latest) >= mocks.LinkInterval {
				t.Fatalf("unexpected last reset: %v", latest)
			}
		})
	}
}

func TestShouldClearOwnerResetLinks(t *testing.T) {
	for _, state := range []string{"owner links", "foreign only"} {
		t.Run("should leave only foreign links for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx := fixture.accounts.ctx
			_, foreign := fixture.seedOwnerLinks(t, state)
			var latest *time.Time

			err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
				if err := transaction.DeleteResetTokens(ctx, fixture.userID); err != nil {
					return err
				}
				var err error
				latest, err = transaction.LastResetAt(ctx, fixture.userID)
				return err
			})

			check(t, err)
			if latest != nil {
				t.Fatal("reset time survived deletion")
			}
			fixture.wantLinks(t, foreign)
		})
	}
}

func TestShouldCountExpiredResetAttempts(t *testing.T) {
	for _, testCase := range []struct{ name, digest string }{
		{"should count attempt for an expired token", mocks.NextDigest},
		{"should return nil for an unknown token", mocks.UnknownDigest},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			_, prior, _ := fixture.links()
			fixture.seedLinks(t, prior)

			token, err := fixture.store.MarkResetAttempt(fixture.accounts.ctx, testCase.digest, attemptLimit)

			check(t, err)
			if testCase.digest == prior.digest {
				prior.attempts++
				wantReset(t, token, prior)
			} else if token != nil {
				t.Fatal("unexpected reset token")
			}
			fixture.wantLinks(t, prior)
		})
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
			fixture := newCredentialFixture(t, "")
			ctx := sessionFixture{pool: fixture.accounts.pool}.bounded(t)
			expected := fixture.purgeLinks(t, ctx, testCase.limit == batchLimit)

			count, err := fixture.store.DeleteExpiredResetTokens(ctx, fixture.accounts.now, testCase.limit)

			wantPurge(t, count, err, testCase.count)
			fixture.wantLinks(t, expected...)
		})
	}
}

func (fixture credentialFixture) seedOwnerLinks(t *testing.T, state string) (resetRow, resetRow) {
	t.Helper()
	first, prior, foreign := fixture.links()
	fixture.seedLinks(t, foreign)
	if state == "owner links" {
		fixture.seedLinks(t, first, prior)
	}
	return first, foreign
}
