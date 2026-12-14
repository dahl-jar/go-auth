package postgresstoretests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
)

func TestShouldLimitPurge(t *testing.T) {
	t.Run("should purge the oldest links first", func(t *testing.T) {
		fixture := newRegistrationFixture(t)
		links := fixture.expiredLinks(t)

		count, err := fixture.store.DeleteExpiredVerifications(fixture.ctx, fixture.now, 2)

		wantPurge(t, count, err, 2)
		fixture.wantNoLink(t, mocks.FirstDigest)
		fixture.wantNoLink(t, mocks.NextDigest)
		fixture.wantLink(t, mocks.ThirdDigest, links[len(links)-1])
	})
	t.Run("should skip locked links", func(t *testing.T) {
		fixture := newRegistrationFixture(t)
		links := fixture.expiredLinks(t)
		fixture.lockOldest(t)

		count, err := fixture.store.DeleteExpiredVerifications(fixture.ctx, fixture.now, 2)

		wantPurge(t, count, err, 2)
		fixture.wantNoLink(t, mocks.NextDigest)
		fixture.wantNoLink(t, mocks.ThirdDigest)
		fixture.wantLink(t, mocks.FirstDigest, links[0])
	})
	t.Run("should purge the remaining link after release", func(t *testing.T) {
		fixture := newRegistrationFixture(t)
		fixture.requireOnlyOldestLink(t)

		count, err := fixture.store.DeleteExpiredVerifications(fixture.ctx, fixture.now, 2)

		wantPurge(t, count, err, 1)
		fixture.wantNoLink(t, mocks.FirstDigest)
	})
}

func TestShouldRespectExpiration(t *testing.T) {
	t.Run("should purge links that expire at the cutoff", func(t *testing.T) {
		fixture := newRegistrationFixture(t)
		start := fixture.now.Add(-mocks.LinkLifetime)
		next := issuedLink(mocks.RegistrationEmail, start.Add(time.Microsecond))
		fixture.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, start))
		fixture.addLink(t, mocks.NextDigest, next)

		count, err := fixture.store.DeleteExpiredVerifications(fixture.ctx, fixture.now, 2)

		wantPurge(t, count, err, 1)
		fixture.wantNoLink(t, mocks.FirstDigest)
		fixture.wantLink(t, mocks.NextDigest, next)
	})
	t.Run("should purge nothing when no links exist", func(t *testing.T) {
		fixture := newRegistrationFixture(t)

		count, err := fixture.store.DeleteExpiredVerifications(fixture.ctx, fixture.now, 2)

		wantPurge(t, count, err, 0)
	})
}

func TestShouldMarkAttempts(t *testing.T) {
	const (
		higherLimit = attemptLimit
		stopped     = higherLimit + 1
		lowerLimit  = 1
	)
	for _, tc := range []attemptCase{
		{name: "should count the first attempt above the limit", prior: attemptLimit, want: stopped},
		{name: "should stop counting after the limit is exceeded", prior: stopped, want: stopped},
		{name: "should preserve the count above a higher limit", prior: stopped, want: stopped, limit: lowerLimit},
		{name: "should record the first attempt", want: 1},
		{name: "should count an attempt on an expired link", expired: true, want: 1},
		{name: "should return no link for an unknown digest", unknown: true},
		{name: "should return no link for a verified owner", owner: true},
		{name: "should return no link for a deleted owner", owner: true, deleted: true},
		{name: "should count attempts only on the matching link", prior: 1, want: 2, other: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			verificationLink, digest, limit := fixture.seedAttempt(t, tc)

			recordedAttempt, err := fixture.store.MarkAttempt(fixture.ctx, digest, limit)

			check(t, err)
			fixture.wantAttempt(t, tc, verificationLink, recordedAttempt)
		})
	}
}

func TestShouldReadLatestVerification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present bool
	}{{"should return no date when only another email has links", false}, {"should return the latest date for the email", true}} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			latest := fixture.seedLatest(t, tc.present)
			var issuedAt *time.Time

			err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
				if err := requireMissingEmail(fixture.ctx, transaction, mocks.RegistrationEmail); err != nil {
					return err
				}
				var readError error
				issuedAt, readError = transaction.LastVerificationAt(fixture.ctx, mocks.RegistrationEmail)
				return readError
			})

			check(t, err)
			if tc.present {
				if issuedAt == nil || !utc(*issuedAt, latest) {
					t.Fatalf("unexpected latest issue time: %v", issuedAt)
				}
			} else if issuedAt != nil {
				t.Fatal("another email supplied an issue time")
			}
		})
	}
}
