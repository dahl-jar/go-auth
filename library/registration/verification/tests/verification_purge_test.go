package verificationtests

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
)

func TestShouldPurgeExpiredLinks(t *testing.T) {
	for _, testCase := range []struct {
		title string
		age   time.Duration
		count int64
	}{
		{"should keep both before expiry", registrationtest.Day - time.Microsecond, 0},
		{"should delete one at expiry", registrationtest.Day, 1},
	} {
		t.Run(testCase.title, func(t *testing.T) {
			fixture, before := purgeBatch(t, testCase.age)
			t.Run("should respect the remaining batch", func(t *testing.T) {
				want := before
				if testCase.count == 1 {
					want = afterPurge(before)
				}
				service := fixture.NewVerification(t, nil)

				count, err := service.PurgeExpired(t.Context())

				wantPurge(t, fixture, count, err, testCase.count)
				wantSnapshot(t, fixture, want)
			})
		})
	}
}

func TestShouldReturnStoreErrors(t *testing.T) {
	t.Run("should return closed pool on purge", func(t *testing.T) {
		fixture, service, closedErr := closedPool(t)

		count, err := service.PurgeExpired(t.Context())

		wantClosedPool(t, fixture, err, closedErr)
		wantZeroCount(t, count)
	})
	t.Run("should return closed pool on verification", func(t *testing.T) {
		fixture, service, closedErr := closedPool(t)
		input := registrationtest.CredentialsInput(rand.Text(), fixture.Input)

		err := service.Verify(t.Context(), input)

		wantClosedPool(t, fixture, err, closedErr)
	})
	for field, query := range map[string]string{"username": registrationtest.RenameUsername} {
		t.Run("should return missing "+field+" column", func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			token := fixture.Seed(t, fixture.Input, link)
			input := registrationtest.CredentialsInput(token, fixture.Input)
			service := fixture.NewVerification(t, nil)
			fixture.Exec(t, query)

			err := service.Verify(t.Context(), input)

			registrationtest.DatabaseError(t, err, registrationtest.ColumnCode)
			fixture.Starts(t, 0)
			fixture.Expect(t)
		})
	}
	t.Run("should return cancellation without deleting links", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		fixture.Seed(t, fixture.Input, link)
		fixture.Advance(registrationtest.Day)
		before := fixture.Read(t)
		service := fixture.NewVerification(t, nil)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		count, err := service.PurgeExpired(ctx)

		testlogs.WantError(t, err, context.Canceled)
		wantZeroCount(t, count)
		fixture.Expect(t)
		wantSnapshot(t, fixture, before)
	})
}
