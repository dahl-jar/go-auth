package verificationtests

import (
	"crypto/rand"
	"testing"

	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
)

func TestShouldPurgeExpiredLinks(t *testing.T) {
	for _, title := range []string{"should delete one at expiry"} {
		t.Run(title, func(t *testing.T) {
			fixture, before := purgeBatch(t)
			t.Run("should respect the remaining batch", func(t *testing.T) {
				want := afterPurge(before)
				service := fixture.NewVerification(t, nil)

				count, err := service.PurgeExpired(t.Context())

				wantPurge(t, fixture, count, err)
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
}
