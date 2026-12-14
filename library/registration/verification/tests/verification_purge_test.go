package verificationtests

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
)

func TestShouldPurgeExpiredLinks(t *testing.T) {
	for _, tc := range []struct {
		title string
		age   time.Duration
		prior int
		count int64
	}{
		{"should keep both before expiry", registrationtest.Day - time.Microsecond, 0, 0},
		{"should delete one at expiry", registrationtest.Day, 0, 1},
		{"should delete remaining link", registrationtest.Day, 1, 1},
		{"should return zero after final batch", registrationtest.Day, registrationtest.Contenders, 0},
	} {
		t.Run(tc.title, func(t *testing.T) {
			fixture, before := purgeBatch(t, tc.age)
			setupService := fixture.NewVerification(t, nil)
			for range tc.prior {
				t.Run("should purge one prior batch", func(t *testing.T) {
					ctx := t.Context()

					count, err := setupService.PurgeExpired(ctx)

					wantPurge(t, fixture, count, err, 1)
				})
			}
			t.Run("should respect the remaining batch", func(t *testing.T) {
				want := afterPurge(before, tc.prior+int(tc.count))
				service := fixture.NewVerification(t, nil)

				count, err := service.PurgeExpired(t.Context())

				wantPurge(t, fixture, count, err, tc.count)
				wantSnapshot(t, fixture, want)
			})
		})
	}
}

func TestShouldProtectLiveLinks(t *testing.T) {
	t.Run("should purge only the expired link", func(t *testing.T) {
		fixture, _, want := liveLink(t)
		service := fixture.NewVerification(t, nil)

		count, err := service.PurgeExpired(t.Context())

		wantPurge(t, fixture, count, err, 1)
		wantSnapshot(t, fixture, want)
	})
	t.Run("should create account with surviving link", func(t *testing.T) {
		fixture, token, want := liveLink(t)
		t.Run("should remove the expired sibling", func(t *testing.T) {
			service := fixture.NewVerification(t, nil)

			count, err := service.PurgeExpired(t.Context())

			wantPurge(t, fixture, count, err, 1)
			wantSnapshot(t, fixture, want)
		})
		t.Run("should accept the live link", func(t *testing.T) {
			service := fixture.NewVerification(t, nil)
			input := registrationtest.CredentialsInput(token, fixture.Input)

			err := service.Verify(t.Context(), input)

			wantSuccess(t, fixture, err, want, fixture.Input)
		})
	})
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
	for field, query := range map[string]string{"username": registrationtest.RenameUsername, "digest": registrationtest.RenameDigest} {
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

		registrationtest.WantError(t, err, context.Canceled)
		wantZeroCount(t, count)
		fixture.Expect(t)
		wantSnapshot(t, fixture, before)
	})
}
