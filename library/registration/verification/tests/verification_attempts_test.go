package verificationtests

import (
	"cmp"
	"context"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/registration"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
)

func TestShouldLimitVerifyAttempts(t *testing.T) {
	const (
		limit        = 3
		lowerLimit   = 1
		defaultLimit = 10
		exhausted    = "attempts used"
	)
	t.Run("should honor the last granted attempt", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		fixture.Verification.MaxVerifyAttempts = lowerLimit
		token := fixture.Seed(t, fixture.Input, link)
		input := registrationtest.CredentialsInput(token, fixture.Input)
		want := fixture.Read(t)
		second := fixture.NewVerification(t, nil)
		var refused error
		store := &registrationtest.Store{BeforeTransaction: func(ctx context.Context) error {
			refused = second.Verify(ctx, input)
			return nil
		}}
		first := fixture.NewVerification(t, store)

		err := first.Verify(t.Context(), input)

		testlogs.WantError(t, refused, registration.ErrInvalidToken)
		testlogs.Must(t, err)
		event := wantCreated(t, fixture, want, fixture.Input)
		fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, exhausted, 0), event)
	})
	for _, testCase := range []struct {
		title          string
		maximum, prior int
		reject         bool
	}{
		{"should reject a used up link after a lower limit", limit, limit, true},
		{"should cap attempts on fifth call", limit, limit + 1, true},
		{"should accept tenth attempt by default", 0, defaultLimit - 1, false},
	} {
		t.Run(testCase.title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			other, input, reserved := attemptInputs(t, fixture, testCase.maximum)
			for range min(testCase.prior, cmp.Or(testCase.maximum, defaultLimit)) {
				t.Run("should count a reserved name attempt", func(t *testing.T) {
					want := afterAttempt(t, fixture, reserved.Token)
					service := fixture.NewVerification(t, nil)

					err := service.Verify(t.Context(), reserved)

					wantPrivate(t, fixture, err, reserved.Token, reserved.Username, reserved.Password, fixture.Input.Email, other.Email, want.Users[0].Email, want.Users[0].Hash, want.Tokens[0].Email, want.Tokens[0].Digest)
					wantRefusal(t, fixture, err, registration.ErrUsernameTaken, registrationtest.Taken, want)
				})
			}
			if testCase.prior == limit+1 {
				t.Run("should count the first exhausted attempt", func(t *testing.T) {
					want := afterAttempt(t, fixture, input.Token)
					service := fixture.NewVerification(t, nil)

					err := service.Verify(t.Context(), input)

					wantRefusal(t, fixture, err, registration.ErrInvalidToken, exhausted, want)
				})
			}
			want := fixture.Read(t)
			service := fixture.NewVerification(t, nil)
			if testCase.prior == limit {
				t.Run("should reject under the lower limit", func(t *testing.T) {
					fixture.Verification.MaxVerifyAttempts = lowerLimit
					lower := fixture.NewVerification(t, nil)

					err := lower.Verify(t.Context(), input)

					testlogs.WantError(t, err, registration.ErrInvalidToken)
					fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, exhausted, 0))
				})
			}
			if testCase.reject {
				t.Run("should reject at the attempt cap", func(t *testing.T) {
					want.Tokens[0].Attempts = limit + 1

					err := service.Verify(t.Context(), input)

					wantRefusal(t, fixture, err, registration.ErrInvalidToken, exhausted, want)
				})
				return
			}
			t.Run("should create the account", func(t *testing.T) {
				ctx := t.Context()

				err := service.Verify(ctx, input)

				wantSuccess(t, fixture, err, want, other)
			})
		})
	}
}
