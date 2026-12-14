package verificationtests

import (
	"cmp"
	"context"
	"testing"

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

		registrationtest.WantError(t, refused, registration.ErrInvalidToken)
		registrationtest.Must(t, err)
		event := wantCreated(t, fixture, want, fixture.Input)
		fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, exhausted, 0), event)
	})
	for _, tc := range []struct {
		title                    string
		maximum, prior           int
		otherLink, reject, lower bool
	}{
		{"should reject used up link", limit, limit, false, true, false},
		{"should reject a used up link after a lower limit", limit, limit, false, true, true},
		{"should cap attempts on fifth call", limit, limit + 1, false, true, false},
		{"should accept last attempt", limit, limit - 1, false, false, false},
		{"should accept other link after exhaustion", limit, limit, true, false, false},
		{"should accept tenth attempt by default", 0, defaultLimit - 1, false, false, false},
	} {
		t.Run(tc.title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			other, input, reserved := attemptInputs(t, fixture, tc.maximum, tc.otherLink)
			for range min(tc.prior, cmp.Or(tc.maximum, defaultLimit)) {
				t.Run("should count a reserved name attempt", func(t *testing.T) {
					want := afterAttempt(t, fixture, reserved.Token)
					service := fixture.NewVerification(t, nil)

					err := service.Verify(t.Context(), reserved)

					wantRefusal(t, fixture, err, registration.ErrUsernameTaken, registrationtest.Taken, want)
				})
			}
			if tc.prior == limit+1 {
				t.Run("should count the first exhausted attempt", func(t *testing.T) {
					want := afterAttempt(t, fixture, input.Token)
					service := fixture.NewVerification(t, nil)

					err := service.Verify(t.Context(), input)

					wantRefusal(t, fixture, err, registration.ErrInvalidToken, exhausted, want)
				})
			}
			want := fixture.Read(t)
			service := fixture.NewVerification(t, nil)
			if tc.lower {
				t.Run("should reject under the lower limit", func(t *testing.T) {
					fixture.Verification.MaxVerifyAttempts = lowerLimit
					lower := fixture.NewVerification(t, nil)

					err := lower.Verify(t.Context(), input)

					registrationtest.WantError(t, err, registration.ErrInvalidToken)
					fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, exhausted, 0))
				})
			}
			if tc.reject {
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
