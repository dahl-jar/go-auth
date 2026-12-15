package verificationtests

import (
	"strings"
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

func TestShouldReserveOneName(t *testing.T) {
	fixture := registrationtest.NewFixture(t)
	firstUser, secondUser, want, left, right := competingNames(t, fixture)
	first := registrationtest.Verify(registrationtest.CredentialsInput(left, firstUser))
	second := registrationtest.Verify(registrationtest.CredentialsInput(right, secondUser))

	results := fixture.Pair(t, first, second, registrationtest.Together)

	wantOneName(t, fixture, want, firstUser, secondUser, results)
}

func TestShouldVerifyOnce(t *testing.T) {
	for _, tc := range []struct {
		title, name string
		latest      bool
	}{
		{"should create account with earlier link", "A.-", false},
		{"should create account with later link", strings.Repeat("A", maxName-1) + "_", true},
	} {
		t.Run(tc.title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			hashKey, sealKeys := cloneCallerKeys(fixture)

			issuer, signupErr := signup.NewService(fixture.Signup)
			verifier, verificationErr := verification.NewService(fixture.Verification)

			testlogs.Must(t, signupErr)
			testlogs.Must(t, verificationErr)
			wantUnchangedKeys(t, fixture, hashKey, sealKeys)
			replaceCallerKeys(fixture, hashKey, sealKeys)
			fixture.Seed(t, registrationtest.Other(), link)

			var selectedToken string
			for _, label := range []string{"earlier", "later"} {
				t.Run("should issue the "+label+" link", func(t *testing.T) {
					if label == "later" {
						fixture.Advance(secondIssue)
					}
					before := fixture.Read(t)

					err := issuer.Register(t.Context(), fixture.Input.Email)

					token := wantIssued(t, fixture, before, err)
					if tc.latest == (label == "later") {
						selectedToken = token
					}
				})
			}
			t.Run("should accept the selected link", func(t *testing.T) {
				fixture.Advance(time.Second)
				before := fixture.Read(t)
				input := fixture.Input
				input.Username = tc.name
				credentials := registrationtest.CredentialsInput(selectedToken, input)

				err := verifier.Verify(t.Context(), credentials)

				wantSuccess(t, fixture, err, before, input)
			})
		})
	}
	for _, title := range []string{"should reject second caller on same link"} {
		t.Run(title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			winner, left, right := competingLinks(t, fixture)
			before := fixture.Read(t)

			results := fixture.Pair(t, registrationtest.Verify(left), registrationtest.Verify(right), registrationtest.Blocked)

			wantSingleWinner(t, fixture, before, winner, results)
		})
	}
}
