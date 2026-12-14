package verificationtests

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/registration"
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

			registrationtest.Must(t, signupErr)
			registrationtest.Must(t, verificationErr)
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
	for _, tc := range []struct {
		title         string
		same, reverse bool
	}{
		{"should reject second caller on same link", true, false},
		{"should reject first caller on same link", true, true},
		{"should retire later link when earlier wins", false, false},
		{"should retire earlier link when later wins", false, true},
	} {
		t.Run(tc.title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			winner, left, right := competingLinks(t, fixture, tc.same, tc.reverse)
			before := fixture.Read(t)

			results := fixture.Pair(t, registrationtest.Verify(left), registrationtest.Verify(right), registrationtest.Blocked)

			wantSingleWinner(t, fixture, before, winner, results)
		})
	}
}

func TestShouldSerializeRegistrationWithVerification(t *testing.T) {
	t.Run("should delete both links after signup", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		token := fixture.Seed(t, fixture.Input, link)
		before := fixture.Read(t)
		fixture.Advance(registrationtest.Cooldown)
		register := registrationtest.Register(fixture.Input.Email)
		verify := registrationtest.Verify(registrationtest.CredentialsInput(token, fixture.Input))

		results := fixture.Pair(t, register, verify, registrationtest.Blocked)

		registrationtest.Both(t, results)
		fixture.Starts(t, 1)
		event := wantCreated(t, fixture, before, fixture.Input)
		fixture.Expect(t, event, registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.LinkQueued, 0))
	})
	t.Run("should queue only notice after verification", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		token := fixture.Seed(t, fixture.Input, link)
		before := fixture.Read(t)
		fixture.Advance(registrationtest.Cooldown)
		first := registrationtest.Verify(registrationtest.CredentialsInput(token, fixture.Input))
		second := registrationtest.Register(fixture.Input.Email)

		results := fixture.Pair(t, first, second, registrationtest.Blocked)

		registrationtest.Both(t, results)
		fixture.Starts(t, 1)
		saved, want, event := createdAccount(t, fixture, before, fixture.Input)
		fixture.Notice(t, want)
		fixture.Expect(t, event, registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.Queued, saved.Users[0].ID))
	})
}

func TestShouldSerializePurgeWithRegistration(t *testing.T) {
	for title, purgeFirst := range map[string]bool{"should issue fresh link after purge": true, "should retain fresh link during purge": false} {
		t.Run(title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			fixture.Seed(t, fixture.Input, link)
			before := fixture.Read(t)
			before.Tokens = nil
			fixture.Advance(afterExpiry)
			issuer, purger := registrationRace(t, fixture, purgeFirst)
			register := func(ctx context.Context) (int64, error) { return 0, issuer.Register(ctx, fixture.Input.Email) }

			results := registrationtest.Race(t, register, purger.PurgeExpired, noBarrier)

			wantFreshLink(t, fixture, before, results)
		})
	}
}

func TestShouldSerializePurgeWithVerification(t *testing.T) {
	for _, tc := range []struct {
		title                string
		expiring, purgeFirst bool
		count                int64
		reason               string
	}{
		{"should reject expiring link removed by purge", true, true, 1, missing},
		{"should skip locked expiring link", true, false, 0, registrationtest.Expired},
		{"should create account after purging older link", false, true, 1, ""},
		{"should purge nothing after account creation", false, false, 0, ""},
	} {
		t.Run(tc.title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			token := fixture.Seed(t, fixture.Input, link)
			if !tc.expiring {
				fixture.Advance(secondIssue)
				token = fixture.Seed(t, fixture.Input, link)
				fixture.Advance(afterExpiry - secondIssue)
			}
			want := afterAttempt(t, fixture, token)
			input := registrationtest.CredentialsInput(token, fixture.Input)
			service, purger, ready, ctx := verificationRace(t, fixture, tc.expiring, tc.purgeFirst)

			results := registrationtest.Race(t, func(ctx context.Context) (int64, error) {
				err := service.Verify(ctx, input)
				if !tc.expiring && !tc.purgeFirst {
					close(ready)
				}
				return 0, err
			}, purger.PurgeExpired, noBarrier)

			wantRacePurge(t, fixture, ctx, results[1], tc.count)
			if tc.expiring {
				registrationtest.WantError(t, results[0].Err, registration.ErrInvalidToken)
				if tc.purgeFirst {
					want.Tokens = nil
				}
				wantSnapshot(t, fixture, want)
				fixture.Expect(t, registrationtest.Purged(tc.count), registrationtest.Refused(registrationtest.VerificationBad, tc.reason, 0))
				return
			}
			registrationtest.Must(t, results[0].Err)
			event := wantCreated(t, fixture, want, fixture.Input)
			fixture.Expect(t, registrationtest.Purged(tc.count), event)
		})
	}
}
