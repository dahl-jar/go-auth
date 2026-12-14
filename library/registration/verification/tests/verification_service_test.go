package verificationtests

import (
	"context"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/registration"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

func TestShouldRejectInvalidSettings(t *testing.T) {
	fixture := registrationtest.NewFixture(t)
	for _, tc := range []struct {
		name, want string
		change     func(*verification.Config)
	}{
		{"should reject a missing store", "verification: missing registration store", func(config *verification.Config) { config.Store = nil }},
		{"should reject a missing hasher", "verification: missing password hasher", func(config *verification.Config) { config.Passwords = nil }},
		{"should reject a missing policy", "verification: missing password policy", func(config *verification.Config) { config.Policy = nil }},
		{"should reject a short key", "opaquetoken: key requires 32 bytes or more", func(config *verification.Config) {
			config.TokenHashKey = config.TokenHashKey[:opaquetoken.MinKeyBytes-1]
		}},
		{"should reject a negative batch", "verification: PurgeBatch requires at least one link", func(config *verification.Config) { config.PurgeBatch = -1 }},
		{"should reject a negative limit", "verification: MaxVerifyAttempts requires at least one attempt", func(config *verification.Config) { config.MaxVerifyAttempts = -1 }},
		{"should reject a limit without room for exhaustion", "verification: MaxVerifyAttempts exceeds 2147483646", func(config *verification.Config) { config.MaxVerifyAttempts = math.MaxInt32 }},
		{"should accept the maximum limit", "", func(config *verification.Config) { config.MaxVerifyAttempts = math.MaxInt32 - 1 }},
		{"should accept minimum settings", "", func(config *verification.Config) { config.PurgeBatch, config.MaxVerifyAttempts = 1, 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := fixture.Verification
			tc.change(&config)

			service, err := verification.NewService(config)

			wantService(t, service, err, tc.want)
			fixture.Expect(t)
		})
	}
}

func TestShouldRejectUninitializedService(t *testing.T) {
	for name, service := range map[string]*verification.Service{"nil": nil, "zero": {}} {
		t.Run("should reject verification on "+name+" service", func(t *testing.T) {
			input := verification.VerifyInput{}

			err := service.Verify(t.Context(), input)

			wantUninitialized(t, err)
		})
		t.Run("should reject purge on "+name+" service", func(t *testing.T) {
			ctx := t.Context()

			count, err := service.PurgeExpired(ctx)

			wantUninitialized(t, err)
			wantZeroCount(t, count)
		})
	}
}

func TestShouldUseDefaults(t *testing.T) {
	fixture, store, service := defaultService(t)

	count, err := service.PurgeExpired(t.Context())

	registrationtest.Must(t, err)
	if count != 0 || store.Limit != defaultBatch {
		t.Fatalf("purge count=%d limit=%d", count, store.Limit)
	}
	fixture.Expect(t, registrationtest.Purged(0))
	wantSnapshot(t, fixture, registrationtest.Snapshot{})
}

func TestShouldRejectInvalidInput(t *testing.T) {
	for label, name := range map[string]string{"short": shortName, "long": strings.Repeat("x", maxName+1), "spaced": "a b", "newline": "abc\n", "non-ASCII": "åbc"} {
		t.Run("should reject "+label+" name before password", func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			token := fixture.Seed(t, fixture.Input, link)
			input := verification.VerifyInput{Token: token, Username: name, Password: shortPassword}
			want := afterAttempt(t, fixture, token)
			service := fixture.NewVerification(t, nil)

			err := service.Verify(t.Context(), input)

			wantRefusal(t, fixture, err, registration.ErrInvalidUsername, invalidName, want)
		})
	}
}

func TestShouldReturnPasswordErrors(t *testing.T) {
	for _, kind := range []string{"short", "long", "common", "hook", "bcrypt"} {
		t.Run("should return "+kind+" error unchanged", func(t *testing.T) {
			fixture, input, expected := passwordCase(t, kind)
			want := afterAttempt(t, fixture, input.Token)
			service := fixture.NewVerification(t, nil)

			err := service.Verify(t.Context(), input)

			wantPasswordError(t, fixture, err, expected, want, kind)
		})
	}
}

func TestShouldRejectReservedNames(t *testing.T) {
	for _, state := range []string{registrationtest.Verified, registrationtest.Deleted} {
		t.Run("should reserve name of "+state+" user", func(t *testing.T) {
			fixture, input := reservedName(t, state)
			want := afterAttempt(t, fixture, input.Token)
			service := fixture.NewVerification(t, nil)

			err := service.Verify(t.Context(), input)

			wantRefusal(t, fixture, err, registration.ErrUsernameTaken, registrationtest.Taken, want)
		})
	}
}

func TestShouldRetryVerification(t *testing.T) {
	for _, reason := range []string{invalidName, badPassword, registrationtest.Taken} {
		t.Run("should create account after "+reason, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			fixture.Seed(t, fixture.Input, registrationtest.Verified)
			other := registrationtest.Other()
			token := fixture.Seed(t, other, link)
			input := registrationtest.CredentialsInput(token, other)

			t.Run("should refuse the first attempt", func(t *testing.T) {
				invalid, expected := invalidRetry(input, reason)
				want := afterAttempt(t, fixture, token)
				service := fixture.NewVerification(t, nil)

				err := service.Verify(t.Context(), invalid)

				wantRefusal(t, fixture, err, expected, reason, want)
			})
			t.Run("should accept corrected credentials", func(t *testing.T) {
				before := fixture.Read(t)
				service := fixture.NewVerification(t, nil)

				err := service.Verify(t.Context(), input)

				wantSuccess(t, fixture, err, before, other)
			})
		})
	}
}

func TestShouldRefuseInvalidTokens(t *testing.T) {
	for size, reason := range map[int]string{0: "empty token", maxToken + 1: tooLong} {
		t.Run("should reject "+reason+" before lookup", func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			service := fixture.NewVerification(t, nil)
			fixture.Pool.Close()
			input := verification.VerifyInput{Token: strings.Repeat("x", size), Username: shortName, Password: shortPassword}

			err := service.Verify(t.Context(), input)

			registrationtest.WantError(t, err, registration.ErrInvalidToken)
			fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, reason, 0))
			fixture.Starts(t, 0)
		})
	}
	for _, tc := range []struct {
		state, reason string
		age           time.Duration
	}{
		{"unknown", unavailable, 0},
		{"used", unavailable, 0},
		{"at expiry", registrationtest.Expired, registrationtest.Day},
		{"past expiry", registrationtest.Expired, registrationtest.Day + time.Microsecond},
		{registrationtest.Verified, unavailable, 0},
		{registrationtest.Deleted, unavailable, 0},
	} {
		for label, taken := range map[string]bool{"invalid credentials": false, "reserved name": true} {
			t.Run("should reject "+tc.state+" token before "+label, func(t *testing.T) {
				fixture, input, want := invalidToken(t, tc.state, tc.age, taken)
				store := &registrationtest.Store{}
				service := fixture.NewVerification(t, store)

				err := service.Verify(t.Context(), input)

				if store.CheckedUsername {
					t.Fatal("checked username for an invalid token")
				}
				wantRefusal(t, fixture, err, registration.ErrInvalidToken, tc.reason, want)
			})
		}
	}
	t.Run("should reject link expiring after hashing", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		token := fixture.Seed(t, fixture.Input, link)
		want := afterAttempt(t, fixture, token)
		store := &registrationtest.Store{BeforeTransaction: func(context.Context) error { fixture.Now = fixture.Now.Add(registrationtest.Day); return nil }}
		service := fixture.NewVerification(t, store)
		input := registrationtest.CredentialsInput(token, fixture.Input)

		err := service.Verify(t.Context(), input)

		registrationtest.WantError(t, err, registration.ErrInvalidToken)
		fixture.Starts(t, 1)
		fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, registrationtest.Expired, 0))
		wantSnapshot(t, fixture, want)
	})
	for title, late := range map[string]bool{"should reject owner before lock": false, "should map conflict after lock": true} {
		t.Run(title, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			token := fixture.Seed(t, fixture.Input, link)
			conflict := newOwnerConflict(t, fixture, token, late)
			service := fixture.NewVerification(t, &conflict.store)
			input := registrationtest.CredentialsInput(token, fixture.Input)

			err := service.Verify(t.Context(), input)

			conflict.wantConflict(t, fixture, err)
		})
	}
}

func TestShouldKeepInputsPrivate(t *testing.T) {
	t.Run("should redact credentials and keys on creation", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		input, before, service := privateCredentials(t, fixture)
		fixture.Verification.Logger.InfoContext(t.Context(), message, slog.Any(configKey, fixture.Verification), slog.Any(inputKey, input))

		err := service.Verify(t.Context(), input)

		wantPrivateCreation(t, fixture, err, input, before)
	})
	for _, reason := range []string{unavailable, tooLong, registrationtest.Expired, invalidName, registrationtest.Taken, badPassword} {
		t.Run("should hide inputs on "+reason, func(t *testing.T) {
			fixture, input, want, secrets, expected := privateRefusal(t, reason)
			service := fixture.NewVerification(t, nil)

			err := service.Verify(t.Context(), input)

			wantPrivate(t, fixture, err, secrets...)
			wantRefusal(t, fixture, err, expected, reason, want)
		})
	}
}
