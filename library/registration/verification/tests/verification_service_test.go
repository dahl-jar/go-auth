package verificationtests

import (
	"context"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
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

	testlogs.Must(t, err)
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

			wantPrivate(t, fixture, err, input.Token, input.Username, input.Password, fixture.Input.Email, want.Tokens[0].Email, want.Tokens[0].Digest)
			wantRefusal(t, fixture, err, registration.ErrInvalidUsername, "invalid username", want)
		})
	}
}

func TestShouldReturnPasswordErrors(t *testing.T) {
	for _, kind := range []string{"short", "hook", "bcrypt"} {
		t.Run("should return "+kind+" error unchanged", func(t *testing.T) {
			fixture, input, expected := passwordCase(t, kind)
			want := afterAttempt(t, fixture, input.Token)
			service := fixture.NewVerification(t, nil)

			err := service.Verify(t.Context(), input)

			if kind == "short" {
				wantPrivate(t, fixture, err, input.Token, input.Username, input.Password, fixture.Input.Email, want.Users[0].Email, want.Users[0].Hash, want.Tokens[0].Email, want.Tokens[0].Digest)
			}
			wantPasswordError(t, fixture, err, expected, want, kind)
		})
	}
}

func TestShouldRefuseInvalidTokens(t *testing.T) {
	for size, reason := range map[int]string{0: "empty token", maxToken + 1: "token too long"} {
		t.Run("should reject "+reason+" before lookup", func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			service := fixture.NewVerification(t, nil)
			fixture.Pool.Close()
			input := verification.VerifyInput{Token: strings.Repeat("x", size), Username: shortName, Password: shortPassword}

			err := service.Verify(t.Context(), input)

			wantPrivate(t, fixture, err, input.Token, input.Username, input.Password)
			testlogs.WantError(t, err, registration.ErrInvalidToken)
			fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, reason, 0))
			fixture.Starts(t, 0)
		})
	}
	for _, testCase := range []struct {
		title, reason string
		age           time.Duration
		reserved      bool
	}{
		{"should reject unknown token before invalid credentials", "token not found or account exists", 0, false},
		{"should reject at expiry token before invalid credentials", registrationtest.Expired, registrationtest.Day, false},
		{"should reject past expiry token before invalid credentials", registrationtest.Expired, registrationtest.Day + time.Microsecond, false},
		{"should reject past expiry token before reserved name", registrationtest.Expired, registrationtest.Day + time.Microsecond, true},
	} {
		t.Run(testCase.title, func(t *testing.T) {
			fixture, input, want := invalidToken(t, testCase.age)
			if testCase.reserved {
				input.Username, input.Password = strings.ToUpper(fixture.Input.Username), fixture.Input.Password
			}
			store := &registrationtest.Store{}
			service := fixture.NewVerification(t, store)

			err := service.Verify(t.Context(), input)

			if store.CheckedUsername {
				t.Fatal("checked username for an invalid token")
			}
			wantPrivateInvalidToken(t, fixture, err, input, want)
			wantRefusal(t, fixture, err, registration.ErrInvalidToken, testCase.reason, want)
		})
	}
	t.Run("should reject link expiring after hashing", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		token := fixture.Seed(t, fixture.Input, link)
		want := afterAttempt(t, fixture, token)
		store := &registrationtest.Store{BeforeTransaction: func(context.Context) error { fixture.Clock.Advance(registrationtest.Day); return nil }}
		service := fixture.NewVerification(t, store)
		input := registrationtest.CredentialsInput(token, fixture.Input)

		err := service.Verify(t.Context(), input)

		testlogs.WantError(t, err, registration.ErrInvalidToken)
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
}
