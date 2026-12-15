package resettests

import (
	"context"
	"log/slog"
	"math"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func TestShouldHideSecrets(t *testing.T) {
	fixture := credentialstest.NewFixture(t)
	fixture.Seed(t)
	hash, err := fixture.Reset.Passwords.Hash(t.Context(), fixture.Old)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []slog.LogValuer{fixture.Reset, reset.Input{Token: fixture.Link(t, credentialstest.OwnerEmail), NewPassword: fixture.New}, credentials.StoredUser{ID: fixture.UserID, Email: credentialstest.OwnerEmail, PasswordHash: hash}} {

		logged := slog.AnyValue(value).Resolve()

		if !logged.Equal(slog.StringValue("[redacted]")) {
			t.Errorf("%T was not redacted", value)
		}
	}
}

type setting struct {
	name string
	edit func(*reset.Config)
	want string
}

func (test setting) apply(config reset.Config) reset.Config {
	test.edit(&config)
	return config
}

func wantConfig(t *testing.T, service *reset.Service, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil || service == nil {
			t.Fatalf("valid configuration rejected: %v", err)
		}
		return
	}
	if service != nil || err == nil || err.Error() != want {
		t.Fatalf("service present = %t, error = %v, want nil service and %q", service != nil, err, want)
	}
}

func TestShouldRejectInvalidSettings(t *testing.T) {
	fixture := credentialstest.NewFixture(t)
	for _, test := range []setting{
		{"store", func(config *reset.Config) { config.Store = nil }, "reset: missing credential store"},
		{"hasher", func(config *reset.Config) { config.Passwords = nil }, "reset: missing password hasher"},
		{"policy", func(config *reset.Config) { config.Policy = nil }, "reset: missing password policy"},
	} {
		t.Run("should require "+test.name+" when absent", func(t *testing.T) {
			config := test.apply(fixture.Reset)

			service, err := reset.NewService(config)

			wantConfig(t, service, err, test.want)
		})
	}
}

func TestShouldBoundSettings(t *testing.T) {
	const belowSecond = time.Second - time.Nanosecond
	const maxAttempts = math.MaxInt32 - 1
	fixture := credentialstest.NewFixture(t)
	for _, test := range []setting{
		{"should accept minimum settings", func(config *reset.Config) {
			config.TokenLifetime = time.Second
			config.RequestCooldown = time.Second
			config.NoticeLifetime = time.Second
			config.MinDuration = time.Millisecond
			config.PurgeBatch = 1
			config.MaxResetAttempts = 1
		}, ""},
		{"should reject short lifetime", func(config *reset.Config) { config.TokenLifetime = belowSecond }, "reset: TokenLifetime requires at least one second"},
		{"should reject short cooldown", func(config *reset.Config) { config.RequestCooldown = belowSecond }, "reset: RequestCooldown requires at least one second"},
		{"should reject short notice", func(config *reset.Config) { config.NoticeLifetime = belowSecond }, "reset: NoticeLifetime requires at least one second"},
		{"should reject cooldown beyond expiry", func(config *reset.Config) { config.TokenLifetime = time.Second; config.RequestCooldown = shortCooldown }, "reset: TokenLifetime requires at least RequestCooldown"},
		{"should reject short wait", func(config *reset.Config) { config.MinDuration = time.Millisecond - time.Nanosecond }, "reset: MinDuration requires at least one millisecond"},
		{"should reject negative batch", func(config *reset.Config) { config.PurgeBatch = -1 }, "reset: PurgeBatch requires at least one token"},
		{"should reject negative attempts", func(config *reset.Config) { config.MaxResetAttempts = -1 }, "reset: MaxResetAttempts requires at least one attempt"},
		{"should accept maximum attempts", func(config *reset.Config) { config.MaxResetAttempts = maxAttempts }, ""},
		{"should reject attempts without room for overflow", func(config *reset.Config) { config.MaxResetAttempts = maxAttempts + 1 }, "reset: MaxResetAttempts exceeds 2147483646"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := test.apply(fixture.Reset)

			service, err := reset.NewService(config)

			wantConfig(t, service, err, test.want)
		})
	}
}

func TestShouldRejectInvalidKeys(t *testing.T) {
	const shortKey = 31
	fixture := credentialstest.NewFixture(t)
	t.Run("should reject short hash key", func(t *testing.T) {
		config := fixture.Reset
		config.TokenHashKey = config.TokenHashKey[:shortKey]

		service, err := reset.NewService(config)

		wantConfig(t, service, err, "opaquetoken: key requires 32 bytes or more")
	})
	t.Run("should reject short seal key", func(t *testing.T) {
		config := fixture.Reset
		config.TokenSealKeys = [][]byte{config.TokenSealKeys[0][:shortKey]}

		service, err := reset.NewService(config)

		wantConfig(t, service, err, "opaquetoken: seal key requires exactly 32 bytes")
	})
}

func TestShouldUseSystemDefaults(t *testing.T) {
	fixture := seeded(t)
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(fixture.Reset.Logger)
	fixture.Reset.Now = nil
	fixture.Reset.Logger = nil
	service := fixture.ResetService(t)
	start := time.Now().Truncate(time.Microsecond)

	err := service.Request(t.Context(), credentialstest.OwnerEmail)

	end := time.Now().Truncate(time.Microsecond)
	credentialstest.WantError(t, err, nil)
	fixture.WantLog(t, accepted(queued, fixture.UserID))
	rows := postgresstoretest.ReadOutboxRows(t, fixture.Pool)
	if len(rows) != 1 || rows[0].CreatedAt.Before(start) || rows[0].CreatedAt.After(end) {
		t.Fatal("expected one message timestamped during request")
	}
}

func TestShouldRequireInitialization(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, service := range []*reset.Service{nil, {}} {

		requestError := service.Request(ctx, "")
		resetError := service.Reset(ctx, reset.Input{})
		count, purgeError := service.PurgeExpired(ctx)

		for _, err := range []error{requestError, resetError, purgeError} {
			credentialstest.WantError(t, err, credentials.ErrUninitialized)
		}
		if count != 0 {
			t.Errorf("purged %d tokens, want zero", count)
		}
	}
}

func TestShouldHonorNoticeLifetime(t *testing.T) {
	const lifetime = 2 * time.Second
	fixture, before, input := prepared(t)
	fixture.Reset.NoticeLifetime = lifetime
	service := fixture.ResetService(t)

	err := service.Reset(t.Context(), input)

	wantReplacement(t, fixture, before, input, err, lifetime)
}
