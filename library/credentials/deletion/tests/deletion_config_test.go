package deletiontests

import (
	"context"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldRejectInvalidSettings(t *testing.T) {
	fixture, tooShort := credentialstest.NewFixture(t), time.Second-time.Nanosecond
	for _, setting := range []struct {
		name    string
		edit    func(*deletion.Config)
		message string
	}{
		{"should require a store", func(config *deletion.Config) { config.Store = nil }, "deletion: missing credential store"},
		{"should require a password hasher", func(config *deletion.Config) { config.Passwords = nil }, "deletion: missing password hasher"},
		{"should reject short grace period", func(config *deletion.Config) { config.GracePeriod = tooShort }, "deletion: GracePeriod requires at least one second"},
		{"should reject short notice lifetime", func(config *deletion.Config) { config.NoticeLifetime = tooShort }, "deletion: NoticeLifetime requires at least one second"},
		{"should reject a negative batch", func(config *deletion.Config) { config.PurgeBatch = -1 }, "deletion: PurgeBatch requires at least one account"},
	} {
		t.Run(setting.name, func(t *testing.T) {
			config := deletionConfig(fixture)
			setting.edit(&config)

			service, err := deletion.NewService(config)

			if service != nil || err == nil || err.Error() != setting.message {
				t.Errorf("NewService returned service=%t, error=%v, want nil service and %q", service != nil, err, setting.message)
			}
		})
	}
}

func TestShouldHideSecrets(t *testing.T) {
	const hidden = "[redacted]"
	fixture := credentialstest.NewFixture(t)
	input := deletion.Input{UserID: 1, CurrentPassword: fixture.Old}
	check := credentials.PasswordCheck{CurrentPassword: fixture.Old}

	fixture.Change.Logger.InfoContext(t.Context(), "credentials", "config", deletionConfig(fixture), "input", input, "check", check)

	testlogs.WantNoSecrets(t, fixture.Logs.Bytes(), nil, fixture.Old)
	fixture.WantLog(t, testlogs.Line{"level": "INFO", "msg": "credentials", "config": hidden, "input": hidden, "check": hidden})
}

func TestShouldRequireInitialization(t *testing.T) {
	for name, service := range map[string]*deletion.Service{"nil": nil, "zero": {}} {
		t.Run("should reject deletion when service is "+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			err := service.Delete(ctx, deletion.Input{})

			testlogs.WantError(t, err, credentials.ErrUninitialized)
		})
		t.Run("should reject purge when service is "+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			count, err := service.PurgeDeleted(ctx)

			testlogs.WantError(t, err, credentials.ErrUninitialized)
			if count != 0 {
				t.Errorf("purged %d accounts, want zero", count)
			}
		})
	}
}
