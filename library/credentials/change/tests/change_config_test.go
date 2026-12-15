package changetests

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/change"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func TestShouldHideSecrets(t *testing.T) {
	const hidden = "[redacted]"
	fixture := credentialstest.NewFixture(t)
	fixture.Seed(t)
	fixture.Change.NoticeLifetime = noticeLifetime
	logger := slog.New(slog.NewJSONHandler(&fixture.Logs, nil))
	fixture.Logs.Reset()

	logger.InfoContext(t.Context(), "credentials", "config", fixture.Change, "input", changeInput(fixture))

	var record struct{ Config, Input string }
	if err := json.Unmarshal(fixture.Logs.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record.Config != hidden || record.Input != hidden {
		t.Error("config and input must both be redacted")
	}
}

func TestShouldRejectInvalidSettings(t *testing.T) {
	const (
		missingStore  = "change: missing credential store"
		missingHasher = "change: missing password hasher"
	)
	fixture := credentialstest.NewFixture(t)
	for _, setting := range []struct {
		name    string
		edit    func(*change.Config)
		message string
	}{
		{"should reject config when missing store", func(config *change.Config) { config.Store = nil }, missingStore},
		{"should reject config when missing hasher", func(config *change.Config) { config.Passwords = nil }, missingHasher},
		{"should reject config when missing policy", func(config *change.Config) { config.Policy = nil }, "change: missing password policy"},
		{"should reject notice lifetime when below one second", func(config *change.Config) { config.NoticeLifetime = time.Second - time.Nanosecond }, "change: NoticeLifetime requires at least one second"},
		{"should reject short hash key", func(config *change.Config) { config.TokenHashKey = config.TokenHashKey[:opaquetoken.MinKeyBytes-1] }, "opaquetoken: key requires 32 bytes or more"},
	} {
		t.Run(setting.name, func(t *testing.T) {
			config := fixture.Change
			setting.edit(&config)

			service, err := change.NewService(config)

			wantInvalidConfig(t, service, err, setting.message)
		})
	}
}

func wantInvalidConfig(t *testing.T, service *change.Service, err error, message string) {
	t.Helper()
	if service != nil || err == nil || err.Error() != message {
		t.Errorf("NewService returned service=%t, error=%v, want nil service and %q", service != nil, err, message)
	}
}

func TestShouldUseSystemDefaults(t *testing.T) {
	fixture := credentialstest.NewFixture(t)
	fixture.Seed(t)
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(fixture.Change.Logger)
	fixture.Change.Logger = nil
	fixture.Change.Now = nil
	fixture.Logs.Reset()
	service := fixture.ChangeService(t)
	start := time.Now().UTC().Truncate(time.Microsecond)

	err := service.Change(t.Context(), changeInput(fixture))

	end := time.Now().UTC().Truncate(time.Microsecond)
	wantChanged(t, fixture, err)
	rows := postgresstoretest.ReadOutboxRows(t, fixture.Pool)
	if len(rows) != 1 || rows[0].Kind != outbox.KindPasswordChanged || rows[0].CreatedAt.Before(start) || rows[0].CreatedAt.After(end) {
		t.Error("expected one notice stamped during Change")
	}
}

func TestShouldRequireInitialization(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, receiver := range []struct {
		name    string
		service *change.Service
	}{{"nil", nil}, {"zero", &change.Service{}}} {
		t.Run("should reject call when service is "+receiver.name, func(t *testing.T) {
			service := receiver.service

			err := service.Change(ctx, change.Input{})

			credentialstest.WantError(t, err, credentials.ErrUninitialized)
		})
	}
}

func TestShouldHonorNoticeLifetime(t *testing.T) {
	const customLifetime = time.Second
	fixture, before := prepareChange(t)
	fixture.Change.NoticeLifetime = customLifetime
	service := fixture.ChangeService(t)

	err := service.Change(t.Context(), changeInput(fixture))

	wantKeptSession(t, fixture, before, err, customLifetime)
}
