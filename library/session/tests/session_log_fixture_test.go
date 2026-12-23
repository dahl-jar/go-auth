package sessiontests

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/session"
)

func (fixture *sessionFixture) secrets(t *testing.T, grants ...session.Grant) []string {
	t.Helper()
	secrets := []string{fixture.user.Username, fixture.input.Password}
	for _, grant := range grants {
		secrets = append(secrets, grant.AccessToken, grant.RefreshToken, testrows.TokenDigest(t, fixture.config.TokenHashKey, grant.RefreshToken))
	}
	return secrets
}

const (
	recordKey   = "record"
	replacement = "[redacted]"
)

type logEvent struct {
	key     string
	message string
	want    any
}

type logCase struct {
	name      string
	event     logEvent
	record    any
	newLogger func(*bytes.Buffer) *slog.Logger
	want      func(*testing.T, *bytes.Buffer, logEvent)
}

func sessionLogCases() []logCase {
	user := session.StoredUser{PasswordHash: "hash-marker"}
	wrapped := struct{ User session.StoredUser }{user}
	token := session.NewRefreshToken{TokenHash: "synthetic-digest"}
	config := session.Config{TokenHashKey: []byte("key-marker")}
	input := session.LoginInput{Password: "password-marker"}
	grant := session.Grant{AccessToken: "access-marker", RefreshToken: "refresh-marker"}
	return []logCase{
		{"should redact stored user value in JSON", logEvent{"user", "user loaded", replacement}, user, jsonLogger, wantJSON},
		{"should redact wrapped user in JSON", logEvent{"wrapper", "nested", testlogs.Line{"User": testlogs.Line{"ID": 0, "EmailVerified": false, "CredentialVersion": 0}}}, wrapped, jsonLogger, wantJSON},
		{"should redact wrapped user in text", logEvent{"wrapper", "nested", "{User:" + replacement + "}"}, wrapped, textLogger, wantText},
		{"should redact refresh token value in JSON", logEvent{"token", "token issued", replacement}, token, jsonLogger, wantJSON},
		{"should redact config value in JSON", logEvent{recordKey, "config", replacement}, config, jsonLogger, wantJSON},
		{"should redact login input value in JSON", logEvent{recordKey, "input", replacement}, input, jsonLogger, wantJSON},
		{"should redact grant value in JSON", logEvent{recordKey, "grant", replacement}, grant, jsonLogger, wantJSON},
	}
}

func jsonLogger(logs *bytes.Buffer) *slog.Logger {
	return testlogs.NewJSONLogger(logs, slog.LevelInfo)
}

func textLogger(logs *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(logs, nil))
}

func wantJSON(t *testing.T, logs *bytes.Buffer, event logEvent) {
	t.Helper()
	testlogs.WantLines(t, logs.Bytes(), testlogs.InOrder, testlogs.Line{"level": "INFO", "msg": event.message, event.key: event.want})
}

func wantText(t *testing.T, logs *bytes.Buffer, event logEvent) {
	t.Helper()
	want := fmt.Sprintf("level=INFO msg=%s %s=%v\n", event.message, event.key, event.want)
	_, line, found := strings.Cut(logs.String(), " ")
	if !found || line != want {
		t.Errorf("want text log after timestamp %q, got %q", want, line)
	}
}
