package sessiontests

import (
	"bytes"
	"log/slog"
	"strconv"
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
	userMarker        = "hash-marker"
	tokenMarker       = "synthetic-digest"
	loginPassword     = "password-marker"
	grantAccessToken  = "access-marker"
	grantRefreshToken = "refresh-marker"
	recordKey         = "record"
	replacement       = "[redacted]"
)

type logEvent struct {
	key     string
	message string
}

type logCase struct {
	name      string
	event     logEvent
	record    any
	newLogger func(*bytes.Buffer) *slog.Logger
	want      func(*testing.T, *bytes.Buffer, logEvent)
}

func sessionLogCases() (session.Config, []logCase) {
	user := session.StoredUser{PasswordHash: userMarker}
	token := session.NewRefreshToken{TokenHash: tokenMarker}
	config := session.Config{TokenHashKey: []byte("key-marker")}
	input := session.LoginInput{Password: loginPassword}
	grant := session.Grant{AccessToken: grantAccessToken, RefreshToken: grantRefreshToken}
	userEvent := logEvent{"user", "user loaded"}
	tokenEvent := logEvent{"token", "token issued"}

	var cases []logCase
	for _, record := range []struct {
		name  string
		event logEvent
		value any
	}{
		{"stored user value", userEvent, user},
		{"stored user pointer", userEvent, &user},
		{"refresh token value", tokenEvent, token},
		{"refresh token pointer", tokenEvent, &token},
		{"config value", logEvent{recordKey, "config"}, config},
		{"config pointer", logEvent{recordKey, "config pointer"}, &config},
		{"login input value", logEvent{recordKey, "input"}, input},
		{"login input pointer", logEvent{recordKey, "input pointer"}, &input},
		{"grant value", logEvent{recordKey, "grant"}, grant},
		{"grant pointer", logEvent{recordKey, "grant pointer"}, &grant},
	} {
		name := "should redact " + record.name + " in "
		cases = append(cases,
			logCase{name + "JSON", record.event, record.value, jsonLogger, wantJSON},
			logCase{name + "text", record.event, record.value, textLogger, wantText},
		)
	}
	return config, cases
}

func jsonLogger(logs *bytes.Buffer) *slog.Logger {
	return testlogs.NewJSONLogger(logs, slog.LevelInfo)
}

func textLogger(logs *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(logs, nil))
}

func wantJSON(t *testing.T, logs *bytes.Buffer, event logEvent) {
	t.Helper()
	testlogs.WantLines(t, logs.Bytes(), testlogs.InOrder, testlogs.Line{"level": "INFO", "msg": event.message, event.key: replacement})
}

func wantText(t *testing.T, logs *bytes.Buffer, event logEvent) {
	t.Helper()
	message := event.message
	if strings.Contains(message, " ") {
		message = strconv.Quote(message)
	}
	want := "level=INFO msg=" + message + " " + event.key + "=" + replacement + "\n"
	_, line, found := strings.Cut(logs.String(), " ")
	if !found || line != want {
		t.Errorf("want text log after timestamp %q, got %q", want, line)
	}
}
