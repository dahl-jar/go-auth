package sessiontests

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/session"
)

func TestShouldLogSessionEvents(t *testing.T) {
	t.Run("should stay silent for an unknown owner", func(t *testing.T) {
		fixture := verifiedFixture(t)

		err := fixture.service.RevokeAll(t.Context(), fixture.userID+1)

		testlogs.Must(t, err)
		fixture.wantSilent(t)
	})
}

func TestShouldRedactSessionRecords(t *testing.T) {
	t.Parallel()
	const userMarker = "hash-marker"
	const tokenMarker = "synthetic-digest"
	const replacement = "[redacted]"

	type logEvent struct {
		key     string
		message string
		marker  string
	}
	userEvent := logEvent{key: "user", message: "user loaded", marker: userMarker}
	tokenEvent := logEvent{key: "token", message: "token issued", marker: tokenMarker}

	jsonLogger := func(logs *bytes.Buffer) *slog.Logger { return testlogs.NewJSONLogger(logs, slog.LevelInfo) }
	textLogger := func(logs *bytes.Buffer) *slog.Logger { return slog.New(slog.NewTextHandler(logs, nil)) }
	wantJSON := func(t *testing.T, logs *bytes.Buffer, event logEvent) {
		t.Helper()
		testlogs.WantLines(t, logs.Bytes(), testlogs.InOrder, testlogs.Line{"level": "INFO", "msg": event.message, event.key: replacement})
	}
	wantText := func(t *testing.T, logs *bytes.Buffer, event logEvent) {
		t.Helper()
		if !strings.HasSuffix(logs.String(), ` msg="`+event.message+`" `+event.key+"="+replacement+"\n") {
			t.Errorf("want message and redacted %s in text log", event.key)
		}
	}

	user := session.StoredUser{PasswordHash: userMarker}
	token := session.NewRefreshToken{TokenHash: tokenMarker}
	for _, tc := range []struct {
		name      string
		event     logEvent
		record    any
		newLogger func(*bytes.Buffer) *slog.Logger
		want      func(*testing.T, *bytes.Buffer, logEvent)
	}{
		{"should redact stored user value in JSON", userEvent, user, jsonLogger, wantJSON},
		{"should redact stored user pointer in JSON", userEvent, &user, jsonLogger, wantJSON},
		{"should redact stored user value in text", userEvent, user, textLogger, wantText},
		{"should redact stored user pointer in text", userEvent, &user, textLogger, wantText},
		{"should redact refresh token value in JSON", tokenEvent, token, jsonLogger, wantJSON},
		{"should redact refresh token pointer in JSON", tokenEvent, &token, jsonLogger, wantJSON},
		{"should redact refresh token value in text", tokenEvent, token, textLogger, wantText},
		{"should redact refresh token pointer in text", tokenEvent, &token, textLogger, wantText},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := tc.newLogger(&logs)

			logger.InfoContext(t.Context(), tc.event.message, slog.Any(tc.event.key, tc.record))

			testlogs.WantNoSecrets(t, logs.Bytes(), nil, tc.event.marker)
			tc.want(t, &logs, tc.event)
		})
	}
}
