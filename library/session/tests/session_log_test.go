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

func TestShouldRedactStoredUser(t *testing.T) {
	t.Parallel()
	const marker = "hash-marker"
	const message = "user loaded"
	const replacement = "[redacted]"

	jsonLogger := func(logs *bytes.Buffer) *slog.Logger { return testlogs.NewJSONLogger(logs, slog.LevelInfo) }
	textLogger := func(logs *bytes.Buffer) *slog.Logger { return slog.New(slog.NewTextHandler(logs, nil)) }
	wantJSON := func(t *testing.T, logs *bytes.Buffer) {
		t.Helper()
		testlogs.WantLines(t, logs.Bytes(), testlogs.InOrder, testlogs.Line{"level": "INFO", "msg": message, "user": replacement})
	}
	wantText := func(t *testing.T, logs *bytes.Buffer) {
		t.Helper()
		if !strings.HasSuffix(logs.String(), ` msg="`+message+`" user=`+replacement+"\n") {
			t.Error("want message and redacted user in text log")
		}
	}

	user := session.StoredUser{PasswordHash: marker}
	for _, tc := range []struct {
		name      string
		user      any
		newLogger func(*bytes.Buffer) *slog.Logger
		want      func(*testing.T, *bytes.Buffer)
	}{
		{"should redact value in JSON", user, jsonLogger, wantJSON},
		{"should redact pointer in JSON", &user, jsonLogger, wantJSON},
		{"should redact value in text", user, textLogger, wantText},
		{"should redact pointer in text", &user, textLogger, wantText},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := tc.newLogger(&logs)

			logger.InfoContext(t.Context(), message, slog.Any("user", tc.user))

			testlogs.WantNoSecrets(t, logs.Bytes(), nil, marker)
			tc.want(t, &logs)
		})
	}
}
