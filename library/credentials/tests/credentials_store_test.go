package credentialstests

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldHideNestedHash(t *testing.T) {
	t.Parallel()
	var jsonLogs, textLogs bytes.Buffer
	wrapper := slog.Any("wrapper", struct{ User credentials.StoredUser }{credentials.StoredUser{PasswordHash: "hash-marker"}})
	jsonLogger := testlogs.NewJSONLogger(&jsonLogs, slog.LevelInfo)
	textLogger := slog.New(slog.NewTextHandler(&textLogs, nil))

	jsonLogger.LogAttrs(t.Context(), slog.LevelInfo, "nested", wrapper)
	textLogger.LogAttrs(t.Context(), slog.LevelInfo, "nested", wrapper)

	wantUserLogs(t, &jsonLogs, &textLogs)
}

func wantUserLogs(t *testing.T, jsonLogs, textLogs *bytes.Buffer) {
	t.Helper()
	const want = "level=INFO msg=nested wrapper={User:[redacted]}\n"
	_, line, found := strings.Cut(textLogs.String(), " ")
	if !found || line != want {
		t.Errorf("want text log after timestamp %q, got %q", want, line)
	}
	testlogs.WantLines(t, jsonLogs.Bytes(), testlogs.InOrder, testlogs.Line{
		"level":   "INFO",
		"msg":     "nested",
		"wrapper": testlogs.Line{"User": testlogs.Line{"ID": 0, "Email": "", "Deleted": false}},
	})
}

func TestShouldRedactNestedPasswordCheck(t *testing.T) {
	t.Parallel()
	record := credentials.PasswordCheck{CurrentPassword: "CurrentPassword-marker"}

	logs := testlogs.LogNested(t, record)

	testlogs.WantNestedRedacted(t, logs, []string{record.CurrentPassword})
}
