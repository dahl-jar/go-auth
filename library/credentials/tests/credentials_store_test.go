package credentialstests

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

const hashMarker = "hash-marker"

func TestShouldRedactNestedUser(t *testing.T) {
	t.Parallel()
	var jsonLogs, textLogs bytes.Buffer
	wrapper := slog.Any("wrapper", struct{ User credentials.StoredUser }{credentials.StoredUser{PasswordHash: hashMarker}})
	jsonLogger := testlogs.NewJSONLogger(&jsonLogs, slog.LevelInfo)
	textLogger := slog.New(slog.NewTextHandler(&textLogs, nil))

	jsonLogger.LogAttrs(t.Context(), slog.LevelInfo, "nested", wrapper)
	textLogger.LogAttrs(t.Context(), slog.LevelInfo, "nested", wrapper)

	wantUserLogs(t, &jsonLogs, &textLogs)
}

func TestShouldOmitEmbeddedHash(t *testing.T) {
	t.Parallel()
	member := struct {
		credentials.StoredUser
		json.Marshaler
	}{PasswordHash: hashMarker}

	encoded, err := json.Marshal(member)

	testlogs.Must(t, err)
	testlogs.WantNoSecrets(t, encoded, nil, hashMarker)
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
		"wrapper": testlogs.Line{"User": "[redacted]"},
	})
}
