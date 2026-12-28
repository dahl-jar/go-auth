package testlogs

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"
)

type NestedRecord struct {
	Name    string
	Record  any
	Markers []string
	Keys    [][]byte
}

type NestedLogs struct {
	JSON, Text []byte
}

func LogNested(t *testing.T, record any) NestedLogs {
	t.Helper()
	var jsonLogs, textLogs bytes.Buffer
	wrapper := slog.Any("wrapper", struct{ Inner any }{record})
	NewJSONLogger(&jsonLogs, slog.LevelInfo).LogAttrs(t.Context(), slog.LevelInfo, "nested", wrapper)
	slog.New(slog.NewTextHandler(&textLogs, nil)).LogAttrs(t.Context(), slog.LevelInfo, "nested", wrapper)
	return NestedLogs{JSON: jsonLogs.Bytes(), Text: textLogs.Bytes()}
}

func PrintPrivate(record any) []byte {
	return fmt.Appendf(nil, "%+[1]v %[1]s", struct{ inner any }{record})
}

func WantNestedRedacted(t *testing.T, logs NestedLogs, markers []string, keys ...[]byte) {
	t.Helper()
	for _, output := range [][]byte{logs.JSON, logs.Text} {
		WantNoSecrets(t, output, nil, markers...)
		WantNoKeySecrets(t, output, nil, keys...)
	}
	const expected = "level=INFO msg=nested wrapper={Inner:[redacted]}\n"
	_, line, found := bytes.Cut(logs.Text, []byte(" "))
	if !found || string(line) != expected {
		t.Fatalf("expected nested text log %q, got %q", expected, line)
	}
}
