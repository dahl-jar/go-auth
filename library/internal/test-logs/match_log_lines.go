package testlogs

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"testing"
)

type (
	Line  = map[string]any
	Order int
)

const (
	AnyOrder Order = iota
	InOrder
)

func WantLines(t *testing.T, logs []byte, order Order, want ...Line) {
	t.Helper()
	if len(want) == 0 {
		if len(logs) != 0 {
			t.Fatal("unexpected log output")
		}
		return
	}
	actual := decodeLines(t, logs)
	expected := normalizeLines(t, want)
	switch order {
	case InOrder:
		matchInOrder(t, actual, expected)
	case AnyOrder:
		matchAnyOrder(t, actual, expected)
	default:
		t.Fatalf("unknown log order %d", order)
	}
}

func decodeLines(t *testing.T, logs []byte) []Line {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(logs))
	decoder.UseNumber()
	var lines []Line
	for {
		var entry Line
		err := decoder.Decode(&entry)
		if errors.Is(err, io.EOF) {
			return lines
		}
		if err != nil {
			t.Fatalf("decode log line: %v", err)
		}
		timestamp, ok := entry[slog.TimeKey].(string)
		if !ok || timestamp == "" {
			t.Fatal("missing log time field")
		}
		delete(entry, slog.TimeKey)
		lines = append(lines, entry)
	}
}

func normalizeLines(t *testing.T, want []Line) []Line {
	t.Helper()
	encoded, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var expected []Line
	if err := decoder.Decode(&expected); err != nil {
		t.Fatal(err)
	}
	return expected
}

func matchInOrder(t *testing.T, actual, expected []Line) {
	t.Helper()
	if len(actual) != len(expected) {
		t.Fatalf("got %d log lines, want %d", len(actual), len(expected))
	}
	for i, line := range expected {
		if !reflect.DeepEqual(actual[i], line) {
			t.Fatalf("log %d = %v, want %v", i, actual[i], line)
		}
	}
}

func matchAnyOrder(t *testing.T, actual, expected []Line) {
	t.Helper()
	remaining := slices.Clone(actual)
	for _, line := range expected {
		index := slices.IndexFunc(remaining, func(entry Line) bool { return reflect.DeepEqual(entry, line) })
		if index < 0 {
			t.Fatalf("missing log %v in %v", line, actual)
		}
		remaining = slices.Delete(remaining, index, index+1)
	}
	if len(remaining) != 0 {
		t.Fatalf("unexpected logs: %v", remaining)
	}
}
