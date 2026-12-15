package testlogs

import (
	"bytes"
	"log/slog"
)

func NewJSONLogger(buffer *bytes.Buffer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buffer, &slog.HandlerOptions{Level: level}))
}
