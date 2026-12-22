package testlogs

import (
	"context"
	"log/slog"
	"time"
)

type delayedHandler struct {
	slog.Handler
	delay time.Duration
}

func NewDelayedLogger(logger *slog.Logger, delay time.Duration) *slog.Logger {
	return slog.New(delayedHandler{Handler: logger.Handler(), delay: delay})
}

func (handler delayedHandler) Handle(ctx context.Context, record slog.Record) error {
	time.Sleep(handler.delay)
	return handler.Handler.Handle(ctx, record)
}
