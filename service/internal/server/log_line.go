package server

import (
	"context"
	"log/slog"
)

type (
	requestKey struct{}
	requestLog struct{ slog.Handler }
)

func withID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestKey{}, id)
}

func (log requestLog) Handle(ctx context.Context, record slog.Record) error {
	if id, ok := ctx.Value(requestKey{}).(string); ok {
		record = record.Clone()
		record.AddAttrs(slog.String("requestId", id))
	}
	return log.Handler.Handle(ctx, record)
}

func (log requestLog) WithAttrs(attrs []slog.Attr) slog.Handler {
	return requestLog{log.Handler.WithAttrs(attrs)}
}

func (log requestLog) WithGroup(name string) slog.Handler {
	return requestLog{log.Handler.WithGroup(name)}
}
