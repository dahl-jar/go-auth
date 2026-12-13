package outbox

import (
	"context"
	"log/slog"
	"time"
)

type Claim struct {
	Message     Message
	SealedToken []byte
	Attempt     int64
	Remaining   time.Duration
}

var _ slog.LogValuer = Claim{}

func (c Claim) LogValue() slog.Value {
	return slog.GroupValue(slog.Int64(messageKey, c.Message.ID), slog.String(kindKey, c.Message.Kind), slog.Time(expiryKey, c.Message.ExpiresAt), slog.Int64(attemptKey, c.Attempt))
}

type (
	Hold struct {
		Base         time.Duration
		InitialRetry time.Duration
		MaxRetry     time.Duration
	}
	Store interface {
		ClaimDue(ctx context.Context, hold Hold) (Claim, bool, error)
		Delete(ctx context.Context, id int64) error
		Reschedule(ctx context.Context, id, attempt int64, wait time.Duration) error
	}
)
