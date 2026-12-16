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

func (claim Claim) LogValue() slog.Value {
	return slog.GroupValue(slog.Int64(messageKey, claim.Message.ID), slog.String(kindKey, claim.Message.Kind), slog.Time(expiryKey, claim.Message.ExpiresAt), slog.Int64(attemptKey, claim.Attempt))
}

type (
	Hold struct {
		Base         time.Duration
		InitialRetry time.Duration
		MaxRetry     time.Duration
	}
	Store interface {
		ClaimDue(ctx context.Context, hold Hold) (Claim, bool, error)
		ConfirmClaim(ctx context.Context, messageID, attempt int64) (bool, error)
		Delete(ctx context.Context, messageID int64) error
		Reschedule(ctx context.Context, messageID, attempt int64, retryDelay time.Duration) error
	}
)
