package registration

import (
	"context"
	"log/slog"
)

const (
	userKey    = "user_id"
	reasonKey  = "reason"
	outcomeKey = "outcome"
)

func LogAccepted(ctx context.Context, logger *slog.Logger, message string, r Result) {
	args := []any{outcomeKey, r.Outcome}
	if r.UserID != 0 {
		args = append(args, userKey, r.UserID)
	}
	logger.InfoContext(ctx, message, args...)
}

func LogRefused(ctx context.Context, logger *slog.Logger, message, reason string, userID int64, err error) error {
	args := []any{reasonKey, reason}
	if userID != 0 {
		args = append(args, userKey, userID)
	}
	logger.WarnContext(ctx, message, args...)
	return err
}
