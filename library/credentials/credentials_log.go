package credentials

import (
	"context"
	"log/slog"
)

const (
	userKey    = "user_id"
	outcomeKey = "outcome"
	reasonKey  = "reason"
)

func LogAccepted(ctx context.Context, logger *slog.Logger, message string, result Result) {
	attributes := []any{outcomeKey, result.Outcome}
	if result.UserID != 0 {
		attributes = append(attributes, userKey, result.UserID)
	}
	logger.InfoContext(ctx, message, attributes...)
}

func LogRefused(ctx context.Context, logger *slog.Logger, message, reason string, userID int64, err error) error {
	attributes := []any{reasonKey, reason}
	if userID != 0 {
		attributes = append(attributes, userKey, userID)
	}
	logger.WarnContext(ctx, message, attributes...)
	return err
}
