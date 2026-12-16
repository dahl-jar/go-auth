package outbox

import (
	"log/slog"
	"time"
)

const (
	KindEmailVerification = "email_verification"
	KindSignupAttempt     = "signup_attempt"
	KindPasswordReset     = "password_reset"
	KindPasswordChanged   = "password_changed"
	KindAccountDeleted    = "account_deleted"
)

type Message struct {
	ID        int64
	Kind      string
	Recipient string
	Token     string
	ExpiresAt time.Time
}

var _ slog.LogValuer = Message{}

func (message Message) TokenBinding() string {
	return message.Kind + "\n" + message.Recipient
}

func (message Message) LogValue() slog.Value {
	return slog.GroupValue(slog.Int64(messageKey, message.ID), slog.String(kindKey, message.Kind), slog.Time(expiryKey, message.ExpiresAt))
}
