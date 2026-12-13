package outbox

import (
	"log/slog"
	"time"
)

const (
	KindEmailVerification = "email_verification"
	KindSignupAttempt     = "signup_attempt"
)

type Message struct {
	ID        int64
	Kind      string
	Recipient string
	Token     string
	ExpiresAt time.Time
}

var _ slog.LogValuer = Message{}

func (m Message) TokenBinding() string {
	return m.Kind + "\n" + m.Recipient
}

func (m Message) LogValue() slog.Value {
	return slog.GroupValue(slog.Int64(messageKey, m.ID), slog.String(kindKey, m.Kind), slog.Time(expiryKey, m.ExpiresAt))
}
