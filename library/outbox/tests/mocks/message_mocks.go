package mocks

import (
	"context"
	"errors"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

const (
	PublisherPanic = "private panic user@example.com userToken"
	OtherRecipient = "other@example.com"
	Recipient      = "user@example.com"
	Token          = "userToken"
)

var ErrFault = errors.New("private failure user@example.com userToken")

func Verification(now time.Time, sealer *opaquetoken.Sealer) postgresstoretest.OutboxRow {
	message := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: Recipient}
	return postgresstoretest.OutboxRow{
		Kind: message.Kind, Recipient: message.Recipient, SealedToken: sealer.Seal(Token, message.TokenBinding()),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, NextAttemptAt: now,
	}
}

type AtExpiry struct {
	outbox.Store
	Remaining time.Duration
}

func (store AtExpiry) ClaimDue(ctx context.Context, hold outbox.Hold) (outbox.Claim, bool, error) {
	claim, found, err := store.Store.ClaimDue(ctx, hold)
	claim.Remaining = store.Remaining
	time.Sleep(store.Remaining)
	return claim, found, err
}
