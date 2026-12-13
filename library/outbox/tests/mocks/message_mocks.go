package mocks

import (
	"context"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

const (
	Recipient = "user@example.com"
	Token     = "userToken"
)

func Verification(now time.Time, sealer *opaquetoken.Sealer) postgresstoretest.OutboxRow {
	m := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: Recipient}
	return postgresstoretest.OutboxRow{
		Kind: m.Kind, Recipient: m.Recipient, SealedToken: sealer.Seal(Token, m.TokenBinding()),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, NextAttemptAt: now,
	}
}

type AtExpiry struct{ outbox.Store }

func (s AtExpiry) ClaimDue(ctx context.Context, hold outbox.Hold) (outbox.Claim, bool, error) {
	claim, found, err := s.Store.ClaimDue(ctx, hold)
	claim.Remaining = 0
	return claim, found, err
}
