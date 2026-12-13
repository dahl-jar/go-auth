package postgresstore

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/outbox"
)

var errUninitializedStore = errors.New("postgresstore: uninitialized store")

type OutboxStore struct{ pool *pgxpool.Pool }

var _ outbox.Store = (*OutboxStore)(nil)

//go:embed queries/outbox/claim_due_message.sql
var claimDueMessage string

//go:embed queries/outbox/delete_outbox_message.sql
var deleteOutboxMessage string

//go:embed queries/outbox/reschedule_outbox_message.sql
var rescheduleOutboxMessage string

func NewOutboxStore(pool *pgxpool.Pool) *OutboxStore { return &OutboxStore{pool: pool} }

func (s *OutboxStore) ClaimDue(ctx context.Context, hold outbox.Hold) (outbox.Claim, bool, error) {
	if s == nil || s.pool == nil {
		return outbox.Claim{}, false, errUninitializedStore
	}
	var claim outbox.Claim
	var remainingMicros int64
	m := &claim.Message
	err := s.pool.QueryRow(ctx, claimDueMessage, int64(hold.Base), int64(hold.InitialRetry), int64(hold.MaxRetry)).Scan(
		&m.ID, &m.Kind, &m.Recipient, &claim.SealedToken, &m.ExpiresAt, &claim.Attempt, &remainingMicros,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbox.Claim{}, false, nil
	}
	if err != nil {
		return outbox.Claim{}, false, err
	}
	m.ExpiresAt = m.ExpiresAt.UTC()
	claim.Remaining = time.Duration(remainingMicros) * time.Microsecond
	return claim, true, nil
}

func (s *OutboxStore) Delete(ctx context.Context, id int64) error {
	if s == nil || s.pool == nil {
		return errUninitializedStore
	}
	_, err := s.pool.Exec(ctx, deleteOutboxMessage, id)
	return err
}

func (s *OutboxStore) Reschedule(ctx context.Context, id, attempt int64, wait time.Duration) error {
	if s == nil || s.pool == nil {
		return errUninitializedStore
	}
	_, err := s.pool.Exec(ctx, rescheduleOutboxMessage, id, attempt, int64(wait))
	return err
}
