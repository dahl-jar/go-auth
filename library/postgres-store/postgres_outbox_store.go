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

//go:embed queries/outbox/confirm_claim.sql
var confirmClaim string

//go:embed queries/outbox/delete_outbox_message.sql
var deleteOutboxMessage string

//go:embed queries/outbox/reschedule_outbox_message.sql
var rescheduleOutboxMessage string

func NewOutboxStore(pool *pgxpool.Pool) *OutboxStore { return &OutboxStore{pool: pool} }

func (store *OutboxStore) ClaimDue(ctx context.Context, hold outbox.Hold) (outbox.Claim, bool, error) {
	if store == nil || store.pool == nil {
		return outbox.Claim{}, false, errUninitializedStore
	}
	var claim outbox.Claim
	var remainingMicroseconds int64
	message := &claim.Message
	err := store.pool.QueryRow(ctx, claimDueMessage, int64(hold.Base), int64(hold.InitialRetry), int64(hold.MaxRetry)).Scan(
		&message.ID, &message.Kind, &message.Recipient, &claim.SealedToken, &message.ExpiresAt, &claim.Attempt, &remainingMicroseconds,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbox.Claim{}, false, nil
	}
	if err != nil {
		return outbox.Claim{}, false, err
	}
	message.ExpiresAt = message.ExpiresAt.UTC()
	claim.Remaining = time.Duration(remainingMicroseconds) * time.Microsecond
	return claim, true, nil
}

func (store *OutboxStore) ConfirmClaim(ctx context.Context, messageID, attempt int64) (bool, error) {
	if store == nil || store.pool == nil {
		return false, errUninitializedStore
	}
	var current bool
	err := store.pool.QueryRow(ctx, confirmClaim, messageID, attempt).Scan(&current)
	return current, err
}

func (store *OutboxStore) Delete(ctx context.Context, messageID int64) error {
	if store == nil || store.pool == nil {
		return errUninitializedStore
	}
	_, err := store.pool.Exec(ctx, deleteOutboxMessage, messageID)
	return err
}

func (store *OutboxStore) Reschedule(ctx context.Context, messageID, attempt int64, wait time.Duration) error {
	if store == nil || store.pool == nil {
		return errUninitializedStore
	}
	_, err := store.pool.Exec(ctx, rescheduleOutboxMessage, messageID, attempt, int64(wait))
	return err
}
