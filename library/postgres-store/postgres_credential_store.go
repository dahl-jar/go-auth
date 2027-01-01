package postgresstore

import (
	"context"
	_ "embed"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/change"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	"github.com/dahl-jar/go-auth/library/outbox"
)

var errCredentialRowMissing = errors.New("postgresstore: locked credential row missing")

type CredentialStore struct{ pool *pgxpool.Pool }

type credentialTx struct{ tx pgx.Tx }

var _ reset.Store = (*CredentialStore)(nil)

var _ change.Store = (*CredentialStore)(nil)

var _ credentials.Tx = (*credentialTx)(nil)

//go:embed queries/credentials/user/read_credential_user.sql
var readCredentialUser string

//go:embed queries/credentials/user/lock_credential_email.sql
var lockCredentialEmail string

//go:embed queries/credentials/user/lock_credential_user.sql
var lockCredentialUser string

//go:embed queries/credentials/user/mark_email_verified.sql
var markEmailVerified string

//go:embed queries/credentials/token/read_last_reset.sql
var readLastReset string

//go:embed queries/credentials/token/insert_reset_token.sql
var insertResetToken string

//go:embed queries/credentials/token/mark_reset_attempt.sql
var markResetAttempt string

//go:embed queries/credentials/token/lock_reset_token.sql
var lockResetToken string

//go:embed queries/credentials/token/delete_reset_tokens.sql
var deleteResetTokens string

//go:embed queries/credentials/mail/delete_reset_mail.sql
var deleteResetMail string

//go:embed queries/credentials/token/delete_expired_reset_tokens.sql
var deleteExpiredResetTokens string

//go:embed queries/credentials/session/revoke_other_sessions.sql
var revokeOtherSessions string

func NewCredentialStore(pool *pgxpool.Pool) *CredentialStore {
	return &CredentialStore{pool: pool}
}

func (store *CredentialStore) UserByID(ctx context.Context, userID int64) (*credentials.StoredUser, error) {
	if store == nil || store.pool == nil {
		return nil, errUninitializedStore
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return scanCredentialUser(store.pool.QueryRow(ctx, readCredentialUser, userID))
}

func (store *CredentialStore) MarkResetAttempt(ctx context.Context, digest string, limit int) (*credentials.StoredResetToken, error) {
	if store == nil || store.pool == nil {
		return nil, errUninitializedStore
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return scanResetToken(store.pool.QueryRow(ctx, markResetAttempt, digest, limit))
}

func (store *CredentialStore) DeleteExpiredResetTokens(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	if store == nil {
		return 0, errUninitializedStore
	}
	return deleteExpired(ctx, store.pool, deleteExpiredResetTokens, expiredBefore, limit)
}

func (store *CredentialStore) InTransaction(ctx context.Context, work func(transaction credentials.Tx) error) error {
	if store == nil || store.pool == nil {
		return errUninitializedStore
	}
	return transact(ctx, store.pool, func(transaction pgx.Tx) error {
		return work(&credentialTx{tx: transaction})
	})
}

func (transaction *credentialTx) LockUserByEmail(ctx context.Context, email string) (*credentials.StoredUser, error) {
	return scanCredentialUser(transaction.tx.QueryRow(ctx, lockCredentialEmail, email))
}

func (transaction *credentialTx) LockUserByID(ctx context.Context, userID int64) (*credentials.StoredUser, error) {
	return scanCredentialUser(transaction.tx.QueryRow(ctx, lockCredentialUser, userID))
}

func (transaction *credentialTx) TakeResetMailToken(ctx context.Context, userID int64, now time.Time) (bool, error) {
	return takeMailToken(ctx, transaction.tx, "reset_mail:"+strconv.FormatInt(userID, 10), now)
}

func (transaction *credentialTx) LastResetAt(ctx context.Context, userID int64) (*time.Time, error) {
	var last *time.Time
	if err := transaction.tx.QueryRow(ctx, readLastReset, userID).Scan(&last); err != nil {
		return nil, err
	}
	return utcTime(last), nil
}

func (transaction *credentialTx) InsertResetToken(ctx context.Context, userID int64, digest string, mailID int64, issuedAt, expiresAt time.Time) error {
	_, err := transaction.tx.Exec(ctx, insertResetToken, userID, digest, mailID, issuedAt, expiresAt)
	return err
}

func (transaction *credentialTx) LockResetToken(ctx context.Context, digest string) (*credentials.StoredResetToken, error) {
	return scanResetToken(transaction.tx.QueryRow(ctx, lockResetToken, digest))
}

func (transaction *credentialTx) DeleteResetTokens(ctx context.Context, userID int64) error {
	_, err := transaction.tx.Exec(ctx, deleteResetTokens, userID)
	return err
}

func (transaction *credentialTx) DeleteResetMail(ctx context.Context, userID int64) error {
	_, err := transaction.tx.Exec(ctx, deleteResetMail, userID)
	return err
}

func (transaction *credentialTx) ReplacePasswordHash(ctx context.Context, userID int64, hash string) error {
	tag, err := transaction.tx.Exec(ctx, replacePasswordHash, userID, hash)
	return requireRow(tag, err, errCredentialRowMissing)
}

func (transaction *credentialTx) MarkEmailVerified(ctx context.Context, userID int64, timestamp time.Time) error {
	_, err := transaction.tx.Exec(ctx, markEmailVerified, userID, timestamp)
	return err
}

func (transaction *credentialTx) RevokeSessions(ctx context.Context, userID int64, keptTokenHash string, timestamp time.Time) error {
	tag, err := transaction.tx.Exec(ctx, raiseCredentialVersion, userID)
	if err := requireRow(tag, err, errCredentialRowMissing); err != nil {
		return err
	}
	_, err = transaction.tx.Exec(ctx, revokeOtherSessions, userID, keptTokenHash, timestamp)
	return err
}

func (transaction *credentialTx) Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, timestamp time.Time) (int64, error) {
	var mailID int64
	err := transaction.tx.QueryRow(ctx, insertOutboxMessage, message.Kind, message.Recipient, sealedToken, message.ExpiresAt, timestamp).Scan(&mailID)
	return mailID, err
}

func scanCredentialUser(row pgx.Row) (*credentials.StoredUser, error) {
	var user credentials.StoredUser
	if err := row.Scan(&user.ID, &user.Email, &user.PasswordHash, &user.Deleted); err != nil {
		return nil, lookupError(err, nil)
	}
	return &user, nil
}

func scanResetToken(row pgx.Row) (*credentials.StoredResetToken, error) {
	var token credentials.StoredResetToken
	if err := row.Scan(&token.UserID, &token.ExpiresAt, &token.Attempts); err != nil {
		return nil, lookupError(err, nil)
	}
	token.ExpiresAt = token.ExpiresAt.UTC()
	return &token, nil
}
