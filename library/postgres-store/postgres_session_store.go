package postgresstore

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/session"
)

//go:embed schema.sql
var Schema string

var (
	_ session.Store = (*SessionStore)(nil)
	_ session.Tx    = sessionTx{}
)

type (
	SessionStore struct{ pool *pgxpool.Pool }
	sessionTx    struct{ tx pgx.Tx }
)

//go:embed queries/session/read_credential_version.sql
var readCredentialVersion string

//go:embed queries/session/read_user.sql
var readUser string

//go:embed queries/session/lock_user.sql
var lockUser string

//go:embed queries/session/lock_owner.sql
var lockOwner string

//go:embed queries/session/lock_refresh_token.sql
var lockRefreshToken string

//go:embed queries/session/insert_refresh_token.sql
var insertRefreshToken string

//go:embed queries/session/mark_refresh_token_rotated.sql
var markRefreshTokenRotated string

//go:embed queries/session/revoke_session_chain.sql
var revokeSessionChain string

//go:embed queries/session/lock_user_by_id.sql
var lockUserByID string

//go:embed queries/session/raise_credential_version.sql
var raiseCredentialVersion string

//go:embed queries/session/revoke_user_refresh_tokens.sql
var revokeUserRefreshTokens string

//go:embed queries/session/replace_password_hash.sql
var replacePasswordHash string

func New(pool *pgxpool.Pool) *SessionStore { return &SessionStore{pool: pool} }
func (store *SessionStore) InTransaction(ctx context.Context, work func(transaction session.Tx) error) error {
	return transact(ctx, store.pool, func(transaction pgx.Tx) error {
		return work(sessionTx{tx: transaction})
	})
}

func lookupError(err, missing error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return missing
	}
	return err
}

func (store *SessionStore) CredentialVersion(ctx context.Context, userID int64) (int, error) {
	var version int
	if err := store.pool.QueryRow(ctx, readCredentialVersion, userID).Scan(&version); err != nil {
		return 0, lookupError(err, session.ErrUserNotFound)
	}
	return version, nil
}

func (transaction sessionTx) LockUserByIdentifier(ctx context.Context, username, email string) (session.StoredUser, error) {
	return scanUser(transaction.tx.QueryRow(ctx, lockUser, username, email))
}

func (store *SessionStore) UserByIdentifier(ctx context.Context, username, email string) (session.StoredUser, error) {
	return scanUser(store.pool.QueryRow(ctx, readUser, username, email))
}

func scanUser(row pgx.Row) (session.StoredUser, error) {
	var user session.StoredUser
	err := row.Scan(&user.ID, &user.PasswordHash, &user.EmailVerified, &user.CredentialVersion)
	if err != nil {
		return session.StoredUser{}, lookupError(err, session.ErrUserNotFound)
	}
	return user, nil
}

func (transaction sessionTx) LockUserByRefreshTokenHash(ctx context.Context, tokenHash string) (userID int64, credentialVersion int, deleted bool, err error) {
	err = transaction.tx.QueryRow(ctx, lockOwner, tokenHash).Scan(&userID, &credentialVersion, &deleted)
	if err != nil {
		return 0, 0, false, lookupError(err, session.ErrUserNotFound)
	}
	return userID, credentialVersion, deleted, nil
}

func (transaction sessionTx) LockRefreshToken(ctx context.Context, tokenHash string) (session.StoredRefreshToken, error) {
	var token session.StoredRefreshToken
	err := transaction.tx.QueryRow(ctx, lockRefreshToken, tokenHash).Scan(&token.ID, &token.UserID, &token.ExpiresAt, &token.RevokedAt, &token.ReplacedBy, &token.Persistent)
	if err != nil {
		return session.StoredRefreshToken{}, lookupError(err, session.ErrRefreshTokenNotFound)
	}
	token.ExpiresAt = token.ExpiresAt.UTC()
	return token, nil
}

func (transaction sessionTx) InsertRefreshToken(ctx context.Context, token session.NewRefreshToken) (int64, error) {
	var tokenID int64
	err := transaction.tx.QueryRow(ctx, insertRefreshToken, token.UserID, token.TokenHash, token.IssuedAt, token.ExpiresAt, token.Persistent).Scan(&tokenID)
	if err != nil {
		return 0, err
	}
	return tokenID, nil
}

func (transaction sessionTx) MarkRefreshTokenRotated(ctx context.Context, tokenID, replacedBy int64, rotatedAt time.Time) error {
	commandTag, err := transaction.tx.Exec(ctx, markRefreshTokenRotated, tokenID, replacedBy, rotatedAt)
	if err != nil {
		return err
	}
	if commandTag.RowsAffected() == 0 {
		return session.ErrRefreshTokenNotFound
	}
	return nil
}

func (transaction sessionTx) RevokeRefreshToken(ctx context.Context, tokenHash string, revokedAt time.Time) (bool, error) {
	_, _, _, err := transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
	if errors.Is(err, session.ErrUserNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	commandTag, err := transaction.tx.Exec(ctx, revokeSessionChain, tokenHash, revokedAt)
	if err != nil {
		return false, err
	}
	return commandTag.RowsAffected() > 0, nil
}

func (transaction sessionTx) RevokeUserRefreshTokens(ctx context.Context, userID int64, revokedAt time.Time) (bool, error) {
	var lockedUserID int64
	err := transaction.tx.QueryRow(ctx, lockUserByID, userID).Scan(&lockedUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := transaction.tx.Exec(ctx, raiseCredentialVersion, userID); err != nil {
		return false, err
	}
	_, err = transaction.tx.Exec(ctx, revokeUserRefreshTokens, userID, revokedAt)
	return err == nil, err
}

func (transaction sessionTx) ReplacePasswordHash(ctx context.Context, userID int64, passwordHash string) error {
	commandTag, err := transaction.tx.Exec(ctx, replacePasswordHash, userID, passwordHash)
	if err != nil {
		return err
	}
	if commandTag.RowsAffected() == 0 {
		return session.ErrUserNotFound
	}
	return nil
}
