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

//go:embed queries/session/user/read_access_state.sql
var readAccessState string

//go:embed queries/session/user/read_user.sql
var readUser string

//go:embed queries/session/user/lock_user.sql
var lockUser string

//go:embed queries/session/user/lock_owner.sql
var lockOwner string

//go:embed queries/session/token/lock_refresh_token.sql
var lockRefreshToken string

//go:embed queries/session/token/is_session_active.sql
var isSessionActive string

//go:embed queries/session/token/insert_refresh_token.sql
var insertRefreshToken string

//go:embed queries/session/token/mark_refresh_token_rotated.sql
var markRefreshTokenRotated string

//go:embed queries/session/token/revoke_session.sql
var revokeSession string

//go:embed queries/session/user/lock_user_by_id.sql
var lockUserByID string

//go:embed queries/session/user/raise_credential_version.sql
var raiseCredentialVersion string

//go:embed queries/session/token/revoke_user_refresh_tokens.sql
var revokeUserRefreshTokens string

//go:embed queries/session/user/replace_password_hash.sql
var replacePasswordHash string

func New(pool *pgxpool.Pool) *SessionStore { return &SessionStore{pool: pool} }
func (store *SessionStore) InTransaction(ctx context.Context, work func(transaction session.Tx) error) error {
	if store == nil || store.pool == nil {
		return errUninitializedStore
	}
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

func (store *SessionStore) AccessState(ctx context.Context, userID int64, sessionID string, now time.Time) (version int, active bool, err error) {
	if store == nil || store.pool == nil {
		return 0, false, errUninitializedStore
	}
	err = store.pool.QueryRow(ctx, readAccessState, userID, sessionID, now).Scan(&version, &active)
	if err != nil {
		return 0, false, lookupError(err, session.ErrUserNotFound)
	}
	return version, active, nil
}

func (transaction sessionTx) LockUserByIdentifier(ctx context.Context, username, email string) (session.StoredUser, error) {
	return scanUser(transaction.tx.QueryRow(ctx, lockUser, username, email))
}

func (store *SessionStore) UserByIdentifier(ctx context.Context, username, email string) (session.StoredUser, error) {
	if store == nil || store.pool == nil {
		return session.StoredUser{}, errUninitializedStore
	}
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
	err := transaction.tx.QueryRow(ctx, lockRefreshToken, tokenHash).Scan(&token.ID, &token.UserID, &token.ExpiresAt, &token.RevokedAt, &token.ReplacedBy, &token.Persistent, &token.SessionID, &token.SessionExpiresAt)
	if err != nil {
		return session.StoredRefreshToken{}, lookupError(err, session.ErrRefreshTokenNotFound)
	}
	token.ExpiresAt = token.ExpiresAt.UTC()
	token.SessionExpiresAt = token.SessionExpiresAt.UTC()
	return token, nil
}

func (transaction sessionTx) IsSessionActive(ctx context.Context, userID int64, sessionID string, now time.Time) (bool, error) {
	var active bool
	err := transaction.tx.QueryRow(ctx, isSessionActive, userID, sessionID, now).Scan(&active)
	return active, err
}

func (transaction sessionTx) InsertRefreshToken(ctx context.Context, token session.NewRefreshToken) (int64, error) {
	var tokenID int64
	err := transaction.tx.QueryRow(ctx, insertRefreshToken, token.UserID, token.TokenHash, token.IssuedAt, token.ExpiresAt, token.Persistent, token.SessionID, token.SessionExpiresAt).Scan(&tokenID)
	if err != nil {
		return 0, err
	}
	return tokenID, nil
}

func (transaction sessionTx) MarkRefreshTokenRotated(ctx context.Context, tokenID, replacedBy int64, rotatedAt time.Time) error {
	commandTag, err := transaction.tx.Exec(ctx, markRefreshTokenRotated, tokenID, replacedBy, rotatedAt)
	return requireRow(commandTag, err, session.ErrRefreshTokenNotFound)
}

func (transaction sessionTx) RevokeRefreshToken(ctx context.Context, tokenHash string, revokedAt time.Time) (bool, error) {
	_, _, _, err := transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
	if errors.Is(err, session.ErrUserNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	commandTag, err := transaction.tx.Exec(ctx, revokeSession, tokenHash, revokedAt)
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
	return requireRow(commandTag, err, session.ErrUserNotFound)
}
