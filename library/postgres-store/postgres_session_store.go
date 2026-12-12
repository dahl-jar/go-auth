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

const (
	readVersion = `SELECT credential_version
FROM app_user
WHERE user_id = $1
  AND deleted_at IS NULL;`
	readUser = `SELECT user_id,
       password_hash,
       email_verified_at IS NOT NULL AS email_verified,
       credential_version
FROM app_user
WHERE deleted_at IS NULL
  AND (lower(username) = lower($1) OR email = $2)
ORDER BY (lower(username) = lower($1)) DESC
LIMIT 1`
	lockUser  = readUser + ` FOR UPDATE;`
	lockOwner = `SELECT u.user_id, u.credential_version
FROM app_user AS u
INNER JOIN refresh_token AS rt ON rt.user_id = u.user_id
WHERE rt.token_hash = $1
  AND u.deleted_at IS NULL
FOR UPDATE OF u;`
	lockRevocationOwner = `SELECT u.user_id
FROM app_user AS u
INNER JOIN refresh_token AS rt ON rt.user_id = u.user_id
WHERE rt.token_hash = $1
FOR UPDATE OF u;`
	lockToken = `SELECT refresh_token_id,
       user_id,
       expires_at,
       revoked_at,
       replaced_by,
       persistent
FROM refresh_token
WHERE token_hash = $1
FOR UPDATE;`
	insertRefresh = `INSERT INTO refresh_token (user_id, token_hash, issued_at, expires_at, persistent)
VALUES ($1, $2, $3, $4, $5)
RETURNING refresh_token_id;`
	markRotated = `UPDATE refresh_token
SET revoked_at = $3,
    replaced_by = $2
WHERE refresh_token_id = $1
  AND revoked_at IS NULL;`
	revokeChain = `WITH RECURSIVE chain AS (
    SELECT refresh_token_id, replaced_by, user_id
    FROM refresh_token
    WHERE token_hash = $1
    UNION
    SELECT rt.refresh_token_id, rt.replaced_by, rt.user_id
    FROM refresh_token AS rt
    INNER JOIN chain AS c ON rt.refresh_token_id = c.replaced_by AND rt.user_id = c.user_id
)
UPDATE refresh_token
SET revoked_at = $2
WHERE refresh_token_id IN (SELECT refresh_token_id FROM chain)
  AND revoked_at IS NULL;`
	lockUserByID = `SELECT user_id
FROM app_user
WHERE user_id = $1
FOR UPDATE;`
	raiseVersion = `UPDATE app_user
SET credential_version = credential_version + 1
WHERE user_id = $1;`
	revokeUserTokens = `UPDATE refresh_token
SET revoked_at = $2
WHERE user_id = $1
  AND revoked_at IS NULL;`
	updateHash = `UPDATE app_user
SET password_hash = $2
WHERE user_id = $1
  AND deleted_at IS NULL;`
)

func New(pool *pgxpool.Pool) *SessionStore { return &SessionStore{pool: pool} }
func (s *SessionStore) InTransaction(ctx context.Context, work func(tx session.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return work(sessionTx{tx: tx})
	})
}

func lookupError(err, missing error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return missing
	}
	return err
}

func (s *SessionStore) CredentialVersion(ctx context.Context, userID int64) (int, error) {
	var version int
	if err := s.pool.QueryRow(ctx, readVersion, userID).Scan(&version); err != nil {
		return 0, lookupError(err, session.ErrUserNotFound)
	}
	return version, nil
}

func (s sessionTx) LockUserByIdentifier(ctx context.Context, username, email string) (session.StoredUser, error) {
	return scanUser(s.tx.QueryRow(ctx, lockUser, username, email))
}

func (s *SessionStore) UserByIdentifier(ctx context.Context, username, email string) (session.StoredUser, error) {
	return scanUser(s.pool.QueryRow(ctx, readUser, username, email))
}

func scanUser(row pgx.Row) (session.StoredUser, error) {
	var u session.StoredUser
	err := row.Scan(&u.ID, &u.PasswordHash, &u.EmailVerified, &u.CredentialVersion)
	if err != nil {
		return session.StoredUser{}, lookupError(err, session.ErrUserNotFound)
	}
	return u, nil
}

func (s sessionTx) LockUserByRefreshTokenHash(ctx context.Context, tokenHash string) (userID int64, credentialVersion int, err error) {
	err = s.tx.QueryRow(ctx, lockOwner, tokenHash).Scan(&userID, &credentialVersion)
	if err != nil {
		return 0, 0, lookupError(err, session.ErrUserNotFound)
	}
	return userID, credentialVersion, nil
}

func (s sessionTx) LockRefreshToken(ctx context.Context, tokenHash string) (session.StoredRefreshToken, error) {
	var r session.StoredRefreshToken
	err := s.tx.QueryRow(ctx, lockToken, tokenHash).Scan(&r.ID, &r.UserID, &r.ExpiresAt, &r.RevokedAt, &r.ReplacedBy, &r.Persistent)
	if err != nil {
		return session.StoredRefreshToken{}, lookupError(err, session.ErrRefreshTokenNotFound)
	}
	return r, nil
}

func (s sessionTx) InsertRefreshToken(ctx context.Context, token session.NewRefreshToken) (int64, error) {
	var id int64
	err := s.tx.QueryRow(ctx, insertRefresh, token.UserID, token.TokenHash, token.IssuedAt, token.ExpiresAt, token.Persistent).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

func (s sessionTx) MarkRefreshTokenRotated(ctx context.Context, id, replacedBy int64, at time.Time) error {
	tag, err := s.tx.Exec(ctx, markRotated, id, replacedBy, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return session.ErrRefreshTokenNotFound
	}
	return nil
}

func (s sessionTx) RevokeRefreshToken(ctx context.Context, tokenHash string, at time.Time) (bool, error) {
	var id int64
	err := s.tx.QueryRow(ctx, lockRevocationOwner, tokenHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	tag, err := s.tx.Exec(ctx, revokeChain, tokenHash, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s sessionTx) RevokeUserRefreshTokens(ctx context.Context, userID int64, at time.Time) error {
	var id int64
	err := s.tx.QueryRow(ctx, lockUserByID, userID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := s.tx.Exec(ctx, raiseVersion, userID); err != nil {
		return err
	}
	_, err = s.tx.Exec(ctx, revokeUserTokens, userID, at)
	return err
}

func (s sessionTx) ReplacePasswordHash(ctx context.Context, userID int64, hash string) error {
	tag, err := s.tx.Exec(ctx, updateHash, userID, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return session.ErrUserNotFound
	}
	return nil
}
