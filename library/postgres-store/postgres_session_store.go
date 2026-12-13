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
	if err := s.pool.QueryRow(ctx, readCredentialVersion, userID).Scan(&version); err != nil {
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

func (s sessionTx) LockUserByRefreshTokenHash(ctx context.Context, tokenHash string) (userID int64, credentialVersion int, deleted bool, err error) {
	err = s.tx.QueryRow(ctx, lockOwner, tokenHash).Scan(&userID, &credentialVersion, &deleted)
	if err != nil {
		return 0, 0, false, lookupError(err, session.ErrUserNotFound)
	}
	return userID, credentialVersion, deleted, nil
}

func (s sessionTx) LockRefreshToken(ctx context.Context, tokenHash string) (session.StoredRefreshToken, error) {
	var r session.StoredRefreshToken
	err := s.tx.QueryRow(ctx, lockRefreshToken, tokenHash).Scan(&r.ID, &r.UserID, &r.ExpiresAt, &r.RevokedAt, &r.ReplacedBy, &r.Persistent)
	if err != nil {
		return session.StoredRefreshToken{}, lookupError(err, session.ErrRefreshTokenNotFound)
	}
	return r, nil
}

func (s sessionTx) InsertRefreshToken(ctx context.Context, token session.NewRefreshToken) (int64, error) {
	var id int64
	err := s.tx.QueryRow(ctx, insertRefreshToken, token.UserID, token.TokenHash, token.IssuedAt, token.ExpiresAt, token.Persistent).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

func (s sessionTx) MarkRefreshTokenRotated(ctx context.Context, id, replacedBy int64, at time.Time) error {
	tag, err := s.tx.Exec(ctx, markRefreshTokenRotated, id, replacedBy, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return session.ErrRefreshTokenNotFound
	}
	return nil
}

func (s sessionTx) RevokeRefreshToken(ctx context.Context, tokenHash string, at time.Time) (bool, error) {
	_, _, _, err := s.LockUserByRefreshTokenHash(ctx, tokenHash)
	if errors.Is(err, session.ErrUserNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	tag, err := s.tx.Exec(ctx, revokeSessionChain, tokenHash, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s sessionTx) RevokeUserRefreshTokens(ctx context.Context, userID int64, at time.Time) (bool, error) {
	var id int64
	err := s.tx.QueryRow(ctx, lockUserByID, userID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := s.tx.Exec(ctx, raiseCredentialVersion, userID); err != nil {
		return false, err
	}
	_, err = s.tx.Exec(ctx, revokeUserRefreshTokens, userID, at)
	return err == nil, err
}

func (s sessionTx) ReplacePasswordHash(ctx context.Context, userID int64, hash string) error {
	tag, err := s.tx.Exec(ctx, replacePasswordHash, userID, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return session.ErrUserNotFound
	}
	return nil
}
