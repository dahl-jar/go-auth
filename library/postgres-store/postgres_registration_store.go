package postgresstore

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/registration"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

const (
	emailIndex      = "app_user_email_key"
	usernameIndex   = "idx_app_user_username_lower"
	uniqueViolation = "23505"
)

type (
	RegistrationStore struct{ pool *pgxpool.Pool }
	registrationTx    struct{ tx pgx.Tx }
)

var (
	_ signup.Store       = (*RegistrationStore)(nil)
	_ verification.Store = (*RegistrationStore)(nil)
	_ registration.Tx    = (*registrationTx)(nil)
)

var errLockedRowMissing = errors.New("registration: locked row missing")

//go:embed queries/registration/user/read_username_taken.sql
var readUsernameTaken string

//go:embed queries/registration/link/lock_registration_email.sql
var lockRegistrationEmail string

//go:embed queries/registration/user/lock_registration_user.sql
var lockRegistrationUser string

//go:embed queries/registration/link/read_last_verification.sql
var readLastVerification string

//go:embed queries/registration/link/insert_verification_token.sql
var insertVerificationToken string

//go:embed queries/registration/user/mark_signup_notice.sql
var markSignupNotice string

//go:embed queries/registration/mail/insert_outbox_message.sql
var insertOutboxMessage string

//go:embed queries/registration/link/mark_verification_attempt.sql
var markVerificationAttempt string

//go:embed queries/registration/link/lock_verification_token.sql
var lockVerificationToken string

//go:embed queries/registration/user/insert_registration_user.sql
var insertRegistrationUser string

//go:embed queries/registration/link/delete_verification_tokens.sql
var deleteVerificationTokens string

//go:embed queries/registration/mail/delete_recipient_mail.sql
var deleteRecipientMail string

//go:embed queries/registration/link/delete_expired_verifications.sql
var deleteExpiredVerifications string

func NewRegistrationStore(pool *pgxpool.Pool) *RegistrationStore {
	return &RegistrationStore{pool: pool}
}

func (store *RegistrationStore) UsernameTaken(ctx context.Context, username string) (bool, error) {
	if store == nil || store.pool == nil {
		return false, errUninitializedStore
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var taken bool
	err := store.pool.QueryRow(ctx, readUsernameTaken, username).Scan(&taken)
	return taken, err
}

func (store *RegistrationStore) MarkAttempt(ctx context.Context, digest string, limit int) (*registration.StoredVerification, error) {
	if store == nil || store.pool == nil {
		return nil, errUninitializedStore
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return scanVerification(store.pool.QueryRow(ctx, markVerificationAttempt, digest, limit))
}

func scanVerification(row pgx.Row) (*registration.StoredVerification, error) {
	var token registration.StoredVerification
	if err := row.Scan(&token.Email, &token.ExpiresAt, &token.Attempts); err != nil {
		return nil, lookupError(err, nil)
	}
	token.ExpiresAt = token.ExpiresAt.UTC()
	return &token, nil
}

func (store *RegistrationStore) InTransaction(ctx context.Context, work func(transaction registration.Tx) error) error {
	if store == nil || store.pool == nil {
		return errUninitializedStore
	}
	return transact(ctx, store.pool, func(transaction pgx.Tx) error {
		return work(&registrationTx{tx: transaction})
	})
}

func (store *RegistrationStore) DeleteExpiredVerifications(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	if store == nil {
		return 0, errUninitializedStore
	}
	return deleteExpired(ctx, store.pool, deleteExpiredVerifications, expiredBefore, limit)
}

func userConflict(err error) error {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || postgresError.Code != uniqueViolation {
		return err
	}
	switch postgresError.ConstraintName {
	case usernameIndex:
		return registration.ErrUsernameTaken
	case emailIndex:
		return registration.ErrInvalidToken
	default:
		return err
	}
}

func utcTime(timestamp *time.Time) *time.Time {
	if timestamp == nil {
		return nil
	}
	return new(timestamp.UTC())
}

func (transaction *registrationTx) LockEmail(ctx context.Context, email string) (*registration.StoredUser, error) {
	if _, err := transaction.tx.Exec(ctx, lockRegistrationEmail, email); err != nil {
		return nil, err
	}
	var user registration.StoredUser
	err := transaction.tx.QueryRow(ctx, lockRegistrationUser, email).Scan(
		&user.ID, &user.Deleted, &user.NoticeAt,
	)
	if err != nil {
		return nil, lookupError(err, nil)
	}
	user.NoticeAt = utcTime(user.NoticeAt)
	return &user, nil
}

func (transaction *registrationTx) TakeSignupMailToken(ctx context.Context, digest string, now time.Time) (bool, error) {
	return takeMailToken(ctx, transaction.tx, "signup_mail:"+digest, now)
}

func (transaction *registrationTx) LastVerificationAt(ctx context.Context, email string) (*time.Time, error) {
	var lastVerificationAt *time.Time
	if err := transaction.tx.QueryRow(ctx, readLastVerification, email).Scan(&lastVerificationAt); err != nil {
		return nil, err
	}
	return utcTime(lastVerificationAt), nil
}

func (transaction *registrationTx) InsertVerification(ctx context.Context, email, digest string, issuedAt, expiresAt time.Time) error {
	_, err := transaction.tx.Exec(ctx, insertVerificationToken, email, digest, issuedAt, expiresAt)
	return err
}

func (transaction *registrationTx) MarkNotice(ctx context.Context, userID int64, noticeAt time.Time) error {
	tag, err := transaction.tx.Exec(ctx, markSignupNotice, userID, noticeAt)
	return requireRow(tag, err, errLockedRowMissing)
}

func (transaction *registrationTx) Enqueue(ctx context.Context, message outbox.Message, sealedToken []byte, queuedAt time.Time) error {
	_, err := transaction.tx.Exec(ctx, insertOutboxMessage, message.Kind, message.Recipient, sealedToken, message.ExpiresAt, queuedAt)
	return err
}

func (transaction *registrationTx) LockVerification(ctx context.Context, digest string) (*registration.StoredVerification, error) {
	return scanVerification(transaction.tx.QueryRow(ctx, lockVerificationToken, digest))
}

func (transaction *registrationTx) CreateUser(ctx context.Context, username, email, passwordHash string, createdAt time.Time) (int64, error) {
	var userID int64
	if err := transaction.tx.QueryRow(ctx, insertRegistrationUser, username, email, passwordHash, createdAt).Scan(&userID); err != nil {
		return 0, userConflict(err)
	}
	if _, err := transaction.tx.Exec(ctx, deleteVerificationTokens, email); err != nil {
		return 0, err
	}
	if _, err := transaction.tx.Exec(ctx, deleteRecipientMail, outbox.KindEmailVerification, email); err != nil {
		return 0, err
	}
	return userID, nil
}
