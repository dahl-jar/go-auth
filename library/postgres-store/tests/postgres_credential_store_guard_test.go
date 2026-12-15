package postgresstoretests

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldRejectUninitializedCredentialStore(t *testing.T) {
	for name, store := range map[string]*postgresstore.CredentialStore{"nil": nil, "zero": {}, "nil pool": postgresstore.NewCredentialStore(nil)} {
		for state, ctx := range map[string]context.Context{"active": t.Context(), "canceled": canceled(t.Context())} {
			t.Run("should reject work for "+name+" "+state, func(t *testing.T) {
				var result credentialWork

				result.owner, result.lookupError = store.UserByID(ctx, mocks.MissingID)
				result.token, result.attemptError = store.MarkResetAttempt(ctx, mocks.FirstDigest, attemptLimit)
				result.count, result.purgeError = store.DeleteExpiredResetTokens(ctx, mocks.RegistrationTime(), 1)
				result.transactionError = store.InTransaction(ctx, result.countCallback)

				wantRejectedWork(t, result, wantUninitialized)
			})
		}
	}
}

func TestShouldSkipUnavailableCredentialWork(t *testing.T) {
	for _, state := range []string{"canceled", "closed"} {
		t.Run("should skip work for "+state, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx, expected := fixture.unavailable(t, state)
			var result credentialWork

			result.owner, result.lookupError = fixture.store.UserByID(ctx, mocks.MissingID)
			result.token, result.attemptError = fixture.store.MarkResetAttempt(ctx, mocks.FirstDigest, attemptLimit)
			result.count, result.purgeError = fixture.store.DeleteExpiredResetTokens(ctx, mocks.RegistrationTime(), 1)
			result.transactionError = fixture.store.InTransaction(ctx, result.countCallback)

			wantRejectedWork(t, result, func(t *testing.T, err error) {
				t.Helper()
				wantCredentialFailure(t, err, expected)
			})
		})
	}
}

type credentialWork struct {
	owner            *credentials.StoredUser
	token            *credentials.StoredResetToken
	count            int64
	calls            int
	lookupError      error
	attemptError     error
	purgeError       error
	transactionError error
}

func (result *credentialWork) countCallback(credentials.Tx) error {
	result.calls++
	return nil
}

func wantRejectedWork(t *testing.T, result credentialWork, wantFailure func(*testing.T, error)) {
	t.Helper()
	wantFailure(t, result.lookupError)
	wantFailure(t, result.attemptError)
	wantFailure(t, result.purgeError)
	wantFailure(t, result.transactionError)
	if result.owner != nil {
		t.Fatal("unexpected owner")
	}
	if result.token != nil {
		t.Fatal("unexpected token")
	}
	if result.count != 0 {
		t.Fatal("unexpected purge")
	}
	if result.calls != 0 {
		t.Fatal("unexpected callback")
	}
}

func TestShouldReturnCredentialQueryErrors(t *testing.T) {
	t.Run("should return query error for owner", func(t *testing.T) {
		fixture := newCredentialFixture(t, "")
		fixture.accounts.execute(t, mocks.HideUserAccounts)

		owner, err := fixture.store.UserByID(fixture.accounts.ctx, fixture.userID)

		wantDatabaseError(t, err, mocks.MissingRelation)
		if owner != nil {
			t.Fatal("unexpected owner")
		}
	})
	t.Run("should return query error for attempt", func(t *testing.T) {
		fixture := newCredentialFixture(t, "")
		fixture.accounts.execute(t, mocks.HideResetTokens)

		token, err := fixture.store.MarkResetAttempt(fixture.accounts.ctx, mocks.FirstDigest, attemptLimit)

		wantDatabaseError(t, err, mocks.MissingRelation)
		if token != nil {
			t.Fatal("unexpected token")
		}
	})
	t.Run("should return query error for purge", func(t *testing.T) {
		fixture := newCredentialFixture(t, "")
		fixture.accounts.execute(t, mocks.HideResetTokens)

		count, err := fixture.store.DeleteExpiredResetTokens(fixture.accounts.ctx, fixture.accounts.now, 1)

		wantDatabaseError(t, err, mocks.MissingRelation)
		if count != 0 {
			t.Fatal("unexpected purge")
		}
	})
}

func TestShouldReturnCredentialReadErrors(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	ctx := fixture.accounts.ctx
	link := fixture.firstLink()
	fixture.seedLinks(t, link)

	err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
		wantDatabaseError(t, link.insert(ctx, transaction), mocks.DuplicateKey)
		emailOwner, err := transaction.LockUserByEmail(ctx, fixture.user.email)
		wantDatabaseError(t, err, mocks.AbortedTransaction)
		owner, err := transaction.LockUserByID(ctx, fixture.userID)
		wantDatabaseError(t, err, mocks.AbortedTransaction)
		latest, err := transaction.LastResetAt(ctx, fixture.userID)
		wantDatabaseError(t, err, mocks.AbortedTransaction)
		token, err := transaction.LockResetToken(ctx, link.digest)
		wantDatabaseError(t, err, mocks.AbortedTransaction)
		if emailOwner != nil || owner != nil || latest != nil || token != nil {
			t.Fatal("aborted transaction returned credentials")
		}
		return err
	})

	wantDatabaseError(t, err, mocks.AbortedTransaction)
}

func TestShouldReturnCredentialWriteErrors(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	ctx, now := fixture.accounts.ctx, fixture.accounts.now
	link := fixture.firstLink()
	fixture.seedLinks(t, link)
	row := fixture.mail(outbox.KindPasswordReset, fixture.user.email)

	err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
		wantDatabaseError(t, link.insert(ctx, transaction), mocks.DuplicateKey)
		wantDatabaseError(t, link.insert(ctx, transaction), mocks.AbortedTransaction)
		wantDatabaseError(t, transaction.DeleteResetTokens(ctx, fixture.userID), mocks.AbortedTransaction)
		wantDatabaseError(t, transaction.DeleteResetMail(ctx, fixture.user.email), mocks.AbortedTransaction)
		wantDatabaseError(t, transaction.ReplacePasswordHash(ctx, fixture.userID, mocks.ReplacementHash), mocks.AbortedTransaction)
		wantDatabaseError(t, transaction.MarkEmailVerified(ctx, fixture.userID, now), mocks.AbortedTransaction)
		wantDatabaseError(t, transaction.RevokeSessions(ctx, fixture.userID, "", now), mocks.AbortedTransaction)
		err := transaction.Enqueue(ctx, registrationMessage(row), row.SealedToken, now)
		wantDatabaseError(t, err, mocks.AbortedTransaction)
		return err
	})

	wantDatabaseError(t, err, mocks.AbortedTransaction)
}

func TestShouldKeepAttemptsAfterRollback(t *testing.T) {
	stop := errors.New("stop")
	for name, expected := range map[string]error{"callback error": stop, "cancellation": context.Canceled} {
		t.Run("should preserve counted attempt for "+name, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx, cancel := context.WithCancel(fixture.accounts.ctx)
			defer cancel()
			link := fixture.firstLink()
			fixture.seedLinks(t, link)
			token, err := fixture.store.MarkResetAttempt(ctx, link.digest, attemptLimit)
			check(t, err)
			link.attempts++
			wantReset(t, token, link)
			written := false

			err = fixture.withOwner(ctx, func(transaction credentials.Tx) error {
				if err := transaction.ReplacePasswordHash(ctx, fixture.userID, mocks.ReplacementHash); err != nil {
					return err
				}
				written = true
				if errors.Is(expected, context.Canceled) {
					cancel()
					return nil
				}
				return stop
			})

			wantCredentialFailure(t, err, expected)
			if !written {
				t.Fatal("replacement did not complete")
			}
			fixture.wantAccounts(t)
			fixture.wantLinks(t, link)
			wantConnections(t, fixture.accounts.pool)
		})
	}
}

func TestShouldReportRejectedCredentialCommit(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	ctx := fixture.accounts.ctx
	link := fixture.firstLink()
	var duplicate error

	err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
		if err := link.insert(ctx, transaction); err != nil {
			return err
		}
		duplicate = link.insert(ctx, transaction)
		return nil
	})

	wantDatabaseError(t, duplicate, mocks.DuplicateKey)
	wantCredentialFailure(t, err, pgx.ErrTxCommitRollback)
	fixture.wantLinks(t)
}

func TestShouldRollbackRejectedSessionWrites(t *testing.T) {
	for _, testCase := range []struct{ name, constraint, query string }{
		{"should roll back credentials when credential version update fails", "reject_version_change", mocks.RejectVersionChange},
		{"should roll back credentials when session revocation fails", "reject_session_change", mocks.RejectSessionChange},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newCredentialFixture(t, "")
			ctx := fixture.accounts.ctx
			sessions := fixture.sessions(t)
			fixture.accounts.execute(t, testCase.query)

			err := fixture.withOwner(ctx, func(transaction credentials.Tx) error {
				if err := transaction.ReplacePasswordHash(ctx, fixture.userID, mocks.ReplacementHash); err != nil {
					return err
				}
				return transaction.RevokeSessions(ctx, fixture.userID, "", fixture.accounts.now)
			})

			wantConstraint(t, err, testCase.constraint)
			fixture.wantAccounts(t)
			fixture.wantSessions(t, sessions, mocks.Version)
		})
	}
}

func TestShouldRestoreCredentialsAfterRejectedNotice(t *testing.T) {
	fixture := newCredentialFixture(t, "")
	ctx := fixture.accounts.ctx
	first, prior, foreign := fixture.links()
	fixture.seedLinks(t, first, prior, foreign)
	mailbox := outboxFixture{pool: fixture.accounts.pool}
	reset := mailbox.seed(t, fixture.mail(outbox.KindPasswordReset, fixture.user.email))
	sessions := fixture.sessions(t)
	notice := fixture.mail(outbox.KindPasswordChanged, fixture.user.email)

	err := fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
		if err := fixture.replace(ctx, transaction); err != nil {
			return err
		}
		return transaction.Enqueue(ctx, registrationMessage(notice), []byte{}, notice.CreatedAt)
	})

	wantConstraint(t, err, mocks.SealedCheck)
	fixture.wantAccounts(t)
	fixture.wantSessions(t, sessions, mocks.Version)
	fixture.wantLinks(t, first, prior, foreign)
	fixture.wantMail(t, reset)
}
