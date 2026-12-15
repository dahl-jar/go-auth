package postgresstoretests

import (
	"context"
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldRejectUninitializedCredentialStore(t *testing.T) {
	for name, store := range map[string]*postgresstore.CredentialStore{"nil": nil, "zero": {}} {
		t.Run("should reject work for "+name+" canceled", func(t *testing.T) {
			ctx := canceled(t.Context())
			var result credentialWork

			result.owner, result.lookupError = store.UserByID(ctx, mocks.MissingID)
			result.token, result.attemptError = store.MarkResetAttempt(ctx, mocks.FirstDigest, attemptLimit)
			result.count, result.purgeError = store.DeleteExpiredResetTokens(ctx, mocks.RegistrationTime(), 1)
			result.transactionError = store.InTransaction(ctx, result.countCallback)

			wantRejectedWork(t, result, wantUninitialized)
		})
	}
}

func TestShouldSkipUnavailableCredentialWork(t *testing.T) {
	t.Run("should skip work for canceled", func(t *testing.T) {
		fixture := newCredentialFixture(t)
		ctx := canceled(fixture.accounts.ctx)
		var result credentialWork

		result.owner, result.lookupError = fixture.store.UserByID(ctx, mocks.MissingID)
		result.token, result.attemptError = fixture.store.MarkResetAttempt(ctx, mocks.FirstDigest, attemptLimit)
		result.count, result.purgeError = fixture.store.DeleteExpiredResetTokens(ctx, mocks.RegistrationTime(), 1)
		result.transactionError = fixture.store.InTransaction(ctx, result.countCallback)

		wantRejectedWork(t, result, func(t *testing.T, err error) {
			t.Helper()
			wantCredentialFailure(t, err, context.Canceled)
		})
	})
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

func TestShouldReturnCredentialReadErrors(t *testing.T) {
	fixture := newCredentialFixture(t)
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

func TestShouldRestoreCredentialsAfterRejectedNotice(t *testing.T) {
	fixture := newCredentialFixture(t)
	ctx := fixture.accounts.ctx
	first, prior, foreign := fixture.links()
	mailbox := outboxFixture{pool: fixture.accounts.pool}
	reset := mailbox.seed(t, fixture.mail(outbox.KindPasswordReset, fixture.user.email))
	first.mailID = reset.ID
	fixture.seedLinks(t, first, prior, foreign)
	sessions := fixture.sessions(t)
	notice := fixture.mail(outbox.KindPasswordChanged, fixture.user.email)

	err := fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
		if err := fixture.replace(ctx, transaction); err != nil {
			return err
		}
		_, err := transaction.Enqueue(ctx, registrationMessage(notice), []byte{}, notice.CreatedAt)
		return err
	})

	wantConstraint(t, err, mocks.SealedCheck)
	fixture.wantAccounts(t)
	fixture.wantSessions(t, sessions, mocks.Version)
	fixture.wantLinks(t, first, prior, foreign)
	fixture.wantMail(t, reset)
}
