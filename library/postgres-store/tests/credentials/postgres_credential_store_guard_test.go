package credentialstoretests

import (
	"context"
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldRejectUninitializedCredentialStore(t *testing.T) {
	for name, store := range map[string]*postgresstore.CredentialStore{"nil": nil, "zero": {}} {
		t.Run("should reject work for "+name+" canceled", func(t *testing.T) {
			ctx := postgresstoretest.Canceled(t.Context())

			result := runCredentialWork(ctx, store)

			wantRejectedWork(t, result, postgresstoretest.WantUninitialized)
		})
	}
}

func TestShouldSkipCanceledCredentialWork(t *testing.T) {
	fixture := newCredentialFixture(t)
	ctx := postgresstoretest.Canceled(fixture.ctx)

	result := runCredentialWork(ctx, fixture.store)

	wantRejectedWork(t, result, func(t *testing.T, err error) {
		t.Helper()
		testlogs.WantError(t, err, context.Canceled)
	})
}

func runCredentialWork(ctx context.Context, store *postgresstore.CredentialStore) credentialWork {
	var result credentialWork

	result.owner, result.lookupError = store.UserByID(ctx, mocks.MissingID)
	result.token, result.attemptError = store.MarkResetAttempt(ctx, mocks.FirstDigest, mocks.AttemptLimit)
	result.count, result.purgeError = store.DeleteExpiredResetTokens(ctx, mocks.RegistrationTime(), 1)
	result.transactionError = store.InTransaction(ctx, result.countCallback)

	return result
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
	ctx := fixture.ctx
	link := fixture.firstLink()
	fixture.seedLinks(t, link)

	err := fixture.withOwner(func(transaction credentials.Tx) error {
		wantDatabaseError(t, transaction.InsertResetToken(ctx, link.userID, link.digest, link.mailID, link.issued, link.expires), mocks.DuplicateKey)
		emailOwner, err := transaction.LockUserByEmail(ctx, fixture.user.Email)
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
	ctx := fixture.ctx
	first, prior, foreign := fixture.links()
	reset := fixture.mail(outbox.KindPasswordReset)
	reset.ID = postgresstoretest.InsertOutboxRow(t, fixture.pool, reset)
	first.mailID = reset.ID
	fixture.seedLinks(t, first, prior, foreign)
	sessions := fixture.sessions(t)
	notice := fixture.mail(outbox.KindPasswordChanged)

	err := fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
		if err := fixture.replace(transaction); err != nil {
			return err
		}
		_, err := transaction.Enqueue(ctx, outbox.Message{Kind: notice.Kind, Recipient: notice.Recipient, ExpiresAt: notice.ExpiresAt}, []byte{}, notice.CreatedAt)
		return err
	})

	postgresstoretest.WantConstraint(t, err, mocks.SealedCheck)
	fixture.wantAccounts(t)
	fixture.wantSessions(t, sessions, mocks.Version)
	fixture.wantLinks(t, first, prior, foreign)
	testrows.WantOutboxRows(t, fixture.pool, reset)
}
