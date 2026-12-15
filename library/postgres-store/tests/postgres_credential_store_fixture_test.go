package postgresstoretests

import (
	"cmp"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	activeSession   = "active"
	secondSession   = "second"
	expiredSession  = "expired"
	boundarySession = "boundary"
	revokedSession  = "revoked"
	foreignSession  = "foreign"
	noSessions      = "empty table"
)

type credentialFixture struct {
	accounts        registrationFixture
	store           *postgresstore.CredentialStore
	user, otherUser account
	userID, otherID int64
}

func newCredentialFixture(t *testing.T, otherName string) credentialFixture {
	t.Helper()
	accounts := newRegistrationFixture(t)
	user := verifiedAccount()
	user.verified = nil
	user.version = mocks.Version
	otherUser := user
	otherUser.name = cmp.Or(otherName, mocks.OtherUser)
	otherUser.email = mocks.OtherEmail
	return credentialFixture{accounts, postgresstore.NewCredentialStore(accounts.pool), user, otherUser, accounts.seed(t, accounts.pool, user), accounts.seed(t, accounts.pool, otherUser)}
}

func (fixture *credentialFixture) prepareOwner(t *testing.T, state string) int64 {
	t.Helper()
	switch state {
	case "missing":
		return mocks.MissingID
	case "deleted":
		fixture.user.deleted = &fixture.accounts.now
		fixture.accounts.execute(t, mocks.MarkUserDeleted, fixture.userID, fixture.accounts.now)
	}
	return fixture.userID
}

func (fixture credentialFixture) wantAccounts(t *testing.T) {
	t.Helper()
	fixture.accounts.wantUser(t, fixture.userID, fixture.user)
	fixture.accounts.wantUser(t, fixture.otherID, fixture.otherUser)
}

func (fixture credentialFixture) withOwner(ctx context.Context, work func(credentials.Tx) error) error {
	return fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
		owner, err := transaction.LockUserByID(ctx, fixture.userID)
		if err != nil {
			return err
		}
		if owner == nil || owner.ID != fixture.userID {
			return errors.New("missing credential owner")
		}
		return work(transaction)
	})
}

func (fixture credentialFixture) verify(timestamp time.Time) error {
	ctx := fixture.accounts.ctx
	return fixture.withOwner(ctx, func(transaction credentials.Tx) error {
		return transaction.MarkEmailVerified(ctx, fixture.userID, timestamp)
	})
}

func (fixture credentialFixture) sessions(t *testing.T) []tokenRecord {
	t.Helper()
	now := fixture.accounts.now
	prior := now.Add(-time.Minute)
	var records []tokenRecord
	for _, hash := range []string{activeSession, secondSession, expiredSession, boundarySession, revokedSession, "", foreignSession} {
		token := session.NewRefreshToken{UserID: fixture.userID, TokenHash: hash, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
		switch hash {
		case expiredSession:
			token.ExpiresAt = prior
		case boundarySession:
			token.ExpiresAt = now
		case foreignSession:
			token.UserID = fixture.otherID
		}
		record := tokenRecord{NewRefreshToken: token, tokenID: addToken(t, fixture.accounts.pool, token)}
		if hash == revokedSession {
			fixture.accounts.execute(t, mocks.RevokeRefreshToken, hash, prior)
			record.revoked = &prior
		}
		records = append(records, record)
	}
	return records
}

func (fixture credentialFixture) expectRevocations(records []tokenRecord, hash string) {
	for index, record := range records {
		keep := record.TokenHash == hash && (hash == activeSession || hash == secondSession)
		if record.UserID == fixture.userID && record.revoked == nil && !keep {
			records[index].revoked = &fixture.accounts.now
		}
	}
}

func (fixture credentialFixture) wantSessions(t *testing.T, expected []tokenRecord, version int) {
	t.Helper()
	sessionFixture{pool: fixture.accounts.pool}.wantRows(t, expected...)
	for userID, want := range map[int64]int{fixture.userID: version, fixture.otherID: mocks.Version} {
		var hash string
		var actual int
		check(t, fixture.accounts.pool.QueryRow(fixture.accounts.ctx, mocks.ReadUser, userID).Scan(&hash, &actual))
		if actual != want || hash != mocks.FirstHash {
			t.Fatalf("unexpected credentials for %d: version %d", userID, actual)
		}
	}
}

func (fixture credentialFixture) mail(kind, recipient string) postgresstoretest.OutboxRow {
	row := fixture.accounts.mail(kind, recipient)
	if kind == outbox.KindPasswordReset {
		row.SealedToken = []byte(mocks.ResetSeal)
		row.ExpiresAt = row.CreatedAt.Add(mocks.ResetLifetime)
	}
	return row
}

func (fixture credentialFixture) wantMail(t *testing.T, expected ...postgresstoretest.OutboxRow) {
	t.Helper()
	outboxFixture{pool: fixture.accounts.pool}.wantRows(t, expected...)
}

func (fixture credentialFixture) replace(ctx context.Context, transaction credentials.Tx) error {
	if _, err := transaction.LockUserByID(ctx, fixture.userID); err != nil {
		return err
	}
	if _, err := transaction.LockResetToken(ctx, mocks.FirstDigest); err != nil {
		return err
	}
	if err := transaction.ReplacePasswordHash(ctx, fixture.userID, mocks.ReplacementHash); err != nil {
		return err
	}
	if err := transaction.MarkEmailVerified(ctx, fixture.userID, fixture.accounts.now); err != nil {
		return err
	}
	if err := transaction.RevokeSessions(ctx, fixture.userID, "", fixture.accounts.now); err != nil {
		return err
	}
	if err := transaction.DeleteResetTokens(ctx, fixture.userID); err != nil {
		return err
	}
	return transaction.DeleteResetMail(ctx, fixture.user.email)
}

func wantDatabaseError(t *testing.T, err error, code string) {
	t.Helper()
	if !hasCode(err, code) {
		t.Fatalf("want SQLSTATE %s, got %v", code, err)
	}
}

func (credentialFixture) wantMissingRow(t *testing.T, err error) {
	t.Helper()
	if err == nil || err.Error() != "postgresstore: locked credential row missing" {
		t.Fatalf("want missing credential row, got %v", err)
	}
}

func (fixture credentialFixture) unavailable(t *testing.T, state string) (context.Context, error) {
	t.Helper()
	if state == "canceled" {
		return canceled(fixture.accounts.ctx), context.Canceled
	}
	return fixture.accounts.ctx, fixture.accounts.closedPool(t)
}

func wantCredentialFailure(t *testing.T, err, expected error) {
	t.Helper()
	if !errors.Is(err, expected) {
		t.Fatalf("got %v, want %v", err, expected)
	}
}
