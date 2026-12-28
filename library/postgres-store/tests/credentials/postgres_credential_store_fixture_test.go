package credentialstoretests

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	activeSession   = "active"
	expiredSession  = "expired"
	boundarySession = "boundary"
	revokedSession  = "revoked"
	foreignSession  = "foreign"
)

type credentialFixture struct {
	ctx             context.Context
	pool            *pgxpool.Pool
	now             time.Time
	store           *postgresstore.CredentialStore
	user, otherUser postgresstoretest.Account
	userID, otherID int64
}

func newCredentialFixture(t *testing.T) credentialFixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), mocks.LockDeadline)
	t.Cleanup(cancel)
	user := postgresstoretest.VerifiedAccount()
	user.Verified = nil
	user.Version = mocks.Version
	otherUser := user
	otherUser.Name = mocks.OtherUser
	otherUser.Email = mocks.OtherEmail
	return credentialFixture{ctx, pool, mocks.RegistrationTime(), postgresstore.NewCredentialStore(pool), user, otherUser, postgresstoretest.SeedAccount(t, ctx, pool, user), postgresstoretest.SeedAccount(t, ctx, pool, otherUser)}
}

func (fixture credentialFixture) wantAccounts(t *testing.T) {
	t.Helper()
	postgresstoretest.WantAccount(t, fixture.ctx, fixture.pool, fixture.userID, fixture.user)
	postgresstoretest.WantAccount(t, fixture.ctx, fixture.pool, fixture.otherID, fixture.otherUser)
}

func (fixture credentialFixture) withOwner(work func(credentials.Tx) error) error {
	ctx := fixture.ctx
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

func (fixture credentialFixture) sessions(t *testing.T) []testrows.RefreshTokenRow {
	t.Helper()
	now := fixture.now
	prior := now.Add(-time.Minute)
	var records []testrows.RefreshTokenRow
	for _, hash := range []string{activeSession, "second", expiredSession, boundarySession, revokedSession, "", foreignSession} {
		token := session.NewRefreshToken{UserID: fixture.userID, TokenHash: hash, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), SessionID: uuid.NewV4().String()}
		switch hash {
		case expiredSession:
			token.ExpiresAt = prior
		case boundarySession:
			token.ExpiresAt = now
		case foreignSession:
			token.UserID = fixture.otherID
		}
		record := testrows.RefreshTokenRow{ID: postgresstoretest.SeedToken(t, fixture.pool, token), UserID: token.UserID, TokenHash: token.TokenHash, IssuedAt: token.IssuedAt, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent, SessionID: token.SessionID}
		if hash == revokedSession {
			postgresstoretest.Execute(t, fixture.ctx, fixture.pool, mocks.RevokeRefreshToken, hash, prior)
			record.RevokedAt = &prior
		}
		records = append(records, record)
	}
	return records
}

func (fixture credentialFixture) expectRevocations(records []testrows.RefreshTokenRow, hash string) {
	for index, record := range records {
		keep := record.TokenHash == hash && hash == activeSession
		if record.UserID == fixture.userID && record.RevokedAt == nil && !keep {
			records[index].RevokedAt = &fixture.now
		}
	}
}

func (fixture credentialFixture) wantSessions(t *testing.T, expected []testrows.RefreshTokenRow, version int) {
	t.Helper()
	testrows.WantRefreshTokens(t, testrows.ReadRefreshTokens(t, fixture.ctx, fixture.pool), expected...)
	for userID, want := range map[int64]int{fixture.userID: version, fixture.otherID: mocks.Version} {
		hash, actual := testrows.ReadUserPassword(t, fixture.ctx, fixture.pool, userID)
		if actual != want || hash != mocks.FirstHash {
			t.Fatalf("unexpected credentials for %d: version %d", userID, actual)
		}
	}
}

func (fixture credentialFixture) mail(kind string) postgresstoretest.OutboxRow {
	row := postgresstoretest.OutboxRow{Kind: kind, Recipient: fixture.user.Email, CreatedAt: fixture.now, NextAttemptAt: fixture.now, ExpiresAt: fixture.now.Add(mocks.LinkLifetime)}
	if kind == outbox.KindPasswordReset {
		row.SealedToken = []byte("sealed-reset")
		row.ExpiresAt = row.CreatedAt.Add(mocks.ResetLifetime)
	}
	return row
}

func (fixture credentialFixture) replace(transaction credentials.Tx) error {
	ctx := fixture.ctx
	if _, err := transaction.LockUserByID(ctx, fixture.userID); err != nil {
		return err
	}
	if _, err := transaction.LockResetToken(ctx, mocks.FirstDigest); err != nil {
		return err
	}
	if err := transaction.ReplacePasswordHash(ctx, fixture.userID, mocks.ReplacementHash); err != nil {
		return err
	}
	if err := transaction.MarkEmailVerified(ctx, fixture.userID, fixture.now); err != nil {
		return err
	}
	if err := transaction.RevokeSessions(ctx, fixture.userID, "", fixture.now); err != nil {
		return err
	}
	if err := transaction.DeleteResetMail(ctx, fixture.userID); err != nil {
		return err
	}
	return transaction.DeleteResetTokens(ctx, fixture.userID)
}

func wantDatabaseError(t *testing.T, err error, code string) {
	t.Helper()
	if !testlocks.HasCode(err, code) {
		t.Fatalf("want SQLSTATE %s, got %v", code, err)
	}
}

func (credentialFixture) wantMissingRow(t *testing.T, err error) {
	t.Helper()
	if err == nil || err.Error() != "postgresstore: locked credential row missing" {
		t.Fatalf("want missing credential row, got %v", err)
	}
}

func (fixture credentialFixture) withMissingOwner(work func(credentials.Tx) error) error {
	ctx := fixture.ctx
	return fixture.store.InTransaction(ctx, func(transaction credentials.Tx) error {
		if _, err := transaction.LockUserByID(ctx, mocks.MissingID); err != nil {
			return err
		}
		return work(transaction)
	})
}
