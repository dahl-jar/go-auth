package sessionstoretests

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

var (
	issued         = time.Unix(1800000000, 123000).UTC()
	rotationTime   = issued.Add(time.Minute)
	revocationTime = rotationTime.Add(time.Minute)
)

type sessionFixture struct {
	pool   *pgxpool.Pool
	store  session.Store
	userID int64
	user   postgresstoretest.User
}

func newUser() postgresstoretest.User {
	return postgresstoretest.User{Username: rand.Text() + mocks.Domain, Email: strings.ToLower(rand.Text()) + mocks.Domain, PasswordHash: rand.Text(), EmailVerified: true, CredentialVersion: mocks.Version}
}

func newSessionFixture(t *testing.T) sessionFixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	_, err := pool.Exec(t.Context(), mocks.Offset)
	testlogs.Must(t, err)
	user := newUser()
	return sessionFixture{pool, postgresstore.New(pool), postgresstoretest.InsertUser(t, pool, user), user}
}

func tokenFor(userID int64) session.NewRefreshToken {
	return session.NewRefreshToken{UserID: userID, TokenHash: rand.Text(), IssuedAt: issued, ExpiresAt: issued.Add(time.Hour)}
}

func (fixture sessionFixture) seed(t *testing.T, userID int64) testrows.RefreshTokenRow {
	t.Helper()
	token := tokenFor(userID)
	return testrows.RefreshTokenRow{ID: postgresstoretest.SeedToken(t, fixture.pool, token), UserID: token.UserID, TokenHash: token.TokenHash, IssuedAt: token.IssuedAt, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent}
}

func (fixture sessionFixture) wantTokens(t *testing.T, want ...testrows.RefreshTokenRow) {
	t.Helper()
	testrows.WantRefreshTokens(t, testrows.ReadRefreshTokens(t, t.Context(), fixture.pool), want...)
}

func (fixture sessionFixture) deleted(t *testing.T) int64 {
	t.Helper()
	user := newUser()
	user.Deleted = true
	return postgresstoretest.InsertUser(t, fixture.pool, user)
}

type lookupResult struct {
	locked, unlocked           session.StoredUser
	probeError, errorFromStore error
}

func (fixture sessionFixture) lookupUserByIdentifier(ctx context.Context, username, email string) lookupResult {
	var result lookupResult
	result.errorFromStore = fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		var err error
		result.locked, err = transaction.LockUserByIdentifier(ctx, username, email)
		if err != nil {
			return err
		}
		result.probeError = testlocks.Probe(ctx, fixture.pool, testlocks.ProbeUserLock, result.locked.ID)
		result.unlocked, err = fixture.store.UserByIdentifier(ctx, username, email)
		return err
	})
	return result
}

func (fixture sessionFixture) seedUsernameMatch(t *testing.T) (session.StoredUser, string, string) {
	t.Helper()
	name := strings.TrimSuffix(fixture.user.Email, mocks.Domain)
	usernameMatch := newUser()
	usernameMatch.Username = strings.ToUpper(name) + mocks.Domain
	usernameMatchID := postgresstoretest.InsertUser(t, fixture.pool, usernameMatch)
	expected := session.StoredUser{ID: usernameMatchID, PasswordHash: usernameMatch.PasswordHash, EmailVerified: true, CredentialVersion: mocks.Version}
	return expected, strings.ToUpper(fixture.user.Email), fixture.user.Email
}

func wantMatchingLookups(t *testing.T, result lookupResult) {
	t.Helper()
	testlogs.Must(t, result.errorFromStore)
	if !testlocks.HasCode(result.probeError, mocks.LockUnavailable) {
		t.Error("user row unlocked")
	}
	if result.locked != result.unlocked {
		t.Error("unlocked user differs from locked user")
	}
}

func (fixture sessionFixture) shadowedEmail(t *testing.T) (int64, string) {
	t.Helper()
	user := newUser()
	user.EmailVerified = false
	userID := postgresstoretest.InsertUser(t, fixture.pool, user)
	deletedUser := newUser()
	deletedUser.Username = user.Email
	deletedUser.Deleted = true
	postgresstoretest.InsertUser(t, fixture.pool, deletedUser)
	return userID, user.Email
}

func (fixture sessionFixture) seedDeletedUser(t *testing.T) (postgresstoretest.User, int64, string) {
	t.Helper()
	user := newUser()
	user.Deleted = true
	userID := postgresstoretest.InsertUser(t, fixture.pool, user)
	return user, userID, fixture.seed(t, userID).TokenHash
}

func wantMissingUser(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, session.ErrUserNotFound) {
		t.Errorf("missing user: %v", err)
	}
}

func (fixture sessionFixture) wantPasswordHash(t *testing.T, passwordHash string) {
	t.Helper()
	storedHash, version := testrows.ReadUserPassword(t, t.Context(), fixture.pool, fixture.userID)
	if storedHash != passwordHash || version != mocks.Version {
		t.Error("hash or version incorrect")
	}
}

func (fixture sessionFixture) revokeRefreshToken(ctx context.Context, tokenHash string, when time.Time) (bool, error) {
	var changed bool
	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		var err error
		changed, err = transaction.RevokeRefreshToken(ctx, tokenHash, when)
		return err
	})
	return changed, err
}

func (fixture sessionFixture) requireRevokedToken(t *testing.T, token testrows.RefreshTokenRow) {
	t.Helper()
	changed, err := fixture.revokeRefreshToken(t.Context(), token.TokenHash, rotationTime)
	wantRevocation(t, changed, err)
}

func wantRevocation(t *testing.T, changed bool, err error) {
	t.Helper()
	testlogs.Must(t, err)
	if !changed {
		t.Error("token was not revoked")
	}
}

func wantNoRevocation(t *testing.T, changed bool, err error) {
	t.Helper()
	testlogs.Must(t, err)
	if changed {
		t.Error("token was revoked")
	}
}

func (fixture sessionFixture) successor(t *testing.T, prior *testrows.RefreshTokenRow, when time.Time) testrows.RefreshTokenRow {
	t.Helper()
	next := testrows.RefreshTokenRow{UserID: prior.UserID, ExpiresAt: prior.ExpiresAt, Persistent: prior.Persistent}
	next.TokenHash, next.IssuedAt = rand.Text(), when
	insertedID, err := rotateRefreshToken(t.Context(), fixture.store, prior.TokenHash, next.TokenHash, when)
	testlogs.Must(t, err)
	next.ID = insertedID
	prior.RevokedAt, prior.ReplacedBy = &when, &next.ID
	return next
}

func (fixture sessionFixture) rotatedPair(t *testing.T) (testrows.RefreshTokenRow, testrows.RefreshTokenRow) {
	t.Helper()
	original := fixture.seed(t, fixture.userID)
	next := fixture.successor(t, &original, rotationTime)
	return original, next
}

func (fixture sessionFixture) crossOwnerChain(t *testing.T) (testrows.RefreshTokenRow, testrows.RefreshTokenRow) {
	t.Helper()
	first := fixture.seed(t, fixture.userID)
	other := fixture.seed(t, postgresstoretest.InsertUser(t, fixture.pool, newUser()))
	ctx := t.Context()
	testlogs.Must(t, fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		return transaction.MarkRefreshTokenRotated(ctx, first.ID, other.ID, rotationTime)
	}))
	first.RevokedAt, first.ReplacedBy = &rotationTime, &other.ID
	return first, other
}

func (fixture sessionFixture) revokeUserRefreshTokens(ctx context.Context, userID int64) error {
	return fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		_, err := transaction.RevokeUserRefreshTokens(ctx, userID, revocationTime)
		return err
	})
}

func (fixture sessionFixture) group(t *testing.T) (testrows.RefreshTokenRow, testrows.RefreshTokenRow, testrows.RefreshTokenRow, testrows.RefreshTokenRow) {
	t.Helper()
	other := postgresstoretest.InsertUser(t, fixture.pool, newUser())
	return fixture.seed(t, fixture.userID), fixture.seed(t, fixture.userID), fixture.seed(t, fixture.userID), fixture.seed(t, other)
}

func (fixture sessionFixture) wantVersions(t *testing.T, otherID int64) {
	t.Helper()
	owner, err := fixture.store.CredentialVersion(t.Context(), fixture.userID)
	testlogs.Must(t, err)
	other, err := fixture.store.CredentialVersion(t.Context(), otherID)
	testlogs.Must(t, err)
	if owner != mocks.Version+1 || other != mocks.Version {
		t.Errorf("versions = %d, %d, want %d, %d", owner, other, mocks.Version+1, mocks.Version)
	}
}

type rotationResult struct {
	insertedID int64
	replacedBy *int64
	err        error
}

func rotateRefreshToken(ctx context.Context, store session.Store, tokenHash, successor string, rotationTime time.Time) (int64, error) {
	var insertedID int64
	err := store.InTransaction(ctx, func(transaction session.Tx) error {
		owner, _, _, err := transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
		if err != nil {
			return err
		}
		token, err := transaction.LockRefreshToken(ctx, tokenHash)
		if err != nil {
			return err
		}
		insertedID, err = transaction.InsertRefreshToken(ctx, session.NewRefreshToken{UserID: owner, TokenHash: successor, IssuedAt: rotationTime, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent})
		if err != nil {
			return err
		}
		return transaction.MarkRefreshTokenRotated(ctx, token.ID, insertedID, rotationTime)
	})
	if err != nil {
		return 0, err
	}
	return insertedID, nil
}

type rotationAttempt struct {
	rotationResult
	tokenHash string
}

func rotateConcurrently(rotate func(string) rotationResult) (rotationAttempt, rotationAttempt) {
	start := make(chan struct{})
	var ready sync.WaitGroup
	results := make(chan rotationAttempt, mocks.Contenders)
	ready.Add(mocks.Contenders)
	for range mocks.Contenders {
		go func() {
			tokenHash := rand.Text()
			ready.Done()
			<-start
			results <- rotationAttempt{rotate(tokenHash), tokenHash}
		}()
	}
	ready.Wait()
	close(start)
	return <-results, <-results
}

func (fixture sessionFixture) wantSingleRotation(t *testing.T, token testrows.RefreshTokenRow, winner, loser rotationAttempt) {
	t.Helper()
	testlogs.Must(t, winner.err)
	testlogs.Must(t, loser.err)
	if winner.insertedID == 0 {
		winner, loser = loser, winner
	}
	if winner.insertedID <= 0 || winner.replacedBy != nil || loser.insertedID != 0 || loser.replacedBy == nil || *loser.replacedBy != winner.insertedID {
		t.Fatal("expected one linked rotation")
	}
	next := testrows.RefreshTokenRow{ID: winner.insertedID, UserID: token.UserID, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent}
	next.TokenHash, next.IssuedAt = winner.tokenHash, rotationTime
	token.RevokedAt, token.ReplacedBy = &rotationTime, &next.ID
	fixture.wantTokens(t, token, next)
}
