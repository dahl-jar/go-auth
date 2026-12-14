package postgresstoretests

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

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
	check(t, err)
	user := newUser()
	return sessionFixture{pool, postgresstore.New(pool), postgresstoretest.InsertUser(t, pool, user), user}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tokenFor(userID int64) session.NewRefreshToken {
	return session.NewRefreshToken{UserID: userID, TokenHash: rand.Text(), IssuedAt: issued, ExpiresAt: issued.Add(time.Hour)}
}

func addToken(t *testing.T, pool *pgxpool.Pool, token session.NewRefreshToken) int64 {
	t.Helper()

	var tokenID int64
	check(t, pool.QueryRow(t.Context(), mocks.SeedToken, token.TokenHash, token.UserID, token.ExpiresAt, token.IssuedAt, token.Persistent).Scan(&tokenID))
	return tokenID
}

type tokenRecord struct {
	session.NewRefreshToken
	tokenID int64
	revoked *time.Time
	link    *int64
}

func (fixture sessionFixture) seed(t *testing.T, userID int64) tokenRecord {
	t.Helper()
	token := tokenFor(userID)
	return tokenRecord{NewRefreshToken: token, tokenID: addToken(t, fixture.pool, token)}
}

func (fixture sessionFixture) wantRows(t *testing.T, want ...tokenRecord) {
	t.Helper()
	rows, err := fixture.pool.Query(t.Context(), mocks.ReadTokens)
	check(t, err)
	defer rows.Close()
	var position int
	for rows.Next() {
		var token tokenRecord
		check(t, rows.Scan(&token.tokenID, &token.TokenHash, &token.UserID, &token.IssuedAt, &token.ExpiresAt, &token.Persistent, &token.revoked, &token.link))
		if position >= len(want) || !token.matches(want[position]) {
			t.Errorf("unexpected token row %d at position %d", token.tokenID, position)
		}
		position++
	}
	check(t, rows.Err())
	if position != len(want) {
		t.Errorf("got %d rows, want %d", position, len(want))
	}
}

func (token tokenRecord) matches(expected tokenRecord) bool {
	return token.tokenID == expected.tokenID && token.UserID == expected.UserID && token.TokenHash == expected.TokenHash &&
		token.Persistent == expected.Persistent && token.IssuedAt.Equal(expected.IssuedAt) && token.ExpiresAt.Equal(expected.ExpiresAt) &&
		sameTime(token.revoked, expected.revoked) && same(token.link, expected.link)
}

func sameTime(actual, expected *time.Time) bool {
	return actual == expected || actual != nil && expected != nil && actual.Equal(*expected)
}

func same[T comparable](actual, expected *T) bool {
	return actual == expected || actual != nil && expected != nil && *actual == *expected
}

func probe(ctx context.Context, pool *pgxpool.Pool, query string, rowID int64) error {
	var found int64
	return pool.QueryRow(ctx, query, rowID).Scan(&found)
}

func hasCode(err error, code string) bool {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	return ok && postgresError.Code == code
}

func (fixture sessionFixture) bounded(t *testing.T) context.Context {
	t.Helper()
	if fixture.pool.Config().MaxConns != mocks.Contenders {
		t.Fatal("wrong pool size")
	}
	ctx, cancel := context.WithTimeout(t.Context(), mocks.TestTimeout)
	t.Cleanup(cancel)
	return ctx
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

func wantMatchingLookups(t *testing.T, result lookupResult) {
	t.Helper()
	check(t, result.errorFromStore)
	if !hasCode(result.probeError, mocks.LockUnavailable) {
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

func (fixture sessionFixture) unavailableUser(t *testing.T, deleted bool) (postgresstoretest.User, int64, string) {
	t.Helper()
	user := newUser()
	user.Deleted = deleted
	var userID int64
	tokenHash := rand.Text()
	if deleted {
		userID = postgresstoretest.InsertUser(t, fixture.pool, user)
		tokenHash = fixture.seed(t, userID).TokenHash
	}
	return user, userID, tokenHash
}

func wantMissingUser(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, session.ErrUserNotFound) {
		t.Errorf("missing user: %v", err)
	}
}

func (fixture sessionFixture) wantPasswordHash(t *testing.T, passwordHash string) {
	t.Helper()
	ctx := t.Context()
	var storedHash string
	var version int
	check(t, fixture.pool.QueryRow(ctx, mocks.ReadUser, fixture.userID).Scan(&storedHash, &version))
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

func (fixture sessionFixture) requireRevokedToken(t *testing.T, token tokenRecord) {
	t.Helper()
	changed, err := fixture.revokeRefreshToken(t.Context(), token.TokenHash, rotationTime)
	wantRevocation(t, changed, err)
}

func wantRevocation(t *testing.T, changed bool, err error) {
	t.Helper()
	check(t, err)
	if !changed {
		t.Error("token was not revoked")
	}
}

func wantNoRevocation(t *testing.T, changed bool, err error) {
	t.Helper()
	check(t, err)
	if changed {
		t.Error("token was revoked")
	}
}

func (fixture sessionFixture) successor(t *testing.T, prior *tokenRecord, when time.Time) tokenRecord {
	t.Helper()
	next := tokenRecord{NewRefreshToken: prior.NewRefreshToken}
	next.TokenHash, next.IssuedAt = rand.Text(), when
	result := rotateRefreshToken(t.Context(), fixture.store, prior.TokenHash, next.TokenHash, when)
	check(t, result.err)
	next.tokenID = result.insertedID
	prior.revoked, prior.link = &when, &next.tokenID
	return next
}

func (fixture sessionFixture) crossOwnerChain(t *testing.T) (tokenRecord, tokenRecord) {
	t.Helper()
	first := fixture.seed(t, fixture.userID)
	other := fixture.seed(t, postgresstoretest.InsertUser(t, fixture.pool, newUser()))
	ctx := t.Context()
	check(t, fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		return transaction.MarkRefreshTokenRotated(ctx, first.tokenID, other.tokenID, rotationTime)
	}))
	first.revoked, first.link = &rotationTime, &other.tokenID
	return first, other
}

func (fixture sessionFixture) revokeUserRefreshTokens(ctx context.Context, userID int64) error {
	return fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		_, err := transaction.RevokeUserRefreshTokens(ctx, userID, revocationTime)
		return err
	})
}

func (fixture sessionFixture) group(t *testing.T) (tokenRecord, tokenRecord, tokenRecord, tokenRecord) {
	t.Helper()
	other := postgresstoretest.InsertUser(t, fixture.pool, newUser())
	return fixture.seed(t, fixture.userID), fixture.seed(t, fixture.userID), fixture.seed(t, fixture.userID), fixture.seed(t, other)
}

func (fixture sessionFixture) wantVersions(t *testing.T, otherID int64) {
	t.Helper()
	owner, err := fixture.store.CredentialVersion(t.Context(), fixture.userID)
	check(t, err)
	other, err := fixture.store.CredentialVersion(t.Context(), otherID)
	check(t, err)
	if owner != mocks.Version+1 || other != mocks.Version {
		t.Errorf("versions = %d, %d, want %d, %d", owner, other, mocks.Version+1, mocks.Version)
	}
}

func observe(ctx context.Context, holder pgx.Tx, done <-chan struct{}) error {
	for {
		select {
		case <-done:
			return errors.New("revocation finished before release")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		var blocked bool
		if err := holder.QueryRow(ctx, mocks.Waiting).Scan(&blocked); err != nil {
			return err
		}
		if blocked {
			return nil
		}
	}
}

type rotationResult struct {
	insertedID int64
	replacedBy *int64
	err        error
}

func rotateRefreshToken(ctx context.Context, store session.Store, tokenHash, successor string, rotationTime time.Time) rotationResult {
	var result rotationResult
	err := store.InTransaction(ctx, func(transaction session.Tx) error {
		owner, _, _, err := transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
		if err != nil {
			return err
		}
		token, err := transaction.LockRefreshToken(ctx, tokenHash)
		if err != nil {
			return err
		}
		if token.UserID != owner {
			return errors.New("owner mismatch")
		}
		if token.RevokedAt != nil || token.ReplacedBy != nil {
			result.replacedBy = token.ReplacedBy
			return nil
		}
		result.insertedID, err = transaction.InsertRefreshToken(ctx, session.NewRefreshToken{UserID: owner, TokenHash: successor, IssuedAt: rotationTime, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent})
		if err != nil {
			return err
		}
		return transaction.MarkRefreshTokenRotated(ctx, token.ID, result.insertedID, rotationTime)
	})
	if err != nil {
		return rotationResult{err: err}
	}
	return result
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

func (fixture sessionFixture) wantSingleRotation(t *testing.T, token tokenRecord, winner, loser rotationAttempt) (tokenRecord, tokenRecord) {
	t.Helper()
	check(t, winner.err)
	check(t, loser.err)
	if winner.insertedID == 0 {
		winner, loser = loser, winner
	}
	if winner.insertedID <= 0 || winner.replacedBy != nil || loser.insertedID != 0 || !same(loser.replacedBy, &winner.insertedID) {
		t.Fatal("expected one linked rotation")
	}
	next := tokenRecord{NewRefreshToken: token.NewRefreshToken, tokenID: winner.insertedID}
	next.TokenHash, next.IssuedAt = winner.tokenHash, rotationTime
	token.revoked, token.link = &rotationTime, &next.tokenID
	fixture.wantRows(t, token, next)
	return token, next
}

func (fixture sessionFixture) holdOwner(t *testing.T, ctx context.Context) (pgx.Tx, int64) {
	t.Helper()
	holder, err := fixture.pool.Begin(ctx)
	check(t, err)
	t.Cleanup(func() { rollback(t, ctx, holder) })
	var userID int64
	check(t, holder.QueryRow(ctx, mocks.HoldUser, fixture.userID).Scan(&userID))
	return holder, userID
}
