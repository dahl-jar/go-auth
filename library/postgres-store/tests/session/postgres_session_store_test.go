package sessionstoretests

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

func TestShouldRejectUninitializedSessionStore(t *testing.T) {
	for name, store := range map[string]*postgresstore.SessionStore{"nil store": nil, "nil pool": postgresstore.New(nil)} {
		t.Run("should reject work for "+name, func(t *testing.T) {
			ctx := postgresstoretest.Canceled(t.Context())
			var callbackCalls int

			user, lookupError := store.UserByIdentifier(ctx, "reader", "")
			transactionError := store.InTransaction(ctx, func(session.Tx) error {
				callbackCalls++
				return nil
			})
			version, active, accessError := store.AccessState(ctx, 1, "session", revocationTime)

			postgresstoretest.WantUninitialized(t, lookupError)
			postgresstoretest.WantUninitialized(t, transactionError)
			postgresstoretest.WantUninitialized(t, accessError)
			if user != (session.StoredUser{}) {
				t.Error("unexpected user")
			}
			if callbackCalls != 0 {
				t.Errorf("callback calls = %d, want 0", callbackCalls)
			}
			if version != 0 || active {
				t.Errorf("access state = (%d, %t), want (0, false)", version, active)
			}
		})
	}
}

func TestShouldIgnoreAnotherOwnersSession(t *testing.T) {
	fixture := newSessionFixture(t)
	first, _ := fixture.sharedSessionID(t)
	ctx := t.Context()
	var active bool

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		var err error
		active, err = transaction.IsSessionActive(ctx, first.UserID, first.SessionID, revocationTime)
		return err
	})

	testlogs.Must(t, err)
	if active {
		t.Error("another owner's session counted as active")
	}
}

func TestShouldPreferUsername(t *testing.T) {
	fixture := newSessionFixture(t)
	expected, username, email := fixture.seedUsernameMatch(t)
	ctx := postgresstoretest.BoundedContext(t, fixture.pool)

	result := fixture.lookupUserByIdentifier(ctx, username, email)

	wantMatchingLookups(t, result)
	if result.locked != expected {
		t.Error("incorrect username match")
	}
}

func TestShouldFindEmail(t *testing.T) {
	fixture := newSessionFixture(t)
	userID, email := fixture.shadowedEmail(t)
	ctx := postgresstoretest.BoundedContext(t, fixture.pool)
	username := strings.ToUpper(email)

	result := fixture.lookupUserByIdentifier(ctx, username, email)

	wantMatchingLookups(t, result)
	if result.locked.ID != userID || result.locked.EmailVerified {
		t.Error("incorrect email match")
	}
}

func TestShouldExcludeDeletedUsers(t *testing.T) {
	fixture := newSessionFixture(t)
	user, userID := fixture.seedDeletedUser(t)

	t.Run("should exclude deleted user identifiers", func(t *testing.T) {
		username, email := user.Username, user.Email

		storedUser, err := fixture.store.UserByIdentifier(t.Context(), username, email)

		if !errors.Is(err, session.ErrUserNotFound) || storedUser != (session.StoredUser{}) {
			t.Errorf("user lookup = %v, want missing user", err)
		}
	})
	t.Run("should reject password changes", func(t *testing.T) {
		ctx := t.Context()
		passwordHash := rand.Text()
		var updateError error

		err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			updateError = transaction.ReplacePasswordHash(ctx, userID, passwordHash)
			return nil
		})

		testlogs.Must(t, err)
		wantMissingUser(t, updateError)
	})
}

func TestShouldLockOwnerFirst(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := postgresstoretest.BoundedContext(t, fixture.pool)
	token := fixture.seed(t, fixture.userID)
	var ownerProbe, tokenProbe error
	var ownerID, lockedID int64
	var expiry, sessionExpiry time.Time
	var version int
	var deleted bool

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		var err error
		ownerID, version, deleted, err = transaction.LockUserByRefreshTokenHash(ctx, token.TokenHash)
		if err != nil {
			return err
		}
		ownerProbe = testlocks.Probe(ctx, fixture.pool, testlocks.ProbeUserLock, ownerID)
		if err := testlocks.Probe(ctx, fixture.pool, mocks.ProbeToken, token.ID); err != nil {
			return err
		}
		row, err := transaction.LockRefreshToken(ctx, token.TokenHash)
		lockedID = row.ID
		expiry = row.ExpiresAt
		sessionExpiry = row.SessionExpiresAt
		tokenProbe = testlocks.Probe(ctx, fixture.pool, mocks.ProbeToken, token.ID)
		return err
	})

	testlogs.Must(t, err)
	if !postgresstoretest.UTC(expiry, token.ExpiresAt) || !postgresstoretest.UTC(sessionExpiry, token.ExpiresAt) {
		t.Error("expected seeded expiry in UTC")
	}
	if deleted || ownerID != fixture.userID || version != mocks.Version || !testlocks.HasCode(ownerProbe, mocks.LockUnavailable) {
		t.Error("owner lock or version missing")
	}
	if lockedID != token.ID || !testlocks.HasCode(tokenProbe, mocks.LockUnavailable) {
		t.Error("token lock missing")
	}
}

func TestShouldReportDuplicateHash(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	token := fixture.seed(t, fixture.userID)

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		_, err := transaction.InsertRefreshToken(ctx, session.NewRefreshToken{UserID: token.UserID, TokenHash: token.TokenHash, IssuedAt: token.IssuedAt, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent, SessionID: token.SessionID, SessionExpiresAt: token.ExpiresAt})
		return err
	})

	if !testlocks.HasCode(err, mocks.DuplicateKey) {
		t.Errorf("duplicate: %v", err)
	}
	fixture.wantTokens(t, token)
}

func TestShouldRevokeOnce(t *testing.T) {
	t.Run("should lock a soft-deleted owner until revocation commits", func(t *testing.T) {
		fixture := newSessionFixture(t)
		token := fixture.seed(t, fixture.deleted(t))
		ctx := t.Context()
		var changed bool
		var ownerProbe error

		err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			var err error
			changed, err = transaction.RevokeRefreshToken(ctx, token.TokenHash, rotationTime)
			if err == nil {
				ownerProbe = testlocks.Probe(ctx, fixture.pool, testlocks.ProbeUserLock, token.UserID)
			}
			return err
		})

		wantRevocation(t, changed, err)
		if !testlocks.HasCode(ownerProbe, mocks.LockUnavailable) {
			t.Errorf("owner lock = %v, want SQLSTATE %s", ownerProbe, mocks.LockUnavailable)
		}
		token.RevokedAt = &rotationTime
		fixture.wantTokens(t, token)
	})
	t.Run("should leave another user's session active", func(t *testing.T) {
		fixture := newSessionFixture(t)
		first, other := fixture.sharedSessionID(t)

		changed, err := fixture.revokeRefreshToken(t.Context(), first.TokenHash, revocationTime)

		wantNoRevocation(t, changed, err)
		fixture.wantTokens(t, first, other)
	})

	t.Run("should revoke through a predecessor", func(t *testing.T) {
		fixture := newSessionFixture(t)
		first, next := fixture.rotatedPair(t)

		changed, err := fixture.revokeRefreshToken(t.Context(), first.TokenHash, revocationTime)

		wantRevocation(t, changed, err)
		next.RevokedAt = &revocationTime
		fixture.wantTokens(t, first, next)
	})

	t.Run("should ignore an unknown token", func(t *testing.T) {
		fixture := newSessionFixture(t)
		token := fixture.seed(t, fixture.userID)
		other := fixture.seed(t, fixture.userID)

		changed, err := fixture.revokeRefreshToken(t.Context(), rand.Text(), revocationTime)

		wantNoRevocation(t, changed, err)
		fixture.wantTokens(t, token, other)
	})
}

func TestShouldIgnoreMissingOwner(t *testing.T) {
	fixture := newSessionFixture(t)
	token := fixture.seed(t, fixture.userID)

	err := fixture.revokeUserRefreshTokens(t.Context(), 0)

	testlogs.Must(t, err)
	fixture.wantTokens(t, token)
}

func TestShouldWaitForOwnerBeforeRevoking(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := postgresstoretest.BoundedContext(t, fixture.pool)
	token := fixture.seed(t, fixture.userID)
	holder, userID := postgresstoretest.HoldUser(t, ctx, fixture.pool, fixture.userID)

	worker := testlocks.Start(t, ctx, func(ctx context.Context) error {
		return fixture.revokeUserRefreshTokens(ctx, userID)
	})
	testlocks.WaitForBlocked(t, ctx, fixture.pool, testlocks.TransactionLockWait, worker.Done)
	testlogs.Must(t, holder.Commit(ctx))

	testlogs.Must(t, <-worker.Result)
	token.RevokedAt = &revocationTime
	fixture.wantTokens(t, token)
}

func TestShouldRotateOnce(t *testing.T) {
	t.Run("should link exactly one concurrent rotation", func(t *testing.T) {
		fixture := newSessionFixture(t)
		ctx := postgresstoretest.BoundedContext(t, fixture.pool)
		original := fixture.seed(t, fixture.userID)

		winner, loser := rotateConcurrently(func(tokenHash string) rotationResult {
			var result rotationResult
			err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
				owner, _, _, err := transaction.LockUserByRefreshTokenHash(ctx, original.TokenHash)
				if err != nil {
					return err
				}
				token, err := transaction.LockRefreshToken(ctx, original.TokenHash)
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
				successor := session.NewRefreshToken{UserID: owner, TokenHash: tokenHash, IssuedAt: rotationTime, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent, SessionID: token.SessionID, SessionExpiresAt: token.SessionExpiresAt}
				result.insertedID, err = transaction.InsertRefreshToken(ctx, successor)
				if err != nil {
					return err
				}
				return transaction.MarkRefreshTokenRotated(ctx, token.ID, result.insertedID, rotationTime)
			})
			if err != nil {
				return rotationResult{err: err}
			}
			return result
		})

		fixture.wantSingleRotation(t, original, winner, loser)
	})
	t.Run("should reject a second rotation", func(t *testing.T) {
		fixture := newSessionFixture(t)
		ctx := postgresstoretest.BoundedContext(t, fixture.pool)
		original, next := fixture.rotatedPair(t)

		err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			return transaction.MarkRefreshTokenRotated(ctx, original.ID, next.ID, revocationTime)
		})

		if !errors.Is(err, session.ErrRefreshTokenNotFound) {
			t.Errorf("second rotation: %v", err)
		}
		fixture.wantTokens(t, original, next)
	})
	t.Run("should protect the successor", func(t *testing.T) {
		fixture := newSessionFixture(t)
		ctx := postgresstoretest.BoundedContext(t, fixture.pool)
		_, next := fixture.rotatedPair(t)

		_, err := fixture.pool.Exec(ctx, mocks.DeleteNext, next.ID)

		if !testlocks.HasCode(err, mocks.ForeignKey) {
			t.Fatalf("successor delete = %v, want SQLSTATE %s", err, mocks.ForeignKey)
		}
	})
}
