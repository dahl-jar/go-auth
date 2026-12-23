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
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/session"
)

func TestShouldRejectVersionOfDeletedUser(t *testing.T) {
	fixture := newSessionFixture(t)
	userID := fixture.deleted(t)

	_, err := fixture.store.CredentialVersion(t.Context(), userID)

	wantMissingUser(t, err)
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
	user, userID, tokenHash := fixture.seedDeletedUser(t)

	t.Run("should exclude deleted user identifiers", func(t *testing.T) {
		username, email := user.Username, user.Email

		storedUser, err := fixture.store.UserByIdentifier(t.Context(), username, email)

		if !errors.Is(err, session.ErrUserNotFound) || storedUser != (session.StoredUser{}) {
			t.Errorf("user lookup = %v, want missing user", err)
		}
	})
	t.Run("should flag a deleted token owner", func(t *testing.T) {
		ctx := t.Context()
		var owner int64
		var removed bool
		var lookupError error

		err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			owner, _, removed, lookupError = transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
			return nil
		})

		testlogs.Must(t, err)
		if lookupError != nil || owner != userID || !removed {
			t.Errorf("deleted owner = %d, deleted = %t, error = %v", owner, removed, lookupError)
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
	var expiry time.Time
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
		tokenProbe = testlocks.Probe(ctx, fixture.pool, mocks.ProbeToken, token.ID)
		return err
	})

	testlogs.Must(t, err)
	if !postgresstoretest.UTC(expiry, token.ExpiresAt) {
		t.Error("expected seeded expiry in UTC")
	}
	if deleted || ownerID != fixture.userID || version != mocks.Version || !testlocks.HasCode(ownerProbe, mocks.LockUnavailable) {
		t.Error("owner lock or version missing")
	}
	if lockedID != token.ID || !testlocks.HasCode(tokenProbe, mocks.LockUnavailable) {
		t.Error("token lock missing")
	}
}

func TestShouldReportMissingToken(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	var failure error

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		_, failure = transaction.LockRefreshToken(ctx, rand.Text())
		return nil
	})

	testlogs.Must(t, err)
	if !errors.Is(failure, session.ErrRefreshTokenNotFound) {
		t.Errorf("unexpected token error: %v", failure)
	}
}

func TestShouldKeepCredentialVersion(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	passwordHash := rand.Text()

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		return transaction.ReplacePasswordHash(ctx, fixture.userID, passwordHash)
	})

	testlogs.Must(t, err)
	fixture.wantPasswordHash(t, passwordHash)
}

func TestShouldReportDuplicateHash(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	token := fixture.seed(t, fixture.userID)

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		_, err := transaction.InsertRefreshToken(ctx, session.NewRefreshToken{UserID: token.UserID, TokenHash: token.TokenHash, IssuedAt: token.IssuedAt, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent})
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
	t.Run("should leave another user's successor active", func(t *testing.T) {
		fixture := newSessionFixture(t)
		first, other := fixture.crossOwnerChain(t)

		changed, err := fixture.revokeRefreshToken(t.Context(), first.TokenHash, revocationTime)

		wantNoRevocation(t, changed, err)
		fixture.wantTokens(t, first, other)
	})

	t.Run("should revoke the third token through the first", func(t *testing.T) {
		fixture := newSessionFixture(t)
		first := fixture.seed(t, fixture.userID)
		second := fixture.successor(t, &first, rotationTime)
		third := fixture.successor(t, &second, revocationTime)
		when := revocationTime.Add(time.Minute)

		changed, err := fixture.revokeRefreshToken(t.Context(), first.TokenHash, when)

		wantRevocation(t, changed, err)
		third.RevokedAt = &when
		fixture.wantTokens(t, first, second, third)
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

func TestShouldRevokeOnlyUserSessions(t *testing.T) {
	fixture := newSessionFixture(t)
	first, second, revoked, other := fixture.group(t)
	fixture.requireRevokedToken(t, revoked)

	err := fixture.revokeUserRefreshTokens(t.Context(), fixture.userID)

	testlogs.Must(t, err)
	first.RevokedAt, second.RevokedAt, revoked.RevokedAt = &revocationTime, &revocationTime, &rotationTime
	fixture.wantTokens(t, first, second, revoked, other)
	fixture.wantVersions(t, other.UserID)
}

func TestShouldIgnoreMissingOwner(t *testing.T) {
	t.Run("should ignore an unknown owner", func(t *testing.T) {
		fixture := newSessionFixture(t)
		token := fixture.seed(t, fixture.userID)

		err := fixture.revokeUserRefreshTokens(t.Context(), 0)

		testlogs.Must(t, err)
		fixture.wantTokens(t, token)
	})
	t.Run("should revoke for a deleted owner", func(t *testing.T) {
		fixture := newSessionFixture(t)
		token := fixture.seed(t, fixture.deleted(t))

		err := fixture.revokeUserRefreshTokens(t.Context(), token.UserID)

		testlogs.Must(t, err)
		token.RevokedAt = &revocationTime
		fixture.wantTokens(t, token)
	})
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
				successor := session.NewRefreshToken{UserID: owner, TokenHash: tokenHash, IssuedAt: rotationTime, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent}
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
