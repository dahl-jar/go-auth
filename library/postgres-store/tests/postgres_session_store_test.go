package postgresstoretests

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

func TestShouldReadLiveVersion(t *testing.T) {
	fixture := newSessionFixture(t)
	for _, userID := range []int64{fixture.deleted(t)} {
		t.Run("should reject an unavailable user", func(t *testing.T) {
			ctx := t.Context()

			_, err := fixture.store.CredentialVersion(ctx, userID)

			wantMissingUser(t, err)
		})
	}
}

func TestShouldPreferUsername(t *testing.T) {
	fixture := newSessionFixture(t)
	user := newUser()
	user.Email = strings.ToLower(fixture.user.Username)
	postgresstoretest.InsertUser(t, fixture.pool, user)
	ctx := fixture.bounded(t)
	email := user.Email
	username := strings.ToUpper(email)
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

	wantMatchingLookups(t, result)
	if result.locked != (session.StoredUser{ID: fixture.userID, PasswordHash: fixture.user.PasswordHash, EmailVerified: true, CredentialVersion: mocks.Version}) {
		t.Error("incorrect username match")
	}
}

func TestShouldFindEmail(t *testing.T) {
	fixture := newSessionFixture(t)
	userID, email := fixture.shadowedEmail(t)
	ctx := fixture.bounded(t)
	username := strings.ToUpper(email)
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

	wantMatchingLookups(t, result)
	if result.locked.ID != userID || result.locked.EmailVerified {
		t.Error("incorrect email match")
	}
}

func TestShouldExcludeDeletedUsers(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	for _, deleted := range []bool{true, false} {
		user, userID, tokenHash := fixture.unavailableUser(t, deleted)
		if deleted {
			t.Run("should exclude unavailable identifiers", func(t *testing.T) {
				username, email := user.Username, user.Email

				storedUser, err := fixture.store.UserByIdentifier(ctx, username, email)

				if !errors.Is(err, session.ErrUserNotFound) || storedUser != (session.StoredUser{}) {
					t.Errorf("user lookup = %v, want missing user", err)
				}
			})
		}
		t.Run("should distinguish deleted and unknown owners", func(t *testing.T) {
			var owner int64
			var removed bool
			var lookupError error

			err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
				owner, _, removed, lookupError = transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
				return nil
			})

			testlogs.Must(t, err)
			if deleted && (lookupError != nil || owner != userID || !removed) {
				t.Errorf("deleted owner = %d, deleted = %t, error = %v", owner, removed, lookupError)
			}
			if !deleted && !errors.Is(lookupError, session.ErrUserNotFound) {
				t.Errorf("missing owner: %v", lookupError)
			}
		})
		if deleted {
			t.Run("should reject password changes", func(t *testing.T) {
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
	}
}

func TestShouldLockOwnerFirst(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := fixture.bounded(t)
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
		if err := testlocks.Probe(ctx, fixture.pool, mocks.ProbeToken, token.tokenID); err != nil {
			return err
		}
		row, err := transaction.LockRefreshToken(ctx, token.TokenHash)
		lockedID = row.ID
		expiry = row.ExpiresAt
		tokenProbe = testlocks.Probe(ctx, fixture.pool, mocks.ProbeToken, token.tokenID)
		return err
	})

	testlogs.Must(t, err)
	if !utc(expiry, token.ExpiresAt) {
		t.Error("expected seeded expiry in UTC")
	}
	if deleted || ownerID != fixture.userID || version != mocks.Version || !testlocks.HasCode(ownerProbe, mocks.LockUnavailable) {
		t.Error("owner lock or version missing")
	}
	if lockedID != token.tokenID || !testlocks.HasCode(tokenProbe, mocks.LockUnavailable) {
		t.Error("token lock missing")
	}
}

func TestShouldReportMissingToken(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	t.Run("should report missing token on lookup", func(t *testing.T) {
		var failure error

		err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			_, failure = transaction.LockRefreshToken(ctx, rand.Text())
			return nil
		})

		testlogs.Must(t, err)
		if !errors.Is(failure, session.ErrRefreshTokenNotFound) {
			t.Errorf("unexpected token error: %v", failure)
		}
	})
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

func TestShouldRollbackOnError(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	abort := errors.New("abort")

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		if _, err := transaction.InsertRefreshToken(ctx, tokenFor(fixture.userID)); err != nil {
			return err
		}
		return abort
	})

	if !errors.Is(err, abort) {
		t.Errorf("rollback: %v", err)
	}
	fixture.wantRows(t)
}

func TestShouldReportDuplicateHash(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := t.Context()
	token := fixture.seed(t, fixture.userID)

	err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
		_, err := transaction.InsertRefreshToken(ctx, token.NewRefreshToken)
		return err
	})

	if !testlocks.HasCode(err, mocks.DuplicateKey) {
		t.Errorf("duplicate: %v", err)
	}
	fixture.wantRows(t, token)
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
		token.revoked = &rotationTime
		fixture.wantRows(t, token)
	})
	t.Run("should leave another user's successor active", func(t *testing.T) {
		fixture := newSessionFixture(t)
		first, other := fixture.crossOwnerChain(t)

		changed, err := fixture.revokeRefreshToken(t.Context(), first.TokenHash, revocationTime)

		wantNoRevocation(t, changed, err)
		fixture.wantRows(t, first, other)
	})

	t.Run("should revoke the third token through the first", func(t *testing.T) {
		fixture := newSessionFixture(t)
		first := fixture.seed(t, fixture.userID)
		second := fixture.successor(t, &first, rotationTime)
		third := fixture.successor(t, &second, revocationTime)
		when := revocationTime.Add(time.Minute)

		changed, err := fixture.revokeRefreshToken(t.Context(), first.TokenHash, when)

		wantRevocation(t, changed, err)
		third.revoked = &when
		fixture.wantRows(t, first, second, third)
	})

	fixture := newSessionFixture(t)
	token := fixture.seed(t, fixture.userID)
	other := fixture.seed(t, fixture.userID)
	t.Run("should revoke the selected token", func(t *testing.T) {
		tokenHash := token.TokenHash

		changed, err := fixture.revokeRefreshToken(t.Context(), tokenHash, rotationTime)

		wantRevocation(t, changed, err)
		token.revoked = &rotationTime
		fixture.wantRows(t, token, other)
	})
	t.Run("should ignore an unknown token", func(t *testing.T) {
		tokenHash := rand.Text()

		changed, err := fixture.revokeRefreshToken(t.Context(), tokenHash, revocationTime)

		wantNoRevocation(t, changed, err)
		fixture.wantRows(t, token, other)
	})
}

func TestShouldRevokeOnlyUserSessions(t *testing.T) {
	fixture := newSessionFixture(t)
	first, second, revoked, other := fixture.group(t)
	fixture.requireRevokedToken(t, revoked)

	err := fixture.revokeUserRefreshTokens(t.Context(), fixture.userID)

	testlogs.Must(t, err)
	first.revoked, second.revoked, revoked.revoked = &revocationTime, &revocationTime, &rotationTime
	fixture.wantRows(t, first, second, revoked, other)
	fixture.wantVersions(t, other.UserID)
}

func TestShouldIgnoreMissingOwner(t *testing.T) {
	fixture := newSessionFixture(t)
	token := fixture.seed(t, fixture.deleted(t))
	t.Run("should ignore an unknown owner", func(t *testing.T) {
		ctx := t.Context()

		err := fixture.revokeUserRefreshTokens(ctx, 0)

		testlogs.Must(t, err)
	})
	t.Run("should revoke for a deleted owner", func(t *testing.T) {
		ctx := t.Context()

		err := fixture.revokeUserRefreshTokens(ctx, token.UserID)

		testlogs.Must(t, err)
		token.revoked = &revocationTime
		fixture.wantRows(t, token)
	})
}

func TestShouldWaitForOwnerBeforeRevoking(t *testing.T) {
	fixture := newSessionFixture(t)
	ctx := fixture.bounded(t)
	token := fixture.seed(t, fixture.userID)
	holder, userID := fixture.holdOwner(t, ctx)

	worker := testlocks.Start(t, ctx, func(ctx context.Context) error {
		return fixture.revokeUserRefreshTokens(ctx, userID)
	})
	testlocks.WaitForBlocked(t, ctx, fixture.pool, testlocks.TransactionLockWait, worker.Done)
	testlogs.Must(t, holder.Commit(ctx))

	testlogs.Must(t, <-worker.Result)
	token.revoked = &revocationTime
	fixture.wantRows(t, token)
}

func TestShouldRotateOnce(t *testing.T) {
	fixture := newSessionFixture(t)
	token := fixture.seed(t, fixture.userID)
	var first, next tokenRecord
	t.Run("should link exactly one concurrent rotation", func(t *testing.T) {
		ctx := fixture.bounded(t)
		original := token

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

		first, next = fixture.wantSingleRotation(t, original, winner, loser)
	})
	t.Run("should reject a second rotation", func(t *testing.T) {
		ctx := fixture.bounded(t)
		original := first

		err := fixture.store.InTransaction(ctx, func(transaction session.Tx) error {
			return transaction.MarkRefreshTokenRotated(ctx, original.tokenID, next.tokenID, revocationTime)
		})

		if !errors.Is(err, session.ErrRefreshTokenNotFound) {
			t.Errorf("second rotation: %v", err)
		}
		fixture.wantRows(t, original, next)
	})
	t.Run("should protect the successor", func(t *testing.T) {
		ctx := fixture.bounded(t)
		successorID := next.tokenID

		_, err := fixture.pool.Exec(ctx, mocks.DeleteNext, successorID)

		if !testlocks.HasCode(err, mocks.ForeignKey) {
			t.Fatalf("successor delete = %v, want SQLSTATE %s", err, mocks.ForeignKey)
		}
	})
}
