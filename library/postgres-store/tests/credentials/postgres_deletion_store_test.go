package credentialstoretests

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldRejectUnavailableDeletionWork(t *testing.T) {
	fixture := newCredentialFixture(t)
	store := postgresstore.NewDeletionStore(fixture.pool)
	wantCanceled := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want canceled deletion work, got %v", err)
		}
	}
	for _, testCase := range []struct {
		name        string
		store       *postgresstore.DeletionStore
		wantFailure func(*testing.T, error)
	}{
		{"should reject work for nil canceled", nil, postgresstoretest.WantUninitialized},
		{"should reject work for zero canceled", &postgresstore.DeletionStore{}, postgresstoretest.WantUninitialized},
		{"should skip work for canceled", store, wantCanceled},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := postgresstoretest.Canceled(t.Context())
			now := mocks.RegistrationTime()
			var result deletionWork

			result.owner, result.lookupError = testCase.store.UserByID(ctx, mocks.MissingID)
			result.count, result.purgeError = testCase.store.DeleteUsersDeletedBefore(ctx, now, 1)
			result.transactionError = testCase.store.InTransaction(ctx, result.countCallback)

			wantRejectedDeletion(t, result, testCase.wantFailure)
		})
	}
}

func TestShouldMarkOnlyLiveUsersDeleted(t *testing.T) {
	t.Run("should mark live user", func(t *testing.T) {
		fixture := newCredentialFixture(t)
		store := postgresstore.NewDeletionStore(fixture.pool)
		ctx, now := fixture.ctx, fixture.now

		err := store.InTransaction(ctx, func(transaction deletion.Tx) error {
			return transaction.MarkUserDeleted(ctx, fixture.userID, now)
		})

		testlogs.Must(t, err)
		fixture.user.Deleted = &now
		owner, err := store.UserByID(ctx, fixture.userID)
		testlogs.Must(t, err)
		fixture.wantOwner(t, owner)
		fixture.wantAccounts(t)
	})
	t.Run("should preserve deleted user", func(t *testing.T) {
		fixture := newCredentialFixture(t)
		store := postgresstore.NewDeletionStore(fixture.pool)
		ctx, now := fixture.ctx, fixture.now
		targetID, target := seedDeletedUser(t, fixture, "deleted", now.Add(-time.Minute))

		err := store.InTransaction(ctx, func(transaction deletion.Tx) error {
			return transaction.MarkUserDeleted(ctx, targetID, now)
		})

		fixture.wantMissingRow(t, err)
		postgresstoretest.WantAccount(t, fixture.ctx, fixture.pool, targetID, target)
		fixture.wantAccounts(t)
	})
}

func TestShouldPurgeOldestUnlockedUsers(t *testing.T) {
	const batchLimit = 2
	const fullLimit = 5
	const unlockedCount = 3
	for _, testCase := range []struct {
		name  string
		limit int
		count int64
	}{
		{"limited batch", batchLimit, batchLimit},
		{"full batch", fullLimit, unlockedCount},
	} {
		t.Run("should purge oldest unlocked users for "+testCase.name, func(t *testing.T) {
			batch := seedDeletionBatch(t)
			accounts := batch.fixture
			store := postgresstore.NewDeletionStore(accounts.pool)

			count, err := store.DeleteUsersDeletedBefore(accounts.ctx, accounts.now, testCase.limit)

			postgresstoretest.WantPurge(t, count, err, testCase.count)
			batch.wantRemainingUsers(t, testCase.count)
		})
	}
}
