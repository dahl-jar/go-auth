package credentialstoretests

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

type deletionWork struct {
	owner            *credentials.StoredUser
	count            int64
	calls            int
	lookupError      error
	transactionError error
	purgeError       error
}

func (result *deletionWork) countCallback(deletion.Tx) error {
	result.calls++
	return nil
}

func wantRejectedDeletion(t *testing.T, result deletionWork, wantFailure func(*testing.T, error)) {
	t.Helper()
	wantFailure(t, result.lookupError)
	wantFailure(t, result.transactionError)
	wantFailure(t, result.purgeError)
	if result.owner != nil || result.count != 0 || result.calls != 0 {
		t.Fatalf("rejected deletion returned owner=%t, deleted=%d, callbacks=%d", result.owner != nil, result.count, result.calls)
	}
}

func seedDeletedUser(t *testing.T, fixture credentialFixture, name string, deleted time.Time) (int64, postgresstoretest.Account) {
	t.Helper()
	user := fixture.user
	user.Name = name
	user.Email = name + "@example.com"
	user.Deleted = &deleted
	return postgresstoretest.SeedAccount(t, fixture.ctx, fixture.pool, user), user
}

type deletionBatch struct {
	fixture    credentialFixture
	lockedID   int64
	oldestID   int64
	firstID    int64
	secondID   int64
	boundaryID int64
	locked     postgresstoretest.Account
	tied       postgresstoretest.Account
	boundary   postgresstoretest.Account
}

func seedDeletionBatch(t *testing.T) deletionBatch {
	t.Helper()
	const lockedAge = 4 * time.Minute
	const oldestUnlockedAge = 2 * time.Minute
	fixture := newCredentialFixture(t)
	now := fixture.now
	tiedAt := now.Add(-time.Microsecond)
	batch := deletionBatch{fixture: fixture}
	batch.lockedID, batch.locked = seedDeletedUser(t, fixture, "locked", now.Add(-lockedAge))
	batch.firstID, _ = seedDeletedUser(t, fixture, "first", tiedAt)
	batch.secondID, batch.tied = seedDeletedUser(t, fixture, "second", tiedAt)
	batch.oldestID, _ = seedDeletedUser(t, fixture, "oldest", now.Add(-oldestUnlockedAge))
	batch.boundaryID, batch.boundary = seedDeletedUser(t, fixture, "boundary", now)
	holder := fixture
	holder.userID = batch.lockedID
	holder.holdCredentialOwner(t, fixture.ctx)
	return batch
}

func (batch deletionBatch) wantRemainingUsers(t *testing.T, expectedCount int64) {
	t.Helper()
	accounts := batch.fixture
	batch.fixture.wantAccounts(t)
	postgresstoretest.WantAccount(t, accounts.ctx, accounts.pool, batch.lockedID, batch.locked)
	postgresstoretest.WantAccount(t, accounts.ctx, accounts.pool, batch.boundaryID, batch.boundary)
	removed := []int64{batch.oldestID, batch.firstID}
	if expectedCount == int64(len(removed)) {
		postgresstoretest.WantAccount(t, accounts.ctx, accounts.pool, batch.secondID, batch.tied)
	} else {
		removed = append(removed, batch.secondID)
	}
	for _, userID := range removed {
		if _, err := postgresstoretest.ReadAccount(accounts.ctx, accounts.pool, userID); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("want user %d purged, got %v", userID, err)
		}
	}
}
