package postgresstoretests

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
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

func seedDeletedUser(t *testing.T, fixture credentialFixture, name string, deleted time.Time) (int64, account) {
	t.Helper()
	user := fixture.user
	user.name = name
	user.email = name + "@example.com"
	user.deleted = &deleted
	return fixture.accounts.seed(t, fixture.accounts.pool, user), user
}

type deletionBatch struct {
	fixture    credentialFixture
	lockedID   int64
	oldestID   int64
	firstID    int64
	secondID   int64
	boundaryID int64
	locked     account
	tied       account
	boundary   account
}

func seedDeletionBatch(t *testing.T) deletionBatch {
	t.Helper()
	const lockedAge = 4 * time.Minute
	const oldestUnlockedAge = 2 * time.Minute
	fixture := newCredentialFixture(t)
	now := fixture.accounts.now
	tiedAt := now.Add(-time.Microsecond)
	batch := deletionBatch{fixture: fixture}
	batch.lockedID, batch.locked = seedDeletedUser(t, fixture, "locked", now.Add(-lockedAge))
	batch.firstID, _ = seedDeletedUser(t, fixture, "first", tiedAt)
	batch.secondID, batch.tied = seedDeletedUser(t, fixture, "second", tiedAt)
	batch.oldestID, _ = seedDeletedUser(t, fixture, "oldest", now.Add(-oldestUnlockedAge))
	batch.boundaryID, batch.boundary = seedDeletedUser(t, fixture, "boundary", now)
	holder := fixture
	holder.userID = batch.lockedID
	holder.holdCredentialOwner(t, fixture.accounts.ctx)
	return batch
}

func (batch deletionBatch) wantRemainingUsers(t *testing.T, expectedCount int64) {
	t.Helper()
	accounts := batch.fixture.accounts
	batch.fixture.wantAccounts(t)
	accounts.wantUser(t, batch.lockedID, batch.locked)
	accounts.wantUser(t, batch.boundaryID, batch.boundary)
	removed := []int64{batch.oldestID, batch.firstID}
	if expectedCount == int64(len(removed)) {
		accounts.wantUser(t, batch.secondID, batch.tied)
	} else {
		removed = append(removed, batch.secondID)
	}
	for _, userID := range removed {
		if _, err := accounts.read(userID); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("want user %d purged, got %v", userID, err)
		}
	}
}
