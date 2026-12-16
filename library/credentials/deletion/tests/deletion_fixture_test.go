package deletiontests

import (
	"testing"
	"time"

	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

const (
	noticeLifetime  = 24 * time.Hour
	gracePeriod     = 30 * 24 * time.Hour
	purgeBatch      = 1000
	uniqueViolation = "23505"
	noticeKind      = "account_deleted"
)

func deletionConfig(fixture *credentialstest.Fixture) deletion.Config {
	return deletion.Config{Store: postgresstore.NewDeletionStore(fixture.Pool), Passwords: fixture.Change.Passwords, Now: fixture.Clock.Now, Logger: fixture.Change.Logger}
}

func deletionInput(fixture *credentialstest.Fixture) deletion.Input {
	return deletion.Input{UserID: fixture.Caller.UserID, CurrentPassword: fixture.Old}
}

func deletionService(t *testing.T, config deletion.Config) *deletion.Service {
	t.Helper()
	service, err := deletion.NewService(config)
	testlogs.Must(t, err)
	return service
}

func prepareDeletion(t *testing.T) (*credentialstest.Fixture, credentialstest.Snapshot) {
	t.Helper()
	fixture := credentialstest.NewFixture(t)
	before := fixture.Prepare(t)
	fixture.Clock.Advance(time.Second)
	fixture.Logs.Reset()
	return fixture, before
}

func writeOwner(t *testing.T, fixture *credentialstest.Fixture, hash string, deleted *time.Time) {
	t.Helper()
	result, err := fixture.Pool.Exec(t.Context(), credentialstest.SetUser, fixture.UserID, credentialstest.OwnerName, credentialstest.OwnerEmail, hash, deleted, fixture.Clock.Now().Add(-time.Second))
	testlogs.Must(t, err)
	if result.RowsAffected() != 1 {
		t.Fatal("expected to update one owner")
	}
}

func rehashOwner(t *testing.T, fixture *credentialstest.Fixture) {
	t.Helper()
	hash, err := fixture.Change.Passwords.Hash(t.Context(), fixture.Old)
	testlogs.Must(t, err)
	writeOwner(t, fixture, hash, nil)
}

func markOwnerDeleted(t *testing.T, fixture *credentialstest.Fixture, deleted time.Time) {
	t.Helper()
	hash, _ := testrows.ReadUserPassword(t, t.Context(), fixture.Pool, fixture.UserID)
	writeOwner(t, fixture, hash, &deleted)
}

func removeOwner(t *testing.T, fixture *credentialstest.Fixture) {
	t.Helper()
	_, err := fixture.Pool.Exec(t.Context(), credentialstest.RemoveUser, fixture.UserID)
	testlogs.Must(t, err)
}

func wantDeleted(t *testing.T, fixture *credentialstest.Fixture, err error) {
	t.Helper()
	testlogs.Must(t, err)
	fixture.WantLog(t, testlogs.Line{"level": "INFO", "msg": "deleted account", "outcome": noticeKind, "user_id": float64(fixture.UserID)})
}

func wantDefaultNotice(t *testing.T, fixture *credentialstest.Fixture, start, end time.Time) {
	t.Helper()
	rows := postgresstoretest.ReadOutboxRows(t, fixture.Pool)
	if len(rows) != 1 || rows[0].Kind != noticeKind {
		t.Fatal("expected one account deletion notice")
	}
	if rows[0].CreatedAt.Before(start) || rows[0].CreatedAt.After(end) || !rows[0].ExpiresAt.Equal(rows[0].CreatedAt.Add(noticeLifetime)) {
		t.Errorf("unexpected notice schedule: created %v, expires %v", rows[0].CreatedAt, rows[0].ExpiresAt)
	}
}
