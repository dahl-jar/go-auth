package deletiontests

import (
	"errors"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/deletion/tests/mocks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldDeleteOnlyCallerAccount(t *testing.T) {
	t.Run("should delete caller account with custom notice lifetime", func(t *testing.T) {
		fixture, before := prepareDeletion(t)
		config := deletionConfig(fixture)
		config.NoticeLifetime = time.Second
		now := fixture.Clock.Now()
		config.Now = func() time.Time { timestamp := now; now = now.Add(time.Second); return timestamp }
		service := deletionService(t, config)

		err := service.Delete(t.Context(), deletionInput(fixture))

		wantDeleted(t, fixture, err)
		fixture.WantDeletion(t, before, time.Second)
	})
	t.Run("should use system defaults", func(t *testing.T) {
		fixture := credentialstest.NewFixture(t)
		fixture.Seed(t)
		config := deletionConfig(fixture)
		config.Now = nil
		service := deletionService(t, config)
		fixture.Logs.Reset()
		start := time.Now().UTC().Truncate(time.Microsecond)

		err := service.Delete(t.Context(), deletionInput(fixture))

		wantDeleted(t, fixture, err)
		wantDefaultNotice(t, fixture, start, time.Now().UTC().Truncate(time.Microsecond))
	})
}

func TestShouldRefuseInvalidProof(t *testing.T) {
	for _, failure := range []struct {
		state     string
		interfere func(*testing.T, *credentialstest.Fixture)
		want      error
		reason    string
	}{
		{"password is wrong", nil, credentials.ErrWrongPassword, "wrong password"},
		{"owner disappears", removeOwner, credentials.ErrUserNotFound, "user not found"},
		{"owner is deleted", func(t *testing.T, fixture *credentialstest.Fixture) {
			t.Helper()
			markOwnerDeleted(t, fixture, fixture.Clock.Now().UTC().Truncate(time.Microsecond))
		}, credentials.ErrUserNotFound, "user not found"},
		{"credentials change", rehashOwner, credentials.ErrWrongPassword, "credentials changed"},
	} {
		t.Run("should refuse deletion when "+failure.state, func(t *testing.T) {
			fixture, before := prepareDeletion(t)
			config := deletionConfig(fixture)
			input := deletionInput(fixture)
			if failure.interfere == nil {
				input.CurrentPassword = "wrong"
			} else {
				config.Store = &mocks.DeletionStore{Store: config.Store, Before: func() {
					failure.interfere(t, fixture)
					before = fixture.Read(t)
				}}
			}
			service := deletionService(t, config)

			err := service.Delete(t.Context(), input)

			fixture.WantLog(t, testlogs.Line{"level": "WARN", "msg": "refused account deletion", "reason": failure.reason, "user_id": float64(fixture.UserID)})
			fixture.WantRefusal(t, before, err, failure.want, 0)
		})
	}
}

func TestShouldPurgeOneBatch(t *testing.T) {
	const deletionAge = 2 * time.Second
	for _, batch := range []struct {
		name  string
		grace time.Duration
		limit int
		count int64
		fault error
	}{
		{"should purge with default settings", gracePeriod, purgeBatch, 0, nil},
		{"should purge with minimum limits", time.Second, 1, 1, nil},
		{"should propagate purge failure", gracePeriod, purgeBatch, 0, errors.New("fault")},
	} {
		t.Run(batch.name, func(t *testing.T) {
			fixture := credentialstest.NewFixture(t)
			now := fixture.Clock.Advance(time.Second).UTC().Truncate(time.Microsecond)
			config := deletionConfig(fixture)
			store := &mocks.DeletionStore{Store: config.Store, PurgeError: batch.fault}
			config.Store = store
			if batch.limit == 1 {
				fixture.Seed(t)
				markOwnerDeleted(t, fixture, now.Add(-deletionAge))
				config.GracePeriod, config.PurgeBatch = time.Second, 1
			} else {
				testlogs.SetDefaultLogger(t, fixture.Change.Logger)
				config.Logger = nil
			}
			fixture.Logs.Reset()
			service := deletionService(t, config)

			count, err := service.PurgeDeleted(t.Context())

			testlogs.WantError(t, err, batch.fault)
			if !store.Cutoff.Equal(now.Add(-batch.grace)) || store.Limit != batch.limit || count != batch.count {
				t.Errorf("unexpected purge cutoff, limit, count: %v, %d, %d", store.Cutoff, store.Limit, count)
			}
			if batch.fault != nil {
				fixture.WantLog(t)
			} else {
				fixture.WantLog(t, testlogs.Line{"level": "INFO", "msg": "purged deleted accounts", "count": float64(batch.count)})
			}
		})
	}
}
