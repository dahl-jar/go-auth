package resettests

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func TestShouldCheckDefaultDuration(t *testing.T) {
	const delay = 40 * time.Millisecond
	const minimum = 250 * time.Millisecond
	fixture := seeded(t)
	setAccount(t, fixture, fixture.OtherID, absentEmail, credentialstest.OtherEmail, nil)
	state := databaseState(t, fixture)
	fixture.Reset.MinDuration = 0
	fixture.Reset.Logger = testlogs.NewDelayedLogger(fixture.Reset.Logger, delay)
	service := fixture.ResetService(t)
	before := fixture.Read(t)

	start := time.Now()
	err := service.Request(t.Context(), absentEmail)
	elapsed := time.Since(start)

	if elapsed < minimum+delay {
		t.Errorf("waited %s, want at least %s", elapsed, minimum+delay)
	}
	wantSuppressed(t, fixture, state, err, accepted("unknown", 0))
	fixture.WantUnchanged(t, before, 0)
}

func TestShouldWaitRemainingTime(t *testing.T) {
	const minimum = 40 * time.Millisecond
	const fast = 10 * time.Millisecond
	fixture := seeded(t)
	before := fixture.Read(t)
	fault := errors.New("fault")
	fixture.Reset.MinDuration = minimum
	fixture.Pause(func(context.Context) error { time.Sleep(fast); return nil }, nil, nil)
	fixture.Fault("begin", fault)
	service := fixture.ResetService(t)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		err := service.Request(t.Context(), credentialstest.OwnerEmail)

		if elapsed := time.Since(start); elapsed != minimum {
			t.Fatalf("waited %s for %s work", elapsed, fast)
		}
		testlogs.WantError(t, err, fault)
	})
	fixture.WantLog(t)
	fixture.WantUnchanged(t, before, 0)
}

func TestShouldDeliverResetLink(t *testing.T) {
	fixture := credentialstest.NewFixture(t)
	fixture.Clock.Set(postgresstoretest.DatabaseNow(t, fixture.Pool).Add(-time.Second))
	fixture.Seed(t)
	setAccount(t, fixture, fixture.OtherID, credentialstest.OwnerEmail, credentialstest.OtherEmail, nil)
	service := fixture.ResetService(t)
	clear(fixture.Reset.TokenHashKey)
	clear(fixture.Reset.TokenSealKeys[0])
	fixture.Clock.Advance(time.Second)

	err := service.Request(t.Context(), "USER@EXAMPLE.COM")

	testlogs.WantError(t, err, nil)
	fixture.WantLog(t, accepted(queued, fixture.UserID))
	fixture.WantLink(t, tokenLifetime)
	wantDelivery(t, fixture, opened(t, fixture))
	fixture.WantGrant(t, fixture.Caller, fixture.UserID)
	fixture.WantGrant(t, fixture.Second, fixture.UserID)
	fixture.WantGrant(t, fixture.Other, fixture.OtherID)
}

func setAccount(t *testing.T, fixture *credentialstest.Fixture, userID int64, username, email string, deleted *time.Time) {
	t.Helper()
	hash, err := fixture.Reset.Passwords.Hash(t.Context(), fixture.Old)
	if err != nil {
		t.Fatal(err)
	}
	execute(t, fixture, credentialstest.SetUser, userID, username, email, hash, deleted, fixture.Clock.Now())
}

func wantSuppressed(t *testing.T, fixture *credentialstest.Fixture, before string, err error, record map[string]any) {
	t.Helper()
	testlogs.WantError(t, err, nil)
	fixture.WantLog(t, record)
	wantState(t, fixture, before)
}

func TestShouldHideUnknownAccounts(t *testing.T) {
	fixture := seeded(t)
	setAccount(t, fixture, fixture.UserID, credentialstest.OwnerName, credentialstest.OwnerEmail, new(fixture.Clock.Now()))
	before := databaseState(t, fixture)
	service := fixture.ResetService(t)

	err := service.Request(t.Context(), credentialstest.OwnerEmail)

	wantSuppressed(t, fixture, before, err, accepted("deleted_ignored", fixture.UserID))
}

func TestShouldRejectMalformedEmail(t *testing.T) {
	fixture := seeded(t)
	before := fixture.Read(t)
	fixture.Fault("begin", errors.New("fault"))
	service := fixture.ResetService(t)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		err := service.Request(t.Context(), "bad")

		testlogs.WantError(t, err, credentials.ErrInvalidEmail)
		if time.Since(start) != 0 {
			t.Fatal("invalid address was padded")
		}
	})
	fixture.WantLog(t, map[string]any{"level": "WARN", "msg": "refused password reset request", "reason": "invalid email"})
	fixture.WantUnchanged(t, before, 0)
}

func prepareResend(t *testing.T, cooldown, lifetime time.Duration) (*credentialstest.Fixture, string) {
	t.Helper()
	fixture := seeded(t)
	if cooldown == shortCooldown {
		fixture.Reset.RequestCooldown = cooldown
		fixture.Reset.TokenLifetime = lifetime
	}
	old := fixture.Link(t, credentialstest.OwnerEmail)
	fixture.Clock.Advance(cooldown)
	return fixture, old
}

func TestShouldLimitResends(t *testing.T) {
	const shortLifetime = 3 * time.Second
	t.Run("should suppress resend during default cooldown", func(t *testing.T) {
		fixture, _ := prepareResend(t, time.Minute, tokenLifetime)
		fixture.Clock.Advance(-time.Microsecond)
		before := databaseState(t, fixture)
		service := fixture.ResetService(t)

		err := service.Request(t.Context(), credentialstest.OwnerEmail)

		wantSuppressed(t, fixture, before, err, accepted("cooldown", fixture.UserID))
	})
	for _, test := range []struct {
		name               string
		cooldown, lifetime time.Duration
	}{
		{"default", time.Minute, tokenLifetime},
		{"configured", shortCooldown, shortLifetime},
	} {
		t.Run("should replace link at "+test.name+" cooldown", func(t *testing.T) {
			fixture, old := prepareResend(t, test.cooldown, test.lifetime)
			service := fixture.ResetService(t)

			err := service.Request(t.Context(), credentialstest.OwnerEmail)

			testlogs.WantError(t, err, nil)
			fixture.WantLog(t, accepted(queued, fixture.UserID))
			fixture.WantLink(t, test.lifetime)
			wantOnlyNewLink(t, fixture, service, old)
		})
	}
}

func wantOnlyNewLink(t *testing.T, fixture *credentialstest.Fixture, service *reset.Service, old string) {
	t.Helper()
	fixture.Logs.Reset()
	token := opened(t, fixture)
	testlogs.WantError(t, service.Reset(t.Context(), reset.Input{Token: old, NewPassword: fixture.New}), credentials.ErrInvalidToken)
	testlogs.WantError(t, service.Reset(t.Context(), reset.Input{Token: token, NewPassword: fixture.New}), nil)
	fixture.WantLog(t, refused(missing, 0), success(fixture.UserID))
}

func TestShouldSerializeRequests(t *testing.T) {
	fixture := seeded(t)
	ctx, _ := deadline(t)
	locked := testlocks.NewBarrier()
	fixture.Pause(nil, locked.Pause, nil)
	first, second := fixture.ResetService(t), secondService(t, fixture, nil)

	firstDone := testlocks.Start(t, ctx, func(ctx context.Context) error { return first.Request(ctx, credentialstest.OwnerEmail) }).Result
	locked.WaitUntil(t, ctx, firstDone)
	secondDone := testlocks.Start(t, ctx, func(ctx context.Context) error { return second.Request(ctx, credentialstest.OwnerEmail) }).Result
	testlocks.WaitForBlocked(t, ctx, fixture.Pool, testlocks.TransactionLockWait, secondDone)
	locked.Release()

	testlogs.WantError(t, <-firstDone, nil)
	testlogs.WantError(t, <-secondDone, nil)
	fixture.WantLog(t, accepted(queued, fixture.UserID), accepted("cooldown", fixture.UserID))
	fixture.WantLink(t, tokenLifetime)
}

func TestShouldPreserveFailureAfterCancellation(t *testing.T) {
	fixture := credentialstest.NewFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failure := errors.New("reset transaction failed")
	fixture.Pause(func(context.Context) error {
		cancel()
		return failure
	}, nil, nil)
	service := fixture.ResetService(t)

	err := service.Request(ctx, credentialstest.OwnerEmail)

	testlogs.WantError(t, err, failure)
}

func TestShouldInterruptPadding(t *testing.T) {
	const observation = 10 * time.Millisecond
	fixture := seeded(t)
	ctx, cancel := deadline(t)
	committed := testlocks.NewBarrier()
	committed.Release()
	fixture.Pause(nil, nil, committed.Pause)
	fixture.Reset.MinDuration = time.Hour
	service := fixture.ResetService(t)

	done := testlocks.Start(t, ctx, func(ctx context.Context) error { return service.Request(ctx, credentialstest.OwnerEmail) }).Result
	committed.WaitUntil(t, ctx, done)
	select {
	case err := <-done:
		t.Fatalf("returned during padding: %v", err)
	case <-time.After(observation):
	}
	cancel()

	testlogs.WantError(t, <-done, context.Canceled)
	fixture.WantLog(t, accepted(queued, fixture.UserID))
	fixture.WantLink(t, tokenLifetime)
}

func TestShouldRestoreEarlierLink(t *testing.T) {
	fixture := seeded(t)
	before := fixture.Prepare(t)
	fixture.Clock.Advance(time.Minute)
	execute(t, fixture, credentialstest.RejectCommit)
	service := fixture.ResetService(t)

	err := service.Request(t.Context(), credentialstest.OwnerEmail)

	wantCommitFailure(t, fixture, err)
	fixture.WantUnchanged(t, before, 0)
}
