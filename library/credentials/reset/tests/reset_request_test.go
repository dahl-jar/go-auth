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
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func TestShouldCheckDefaultDuration(t *testing.T) {
	const minimum = 250 * time.Millisecond
	fixture := seeded(t)
	fixture.Reset.MinDuration = 0
	service := fixture.ResetService(t)
	before := fixture.Read(t)

	start := time.Now()
	err := service.Request(t.Context(), absentEmail)
	elapsed := time.Since(start)

	if elapsed < minimum {
		t.Errorf("waited %s, want at least %s", elapsed, minimum)
	}
	credentialstest.WantError(t, err, nil)
	fixture.WantLog(t, accepted("unknown", 0))
	fixture.WantUnchanged(t, before, 0)
}

func TestShouldWaitRemainingTime(t *testing.T) {
	const minimum = 40 * time.Millisecond
	const fast = 10 * time.Millisecond
	const slow = 60 * time.Millisecond
	for _, delay := range []time.Duration{fast, slow} {
		t.Run("should pad only remaining time when work takes "+delay.String(), func(t *testing.T) {
			fixture := seeded(t)
			before := fixture.Read(t)
			fault := errors.New("fault")
			fixture.Reset.MinDuration = minimum
			fixture.Pause(func(context.Context) error { time.Sleep(delay); return nil }, nil, nil)
			fixture.Fault("begin", fault)
			service := fixture.ResetService(t)
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()

				err := service.Request(t.Context(), credentialstest.OwnerEmail)

				if elapsed := time.Since(start); elapsed != max(minimum, delay) {
					t.Fatalf("waited %s for %s work", elapsed, delay)
				}
				credentialstest.WantError(t, err, fault)
			})
			fixture.WantLog(t)
			fixture.WantUnchanged(t, before, 0)
		})
	}
}

func TestShouldDeliverResetLink(t *testing.T) {
	fixture := credentialstest.NewFixture(t)
	fixture.Now = postgresstoretest.DatabaseNow(t, fixture.Pool).Add(-time.Second)
	fixture.Seed(t)
	setAccount(t, fixture, fixture.OtherID, credentialstest.OwnerEmail, credentialstest.OtherEmail, nil)
	service := fixture.ResetService(t)
	clear(fixture.Reset.TokenHashKey)
	clear(fixture.Reset.TokenSealKeys[0])
	fixture.Now = fixture.Now.Add(time.Second)

	err := service.Request(t.Context(), "USER@EXAMPLE.COM")

	credentialstest.WantError(t, err, nil)
	fixture.WantLog(t, accepted(queued, fixture.UserID))
	fixture.WantLink(t, credentialstest.OwnerEmail, tokenLifetime)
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
	execute(t, fixture, credentialstest.SetUser, userID, username, email, hash, deleted, fixture.Now)
}

func TestShouldHideUnknownAccounts(t *testing.T) {
	for _, account := range []struct{ state, email string }{
		{"unknown", absentEmail},
		{"deleted", credentialstest.OwnerEmail},
	} {
		t.Run("should suppress delivery when account is "+account.state, func(t *testing.T) {
			email := account.email
			fixture := seeded(t)
			want := accepted("unknown", 0)
			if email == credentialstest.OwnerEmail {
				setAccount(t, fixture, fixture.UserID, credentialstest.OwnerName, credentialstest.OwnerEmail, &fixture.Now)
				want = accepted("deleted_ignored", fixture.UserID)
			} else {
				setAccount(t, fixture, fixture.OtherID, absentEmail, credentialstest.OtherEmail, nil)
			}
			before := databaseState(t, fixture)
			service := fixture.ResetService(t)

			err := service.Request(t.Context(), email)

			credentialstest.WantError(t, err, nil)
			fixture.WantLog(t, want)
			wantState(t, fixture, before)
		})
	}
}

func TestShouldRejectMalformedEmail(t *testing.T) {
	fixture := seeded(t)
	before := fixture.Read(t)
	fixture.Fault("begin", errors.New("fault"))
	service := fixture.ResetService(t)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		err := service.Request(t.Context(), "bad")

		credentialstest.WantError(t, err, credentials.ErrInvalidEmail)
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
	fixture.Now = fixture.Now.Add(cooldown)
	return fixture, old
}

func TestShouldLimitResends(t *testing.T) {
	const shortLifetime = 3 * time.Second
	for _, test := range []struct {
		name               string
		cooldown, lifetime time.Duration
	}{
		{"default", time.Minute, tokenLifetime},
		{"configured", shortCooldown, shortLifetime},
	} {
		t.Run("should suppress resend during "+test.name+" cooldown", func(t *testing.T) {
			fixture, _ := prepareResend(t, test.cooldown, test.lifetime)
			fixture.Now = fixture.Now.Add(-time.Microsecond)
			before := databaseState(t, fixture)
			service := fixture.ResetService(t)

			err := service.Request(t.Context(), credentialstest.OwnerEmail)

			credentialstest.WantError(t, err, nil)
			fixture.WantLog(t, accepted("cooldown", fixture.UserID))
			wantState(t, fixture, before)
		})
		t.Run("should replace link at "+test.name+" cooldown", func(t *testing.T) {
			fixture, old := prepareResend(t, test.cooldown, test.lifetime)
			service := fixture.ResetService(t)

			err := service.Request(t.Context(), credentialstest.OwnerEmail)

			credentialstest.WantError(t, err, nil)
			fixture.WantLog(t, accepted(queued, fixture.UserID))
			fixture.WantLink(t, credentialstest.OwnerEmail, test.lifetime)
			wantOnlyNewLink(t, fixture, service, old)
		})
	}
}

func wantOnlyNewLink(t *testing.T, fixture *credentialstest.Fixture, service *reset.Service, old string) {
	t.Helper()
	fixture.Logs.Reset()
	token := opened(t, fixture)
	credentialstest.WantError(t, service.Reset(t.Context(), reset.Input{Token: old, NewPassword: fixture.New}), credentials.ErrInvalidToken)
	credentialstest.WantError(t, service.Reset(t.Context(), reset.Input{Token: token, NewPassword: fixture.New}), nil)
	fixture.WantLog(t, refused(missing, 0), success(fixture.UserID))
}

func TestShouldSerializeRequests(t *testing.T) {
	fixture := seeded(t)
	ctx, cancel := deadline(t)
	locked := newBarrier()
	fixture.Pause(nil, locked.pause, nil)
	first, second := fixture.ResetService(t), secondService(t, fixture, nil)

	firstDone := launch(t, cancel, func() error { return first.Request(ctx, credentialstest.OwnerEmail) })
	locked.wait(t, ctx, firstDone)
	secondDone := launch(t, cancel, func() error { return second.Request(ctx, credentialstest.OwnerEmail) })
	fixture.WaitForLock(t, ctx, secondDone)
	close(locked.release)

	credentialstest.WantError(t, <-firstDone, nil)
	credentialstest.WantError(t, <-secondDone, nil)
	fixture.WantLog(t, accepted(queued, fixture.UserID), accepted("cooldown", fixture.UserID))
	fixture.WantLink(t, credentialstest.OwnerEmail, tokenLifetime)
}

func TestShouldInterruptPadding(t *testing.T) {
	const observation = 10 * time.Millisecond
	fixture := seeded(t)
	ctx, cancel := deadline(t)
	committed := newBarrier()
	close(committed.release)
	fixture.Pause(nil, nil, committed.pause)
	fixture.Reset.MinDuration = time.Hour
	service := fixture.ResetService(t)

	done := launch(t, cancel, func() error { return service.Request(ctx, credentialstest.OwnerEmail) })
	committed.wait(t, ctx, done)
	select {
	case err := <-done:
		t.Fatalf("returned during padding: %v", err)
	case <-time.After(observation):
	}
	cancel()

	credentialstest.WantError(t, <-done, context.Canceled)
	fixture.WantLog(t, accepted(queued, fixture.UserID))
	fixture.WantLink(t, credentialstest.OwnerEmail, tokenLifetime)
}

func TestShouldRestoreEarlierLink(t *testing.T) {
	for _, step := range []struct{ key, label string }{
		{"begin", "starting transaction"},
		{"LockUserByEmail", "locking user"},
		{"LastResetAt", "reading last request"},
		{"DeleteResetTokens", "clearing reset links"},
		{"DeleteResetMail", "clearing reset mail"},
		{"InsertResetToken", "saving reset link"},
		{"Enqueue", "queuing reset mail"},
		{rejectCommit, "committing transaction"},
	} {
		t.Run("should retain earlier link when "+step.label+" fails", func(t *testing.T) {
			fixture := seeded(t)
			before := fixture.Prepare(t)
			fixture.Now = fixture.Now.Add(time.Minute)
			fault := armFailure(t, fixture, step.key)
			service := fixture.ResetService(t)

			err := service.Request(t.Context(), credentialstest.OwnerEmail)

			wantFailure(t, fixture, step.key, err, fault)
			fixture.WantUnchanged(t, before, 0)
		})
	}
}
