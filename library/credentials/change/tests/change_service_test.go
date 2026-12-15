package changetests

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/change"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	noticeLifetime = 24 * time.Hour
	raceTimeout    = 10 * time.Second
)

func prepareChange(t *testing.T) (*credentialstest.Fixture, credentialstest.Snapshot) {
	t.Helper()
	fixture := credentialstest.NewFixture(t)
	before := fixture.Prepare(t)
	advance(fixture)
	return fixture, before
}

func advance(fixture *credentialstest.Fixture) {
	fixture.Clock.Set(fixture.Clock.Now().Add(time.Second).UTC().Truncate(time.Microsecond))
	fixture.Logs.Reset()
}

func changeInput(fixture *credentialstest.Fixture) change.Input {
	return change.Input{UserID: fixture.UserID, CurrentPassword: fixture.Old, NewPassword: fixture.New, RefreshToken: fixture.Caller.RefreshToken}
}

func wantChanged(t *testing.T, fixture *credentialstest.Fixture, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	fixture.WantLog(t, map[string]any{"level": "INFO", "msg": "changed password", "outcome": "password_changed", "user_id": float64(fixture.UserID)})
}

func wantWarning(t *testing.T, fixture *credentialstest.Fixture, reason string) {
	t.Helper()
	fixture.WantLog(t, map[string]any{"level": "WARN", "msg": "refused password change", "reason": reason, "user_id": float64(fixture.UserID)})
}

func freshHash(t *testing.T, fixture *credentialstest.Fixture) string {
	t.Helper()
	hash, err := fixture.Change.Passwords.Hash(t.Context(), fixture.Old)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func updateOwner(t *testing.T, ctx context.Context, fixture *credentialstest.Fixture, email, hash string, deleted *time.Time) {
	t.Helper()
	execute(t, ctx, fixture, credentialstest.SetUser, fixture.UserID, credentialstest.OwnerName, email, hash, deleted, fixture.Clock.Now())
}

func execute(t *testing.T, ctx context.Context, fixture *credentialstest.Fixture, query string, arguments ...any) {
	t.Helper()
	result, err := fixture.Pool.Exec(ctx, query, arguments...)
	if err != nil {
		t.Fatal(err)
	}
	if result.RowsAffected() != 1 {
		t.Fatal("expected one changed row")
	}
}

func TestShouldKeepCallerSession(t *testing.T) {
	t.Run("should keep caller when application changes key bytes", func(t *testing.T) {
		fixture, before := prepareChange(t)
		original := bytes.Clone(fixture.Change.TokenHashKey)
		fixture.Pause(nil, nil, func(context.Context) error {
			fixture.WantLog(t)
			return nil
		})
		service := fixture.ChangeService(t)
		if !bytes.Equal(original, fixture.Change.TokenHashKey) {
			t.Fatal("constructor modified caller key")
		}
		clear(fixture.Change.TokenHashKey)

		err := service.Change(t.Context(), changeInput(fixture))

		wantKeptSession(t, fixture, before, err, noticeLifetime)
	})
	t.Run("should notify locked email when address changes", func(t *testing.T) {
		fixture := credentialstest.NewFixture(t)
		fixture.Seed(t)
		fixture.Link(t, credentialstest.OtherEmail)
		advance(fixture)
		user, err := fixture.Store.UserByID(t.Context(), fixture.UserID)
		if err != nil || user == nil {
			t.Fatalf("read owner: %v", err)
		}
		var before credentialstest.Snapshot
		fixture.Pause(func(ctx context.Context) error {
			updateOwner(t, ctx, fixture, "new@example.com", user.PasswordHash, nil)
			before = fixture.ReadContext(ctx, t)
			return nil
		}, nil, nil)
		service := fixture.ChangeService(t)

		err = service.Change(t.Context(), changeInput(fixture))

		wantKeptSession(t, fixture, before, err, noticeLifetime)
	})
	t.Run("should remove reset mail for the previous address", func(t *testing.T) {
		const newEmail = "new@example.com"
		fixture := credentialstest.NewFixture(t)
		fixture.Seed(t)
		fixture.Link(t, credentialstest.OwnerEmail)
		advance(fixture)
		updateOwner(t, t.Context(), fixture, newEmail, freshHash(t, fixture), nil)
		service := fixture.ChangeService(t)

		err := service.Change(t.Context(), changeInput(fixture))

		wantChanged(t, fixture, err)
		rows := postgresstoretest.ReadOutboxRows(t, fixture.Pool)
		if len(rows) != 1 || rows[0].Kind != "password_changed" || rows[0].Recipient != newEmail {
			t.Fatalf("got %d outbox rows, want only a password change notice for the new address", len(rows))
		}
	})
}

func TestShouldEndAllSessions(t *testing.T) {
	fixture, before := prepareChange(t)
	input := changeInput(fixture)
	input.RefreshToken = ""
	service := fixture.ChangeService(t)

	err := service.Change(t.Context(), input)

	wantChanged(t, fixture, err)
	fixture.WantReplacement(t, before, "", fixture.New, fixture.Clock.Now().Add(noticeLifetime))
}

func TestShouldRejectWrongPassword(t *testing.T) {
	fixture, before := prepareChange(t)
	input := changeInput(fixture)
	input.CurrentPassword = "wrong"
	input.NewPassword = "abc"
	service := fixture.ChangeService(t)

	err := service.Change(t.Context(), input)

	wantWarning(t, fixture, "wrong password")
	fixture.WantRefusal(t, before, err, credentials.ErrWrongPassword, 0)
}

func TestShouldRejectRepeatedPassword(t *testing.T) {
	fixture, before := prepareChange(t)
	input := changeInput(fixture)
	input.NewPassword = fixture.Old
	service := fixture.ChangeService(t)

	err := service.Change(t.Context(), input)

	wantWarning(t, fixture, "same password")
	fixture.WantRefusal(t, before, err, credentials.ErrSamePassword, 0)
}

func TestShouldRequireLiveAccount(t *testing.T) {
	for _, account := range []struct{ state, stage string }{
		{"absent", "before read"},
		{"deleted", "before read"},
		{"deleted", "before begin"},
	} {
		t.Run("should refuse when account is "+account.state+" "+account.stage, func(t *testing.T) {
			fixture := credentialstest.NewFixture(t)
			fixture.Old, fixture.New = rand.Text(), rand.Text()
			hash := freshHash(t, fixture)
			fixture.UserID = postgresstoretest.InsertUser(t, fixture.Pool, postgresstoretest.User{Username: credentialstest.OwnerName, Email: credentialstest.OwnerEmail, PasswordHash: hash, EmailVerified: true, CredentialVersion: credentialstest.InitialVersion})
			advance(fixture)
			var before []string
			disable := func(ctx context.Context) error {
				if account.state == "absent" {
					execute(t, ctx, fixture, credentialstest.RemoveUser, fixture.UserID)
				} else {
					updateOwner(t, ctx, fixture, credentialstest.OwnerEmail, hash, new(fixture.Clock.Now()))
				}
				before = storedRows(t, ctx, fixture)
				return nil
			}
			input := changeInput(fixture)
			if account.stage == "before read" {
				input.CurrentPassword = "wrong"
				disable(t.Context())
			} else {
				fixture.Pause(disable, nil, nil)
			}
			service := fixture.ChangeService(t)

			err := service.Change(t.Context(), input)

			testlogs.WantError(t, err, credentials.ErrUserNotFound)
			wantWarning(t, fixture, "user not found")
			if before == nil || !slices.Equal(before, storedRows(t, t.Context(), fixture)) || len(postgresstoretest.ReadOutboxRows(t, fixture.Pool)) != 0 {
				t.Error("change wrote data for missing or deleted account")
			}
		})
	}
}

func TestShouldRejectStalePassword(t *testing.T) {
	fixture, _ := prepareChange(t)
	hash := freshHash(t, fixture)
	var before credentialstest.Snapshot
	fixture.Pause(func(ctx context.Context) error {
		updateOwner(t, ctx, fixture, credentialstest.OwnerEmail, hash, nil)
		before = fixture.ReadContext(ctx, t)
		return nil
	}, nil, nil)
	service := fixture.ChangeService(t)

	err := service.Change(t.Context(), changeInput(fixture))

	wantWarning(t, fixture, "credentials changed")
	fixture.WantRefusal(t, before, err, credentials.ErrWrongPassword, 0)
}

type changeRace struct {
	ctx  context.Context
	gate *testlocks.Barrier
}

func newChangeRace(t *testing.T) *changeRace {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), raceTimeout)
	t.Cleanup(cancel)
	return &changeRace{ctx: ctx, gate: testlocks.NewBarrier()}
}

func (race *changeRace) start(t *testing.T, work func(context.Context) error) <-chan error {
	t.Helper()
	started := testlocks.Start(t, race.ctx, work)
	race.gate.WaitUntil(t, race.ctx, started.Result)
	return started.Result
}

func TestShouldSerializeRefreshAndChange(t *testing.T) {
	fixture, _ := prepareChange(t)
	race := newChangeRace(t)
	fixture.Pause(nil, race.gate.Pause, nil)
	service := fixture.ChangeService(t)
	done := race.start(t, func(ctx context.Context) error { return service.Change(ctx, changeInput(fixture)) })
	var rotated session.Grant

	refreshed := testlocks.Start(t, race.ctx, func(ctx context.Context) error {
		grant, err := fixture.Sessions.Refresh(ctx, fixture.Caller.RefreshToken)
		rotated = grant
		return err
	})
	testlocks.WaitForBlocked(t, race.ctx, fixture.Pool, testlocks.TransactionLockWait, refreshed.Result)
	race.gate.Release()

	wantChanged(t, fixture, <-done)
	if err := <-refreshed.Result; err != nil {
		t.Fatal(err)
	}
	claims, err := fixture.Session.AccessTokens.Parse(rotated.AccessToken)
	if err != nil || claims.CredentialVersion != credentialstest.InitialVersion+1 {
		t.Fatalf("refreshed version = %d, want %d: %v", claims.CredentialVersion, credentialstest.InitialVersion+1, err)
	}
	fixture.WantGrant(t, rotated, fixture.UserID)
	fixture.WantRevoked(t, fixture.Second)
}

func wantKeptSession(t *testing.T, fixture *credentialstest.Fixture, before credentialstest.Snapshot, err error, lifetime time.Duration) {
	t.Helper()
	wantChanged(t, fixture, err)
	fixture.WantReplacement(t, before, fixture.Caller.RefreshToken, fixture.New, fixture.Clock.Now().Add(lifetime))
}
