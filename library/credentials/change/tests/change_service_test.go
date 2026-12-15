package changetests

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/credentials/change"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	noticeLifetime   = 24 * time.Hour
	raceTimeout      = 10 * time.Second
	passwordRejected = "password rejected"
)

func prepareChange(t *testing.T) (*credentialstest.Fixture, credentialstest.Snapshot) {
	t.Helper()
	fixture := credentialstest.NewFixture(t)
	before := fixture.Prepare(t)
	advance(fixture)
	return fixture, before
}

func advance(fixture *credentialstest.Fixture) {
	fixture.Now = fixture.Now.Add(time.Second).UTC().Truncate(time.Microsecond)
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
	execute(t, ctx, fixture, credentialstest.SetUser, fixture.UserID, credentialstest.OwnerName, email, hash, deleted, fixture.Now)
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
}

func TestShouldEndAllSessions(t *testing.T) {
	for _, kind := range []string{"empty", "expired"} {
		t.Run("should revoke every session when token is "+kind, func(t *testing.T) {
			fixture, _ := prepareChange(t)
			input := changeInput(fixture)
			input.RefreshToken = inactiveToken(t, fixture, kind)
			before := fixture.Read(t)
			service := fixture.ChangeService(t)

			err := service.Change(t.Context(), input)

			wantChanged(t, fixture, err)
			fixture.WantReplacement(t, before, "", fixture.New, fixture.Now.Add(noticeLifetime))
		})
	}
}

func inactiveToken(t *testing.T, fixture *credentialstest.Fixture, kind string) string {
	t.Helper()
	if kind == "empty" {
		return ""
	}
	execute(t, t.Context(), fixture, credentialstest.SetSession, fixture.Digest(t, fixture.Caller.RefreshToken), fixture.Now, nil)
	return fixture.Caller.RefreshToken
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
	for _, expected := range []struct {
		name, reason string
		failure      error
	}{
		{"should reject new password matching current password", "same password", credentials.ErrSamePassword},
		{"should prefer password policy rejection over same password", passwordRejected, password.ErrCommon},
	} {
		t.Run(expected.name, func(t *testing.T) {
			fixture, before := prepareChange(t)
			if expected.reason == passwordRejected {
				policy, err := password.NewPolicy(password.PolicyConfig{Check: func(context.Context, string) error { return password.ErrCommon }})
				if err != nil {
					t.Fatal(err)
				}
				fixture.Change.Policy = policy
			}
			input := changeInput(fixture)
			input.NewPassword = fixture.Old
			service := fixture.ChangeService(t)

			err := service.Change(t.Context(), input)

			wantWarning(t, fixture, expected.reason)
			fixture.WantRefusal(t, before, err, expected.failure, 0)
		})
	}
}

func TestShouldRequireLiveAccount(t *testing.T) {
	for _, state := range []string{"absent", "deleted"} {
		for _, stage := range []string{"before read", "before begin"} {
			t.Run("should refuse when account is "+state+" "+stage, func(t *testing.T) {
				fixture := credentialstest.NewFixture(t)
				fixture.Old, fixture.New = rand.Text(), rand.Text()
				hash := freshHash(t, fixture)
				fixture.UserID = postgresstoretest.InsertUser(t, fixture.Pool, postgresstoretest.User{Username: credentialstest.OwnerName, Email: credentialstest.OwnerEmail, PasswordHash: hash, EmailVerified: true, CredentialVersion: credentialstest.InitialVersion})
				advance(fixture)
				var before []string
				disable := func(ctx context.Context) error {
					if state == "absent" {
						execute(t, ctx, fixture, credentialstest.RemoveUser, fixture.UserID)
					} else {
						updateOwner(t, ctx, fixture, credentialstest.OwnerEmail, hash, &fixture.Now)
					}
					before = storedRows(t, ctx, fixture)
					return nil
				}
				input := changeInput(fixture)
				if stage == "before read" {
					input.CurrentPassword = "wrong"
					disable(t.Context())
				} else {
					fixture.Pause(disable, nil, nil)
				}
				service := fixture.ChangeService(t)

				err := service.Change(t.Context(), input)

				credentialstest.WantError(t, err, credentials.ErrUserNotFound)
				wantWarning(t, fixture, "user not found")
				if before == nil || !slices.Equal(before, storedRows(t, t.Context(), fixture)) || len(postgresstoretest.ReadOutboxRows(t, fixture.Pool)) != 0 {
					t.Error("change wrote data for missing or deleted account")
				}
			})
		}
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
	ctx     context.Context
	paused  chan struct{}
	release chan struct{}
	workers sync.WaitGroup
}

func newChangeRace(t *testing.T) *changeRace {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), raceTimeout)
	race := &changeRace{ctx: ctx, paused: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { cancel(); race.workers.Wait() })
	return race
}

func (race *changeRace) pause(ctx context.Context) error {
	close(race.paused)
	select {
	case <-race.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (race *changeRace) start(t *testing.T, work func(context.Context) error) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	race.workers.Go(func() { done <- work(race.ctx) })
	select {
	case <-race.paused:
	case err := <-done:
		t.Fatalf("operation finished before pause: %v", err)
	case <-race.ctx.Done():
		t.Fatal(race.ctx.Err())
	}
	return done
}

func TestShouldSerializeRefreshAndChange(t *testing.T) {
	t.Run("should revoke rotated token when refresh commits first", func(t *testing.T) {
		fixture, _ := prepareChange(t)
		race := newChangeRace(t)
		fixture.Pause(race.pause, nil, nil)
		service := fixture.ChangeService(t)
		done := race.start(t, func(ctx context.Context) error { return service.Change(ctx, changeInput(fixture)) })

		rotated, err := fixture.Sessions.Refresh(race.ctx, fixture.Caller.RefreshToken)
		close(race.release)

		if err != nil {
			t.Fatal(err)
		}
		wantChanged(t, fixture, <-done)
		wantNoSessions(t, fixture)
		fixture.WantRevoked(t, rotated)
	})
	t.Run("should issue current access when change commits first", func(t *testing.T) {
		fixture, _ := prepareChange(t)
		race := newChangeRace(t)
		fixture.Pause(nil, race.pause, nil)
		service := fixture.ChangeService(t)
		done := race.start(t, func(ctx context.Context) error { return service.Change(ctx, changeInput(fixture)) })
		var rotated session.Grant
		refreshed := make(chan error, 1)

		race.workers.Go(func() {
			grant, err := fixture.Sessions.Refresh(race.ctx, fixture.Caller.RefreshToken)
			rotated = grant
			refreshed <- err
		})
		fixture.WaitForLock(t, race.ctx, refreshed)
		close(race.release)

		wantChanged(t, fixture, <-done)
		if err := <-refreshed; err != nil {
			t.Fatal(err)
		}
		claims, err := fixture.Session.AccessTokens.Parse(rotated.AccessToken)
		if err != nil || claims.CredentialVersion != credentialstest.InitialVersion+1 {
			t.Fatalf("refreshed version = %d, want %d: %v", claims.CredentialVersion, credentialstest.InitialVersion+1, err)
		}
		fixture.WantGrant(t, rotated, fixture.UserID)
		fixture.WantRevoked(t, fixture.Second)
	})
}

func wantNoSessions(t *testing.T, fixture *credentialstest.Fixture) {
	t.Helper()
	rows, err := fixture.Pool.Query(t.Context(), credentialstest.ReadSessions)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var userID int64
		var revoked *time.Time
		if err := rows.Scan(&userID, nil, nil, &revoked); err != nil {
			t.Fatal(err)
		}
		if userID == fixture.UserID && revoked == nil {
			t.Error("owner still has an unrevoked session")
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestShouldRejectStaleLogin(t *testing.T) {
	fixture, _ := prepareChange(t)
	race := newChangeRace(t)
	login := pausedLogin(t, fixture, race)
	input := changeInput(fixture)
	input.RefreshToken = ""
	service := fixture.ChangeService(t)
	var grant session.Grant
	done := race.start(t, func(ctx context.Context) error {
		result, err := login.Login(ctx, session.LoginInput{Identifier: credentialstest.OwnerName, Password: fixture.Old})
		grant = result
		return err
	})

	err := service.Change(race.ctx, input)
	close(race.release)

	wantChanged(t, fixture, err)
	credentialstest.WantError(t, <-done, session.ErrInvalidCredentials)
	if grant != (session.Grant{}) {
		t.Error("stale login issued a session")
	}
	wantNoSessions(t, fixture)
	current, err := fixture.Sessions.Login(race.ctx, session.LoginInput{Identifier: credentialstest.OwnerName, Password: fixture.New})
	if err != nil {
		t.Fatal(err)
	}
	fixture.WantGrant(t, current, fixture.UserID)
}

func pausedLogin(t *testing.T, fixture *credentialstest.Fixture, race *changeRace) *session.Service {
	t.Helper()
	const memoryKiB = 64
	var armed atomic.Bool
	hasher, err := password.NewHasher(password.Config{Argon2MemoryKiB: memoryKiB, Argon2Time: 1, Argon2Threads: 1, OnHashStart: func() {
		if armed.Swap(false) {
			race.pause(race.ctx)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	config := fixture.Session
	config.Passwords = hasher
	service, err := session.NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	return service
}

func wantKeptSession(t *testing.T, fixture *credentialstest.Fixture, before credentialstest.Snapshot, err error, lifetime time.Duration) {
	t.Helper()
	wantChanged(t, fixture, err)
	fixture.WantReplacement(t, before, fixture.Caller.RefreshToken, fixture.New, fixture.Now.Add(lifetime))
}
