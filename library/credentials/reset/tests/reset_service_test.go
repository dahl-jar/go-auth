package resettests

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

const maxTokenBytes = 128

func TestShouldReplaceForgottenPassword(t *testing.T) {
	fixture, _, input := prepared(t)
	execute(t, fixture, credentialstest.SeedLinks, 1, fixture.UserID, fixture.Now.Add(-time.Second))
	priorNotice(t, fixture)
	before := fixture.Read(t)
	fixture.Pause(nil, nil, noEarlyLog(fixture))
	service := fixture.ResetService(t)

	err := service.Reset(t.Context(), input)

	fixture.Pause(nil, nil, nil)
	wantReplacement(t, fixture, before, input, err, noticeLifetime)
}

func withoutSessions(t *testing.T) *credentialstest.Fixture {
	t.Helper()
	fixture := credentialstest.NewFixture(t)
	fixture.Old, fixture.New = rand.Text(), rand.Text()
	hash, err := fixture.Reset.Passwords.Hash(t.Context(), fixture.Old)
	if err != nil {
		t.Fatal(err)
	}
	fixture.UserID = postgresstoretest.InsertUser(t, fixture.Pool, postgresstoretest.User{Username: credentialstest.OwnerName, Email: credentialstest.OwnerEmail, PasswordHash: hash, CredentialVersion: credentialstest.InitialVersion})
	fixture.OtherID = postgresstoretest.InsertUser(t, fixture.Pool, postgresstoretest.User{Username: "otherUser", Email: credentialstest.OtherEmail, PasswordHash: hash, EmailVerified: true, CredentialVersion: credentialstest.InitialVersion})
	fixture.Other, err = fixture.Sessions.Login(t.Context(), session.LoginInput{Identifier: credentialstest.OtherEmail, Password: fixture.Old})
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestShouldVerifyMailbox(t *testing.T) {
	fixture := withoutSessions(t)
	before := fixture.Prepare(t)
	input := reset.Input{Token: opened(t, fixture), NewPassword: fixture.Old}
	fixture.Now = fixture.Now.Add(time.Second)
	service := fixture.ResetService(t)

	err := service.Reset(t.Context(), input)

	wantReplacement(t, fixture, before, input, err, noticeLifetime)
}

func TestShouldRejectInvalidLinks(t *testing.T) {
	for _, test := range []struct {
		name, token string
		delay       time.Duration
	}{
		{"should reject absent token", "unknown", 0},
		{"should reject token at expiry", "", tokenLifetime},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, before, input := prepared(t)
			want := refused(missing, 0)
			attempts := 0
			if test.token != "" {
				input.Token = test.token
			} else {
				fixture.Now = fixture.Now.Add(test.delay - time.Second)
				want = refused(expired, fixture.UserID)
				attempts = 1
			}
			service := fixture.ResetService(t)

			err := service.Reset(t.Context(), input)

			fixture.WantLog(t, want)
			if starts := fixture.Starts.Load(); starts != 0 {
				t.Errorf("hash starts = %d, want zero", starts)
			}
			fixture.WantRefusal(t, before, err, credentials.ErrInvalidToken, attempts)
		})
	}
}

func TestShouldRejectUsedLink(t *testing.T) {
	fixture, _, input := prepared(t)
	service := fixture.ResetService(t)
	credentialstest.WantError(t, service.Reset(t.Context(), input), nil)
	first, second := login(t, fixture, fixture.New), login(t, fixture, fixture.New)
	fixture.Now = fixture.Now.Add(time.Second)
	fixture.Logs.Reset()
	before := databaseState(t, fixture)
	input.NewPassword = fixture.Old

	err := service.Reset(t.Context(), input)

	credentialstest.WantError(t, err, credentials.ErrInvalidToken)
	fixture.WantLog(t, refused(missing, 0))
	wantState(t, fixture, before)
	fixture.WantGrant(t, first, fixture.UserID)
	fixture.WantGrant(t, second, fixture.UserID)
	login(t, fixture, fixture.New)
	_, err = fixture.Sessions.Login(t.Context(), session.LoginInput{Identifier: credentialstest.OwnerEmail, Password: fixture.Old})
	credentialstest.WantError(t, err, session.ErrInvalidCredentials)
}

func TestShouldBoundTokenSize(t *testing.T) {
	for _, test := range []struct {
		name   string
		size   int
		reason string
	}{
		{"should reject empty token", 0, "empty token"},
		{"should reject oversized token", maxTokenBytes + 1, "token too long"},
		{"should count maximum length token", maxTokenBytes, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, before, input := prepared(t)
			fault := armFailure(t, fixture, "MarkResetAttempt")
			input.Token = strings.Repeat("x", test.size)
			service := fixture.ResetService(t)

			err := service.Reset(t.Context(), input)

			if test.reason != "" {
				fixture.WantLog(t, refused(test.reason, 0))
				fault = credentials.ErrInvalidToken
			} else {
				fixture.WantLog(t)
			}
			fixture.WantRefusal(t, before, err, fault, 0)
		})
	}
}

func TestShouldLimitAttempts(t *testing.T) {
	const defaultLimit = 10
	for _, test := range []struct {
		name            string
		limit, failures int
		exhausted       bool
	}{
		{"should accept last default attempt", 0, defaultLimit - 1, false},
		{"should reject excess default attempt", 0, defaultLimit, true},
		{"should reject second attempt when limit is one", 1, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, before, input := prepared(t)
			fixture.Reset.MaxResetAttempts = test.limit
			service := fixture.ResetService(t)
			for range test.failures {
				err := service.Reset(t.Context(), reset.Input{Token: input.Token, NewPassword: "abc"})
				credentialstest.WantError(t, err, password.ErrTooShort)
				fixture.WantLog(t, refused("password rejected", fixture.UserID))
				fixture.Logs.Reset()
			}

			err := service.Reset(t.Context(), input)

			if test.exhausted {
				fixture.WantLog(t, refused("attempts used", fixture.UserID))
				fixture.WantRefusal(t, before, err, credentials.ErrInvalidToken, test.failures+1)
				return
			}
			wantReplacement(t, fixture, before, input, err, noticeLifetime)
		})
	}
}

func TestShouldRecheckLink(t *testing.T) {
	const unavailable = "user unavailable"
	for _, test := range []struct {
		name, reason string
		intervene    func(*testing.T, *credentialstest.Fixture, string)
	}{
		{"should reject removed owner", unavailable, func(t *testing.T, fixture *credentialstest.Fixture, _ string) {
			t.Helper()
			execute(t, fixture, credentialstest.RemoveUser, fixture.UserID)
		}},
		{"should reject deleted owner", unavailable, func(t *testing.T, fixture *credentialstest.Fixture, _ string) {
			t.Helper()
			setAccount(t, fixture, fixture.UserID, credentialstest.OwnerName, credentialstest.OwnerEmail, &fixture.Now)
		}},
		{"should reject reassigned link", missing, func(t *testing.T, fixture *credentialstest.Fixture, token string) {
			t.Helper()
			execute(t, fixture, credentialstest.SetLink, fixture.Digest(t, token), fixture.OtherID, 1, fixture.Now.Add(tokenLifetime-time.Second))
		}},
		{"should reject link expiring before lock", expired, func(_ *testing.T, fixture *credentialstest.Fixture, _ string) {
			fixture.Now = fixture.Now.Add(tokenLifetime - time.Second)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := withoutSessions(t)
			token := fixture.Link(t, credentialstest.OwnerEmail)
			fixture.Now = fixture.Now.Add(time.Second)
			ctx, cancel := deadline(t)
			begin := newBarrier()
			fixture.Pause(begin.pause, nil, nil)
			service := fixture.ResetService(t)

			done := launch(t, cancel, func() error { return service.Reset(ctx, reset.Input{Token: token, NewPassword: fixture.New}) })
			begin.wait(t, ctx, done)
			test.intervene(t, fixture, token)
			intervening := databaseState(t, fixture)
			close(begin.release)
			err := <-done

			credentialstest.WantError(t, err, credentials.ErrInvalidToken)
			fixture.WantLog(t, refused(test.reason, fixture.UserID))
			wantState(t, fixture, intervening)
		})
	}
}

func TestShouldRedeemOnce(t *testing.T) {
	fixture, before, input := prepared(t)
	ctx, cancel := deadline(t)
	firstBegin, secondBegin, locked := newBarrier(), newBarrier(), newBarrier()
	fixture.Pause(firstBegin.pause, locked.pause, nil)
	first, second := fixture.ResetService(t), secondService(t, fixture, secondBegin.pause)

	firstDone := launch(t, cancel, func() error { return first.Reset(ctx, input) })
	secondDone := launch(t, cancel, func() error { return second.Reset(ctx, input) })
	firstBegin.wait(t, ctx, firstDone)
	secondBegin.wait(t, ctx, secondDone)
	close(firstBegin.release)
	locked.wait(t, ctx, firstDone)
	close(secondBegin.release)
	fixture.WaitForLock(t, ctx, secondDone)
	close(locked.release)

	credentialstest.WantError(t, <-firstDone, nil)
	credentialstest.WantError(t, <-secondDone, credentials.ErrInvalidToken)
	fixture.Pause(nil, nil, nil)
	fixture.WantLog(t, success(fixture.UserID), refused(missing, fixture.UserID))
	fixture.WantReplacement(t, before, "", fixture.New, fixture.Now.UTC().Truncate(time.Microsecond).Add(noticeLifetime))
}

func TestShouldPurgeOneBatch(t *testing.T) {
	const batch = 1000
	fault := errors.New("fault")
	for _, test := range []struct {
		name         string
		total, limit int
		want         int64
		failure      error
	}{
		{"should report zero when all links live", 0, 0, 0, nil},
		{"should delete one default batch", batch + 1, 0, batch, nil},
		{"should delete one configured batch", batch + 1, 1, 1, nil},
		{"should propagate purge failure", 1, 0, 0, fault},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := seeded(t)
			fixture.Link(t, credentialstest.OwnerEmail)
			fixture.Now = fixture.Now.Add(time.Second)
			fixture.Reset.PurgeBatch = test.limit
			execute(t, fixture, credentialstest.SeedLinks, test.total, fixture.OtherID, fixture.Now.UTC().Truncate(time.Microsecond))
			if test.failure != nil {
				fixture.Fault("DeleteExpiredResetTokens", test.failure)
			}
			service := fixture.ResetService(t)

			count, err := service.PurgeExpired(t.Context())

			credentialstest.WantError(t, err, test.failure)
			if count != test.want {
				t.Errorf("purged %d, want %d", count, test.want)
			}
			if test.failure == nil {
				fixture.WantLog(t, map[string]any{"level": "INFO", "msg": "purged expired reset tokens", "count": number(test.want)})
			} else {
				fixture.WantLog(t)
			}
			fixture.Now = fixture.Now.Add(-time.Second)
			fixture.WantLink(t, credentialstest.OwnerEmail, tokenLifetime)
			wantLinkCount(t, fixture, int64(test.total)+1-test.want)
		})
	}
}

func wantLinkCount(t *testing.T, fixture *credentialstest.Fixture, want int64) {
	t.Helper()
	rows, err := fixture.Pool.Query(t.Context(), credentialstest.ReadLinks)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var count int64
	for rows.Next() {
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("remaining links = %d, want %d", count, want)
	}
}
