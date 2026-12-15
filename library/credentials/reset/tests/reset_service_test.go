package resettests

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

const maxTokenBytes = 128

func TestShouldReplaceForgottenPassword(t *testing.T) {
	fixture, _, input := prepared(t)
	execute(t, fixture, credentialstest.SeedLinks, 1, fixture.UserID, fixture.Clock.Now().Add(-time.Second))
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
	fixture.Clock.Advance(time.Second)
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
				fixture.Clock.Advance(test.delay - time.Second)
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
			fault := errors.New("fault")
			fixture.Fault("MarkResetAttempt", fault)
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
				testlogs.WantError(t, err, password.ErrTooShort)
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
		{"should reject deleted owner", unavailable, func(t *testing.T, fixture *credentialstest.Fixture, _ string) {
			t.Helper()
			setAccount(t, fixture, fixture.UserID, credentialstest.OwnerName, credentialstest.OwnerEmail, new(fixture.Clock.Now()))
		}},
		{"should reject reassigned link", missing, func(t *testing.T, fixture *credentialstest.Fixture, token string) {
			t.Helper()
			execute(t, fixture, credentialstest.SetLink, fixture.Digest(t, token), fixture.OtherID)
		}},
		{"should reject link expiring before lock", expired, func(_ *testing.T, fixture *credentialstest.Fixture, _ string) {
			fixture.Clock.Advance(tokenLifetime - time.Second)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := withoutSessions(t)
			token := fixture.Link(t, credentialstest.OwnerEmail)
			fixture.Clock.Advance(time.Second)
			ctx, _ := deadline(t)
			begin := testlocks.NewBarrier()
			fixture.Pause(begin.Pause, nil, nil)
			service := fixture.ResetService(t)

			done := testlocks.Start(t, ctx, func(ctx context.Context) error {
				return service.Reset(ctx, reset.Input{Token: token, NewPassword: fixture.New})
			}).Result
			begin.WaitUntil(t, ctx, done)
			test.intervene(t, fixture, token)
			intervening := databaseState(t, fixture)
			begin.Release()
			err := <-done

			testlogs.WantError(t, err, credentials.ErrInvalidToken)
			fixture.WantLog(t, refused(test.reason, fixture.UserID))
			wantState(t, fixture, intervening)
		})
	}
}

func TestShouldRedeemOnce(t *testing.T) {
	fixture, before, input := prepared(t)
	ctx, _ := deadline(t)
	firstBegin, secondBegin, locked := testlocks.NewBarrier(), testlocks.NewBarrier(), testlocks.NewBarrier()
	fixture.Pause(firstBegin.Pause, locked.Pause, nil)
	first, second := fixture.ResetService(t), secondService(t, fixture, secondBegin.Pause)

	firstDone := testlocks.Start(t, ctx, func(ctx context.Context) error { return first.Reset(ctx, input) }).Result
	secondDone := testlocks.Start(t, ctx, func(ctx context.Context) error { return second.Reset(ctx, input) }).Result
	firstBegin.WaitUntil(t, ctx, firstDone)
	secondBegin.WaitUntil(t, ctx, secondDone)
	firstBegin.Release()
	locked.WaitUntil(t, ctx, firstDone)
	secondBegin.Release()
	testlocks.WaitForBlocked(t, ctx, fixture.Pool, testlocks.TransactionLockWait, secondDone)
	locked.Release()

	testlogs.WantError(t, <-firstDone, nil)
	testlogs.WantError(t, <-secondDone, credentials.ErrInvalidToken)
	fixture.Pause(nil, nil, nil)
	fixture.WantLog(t, success(fixture.UserID), refused(missing, fixture.UserID))
	fixture.WantReplacement(t, before, "", fixture.New, fixture.Clock.Now().UTC().Truncate(time.Microsecond).Add(noticeLifetime))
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
		{"should delete one default batch", batch + 1, 0, batch, nil},
		{"should delete one configured batch", batch + 1, 1, 1, nil},
		{"should propagate purge failure", 1, 0, 0, fault},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := seeded(t)
			fixture.Link(t, credentialstest.OwnerEmail)
			fixture.Clock.Advance(time.Second)
			fixture.Reset.PurgeBatch = test.limit
			execute(t, fixture, credentialstest.SeedLinks, test.total, fixture.OtherID, fixture.Clock.Now().UTC().Truncate(time.Microsecond))
			if test.failure != nil {
				fixture.Fault("DeleteExpiredResetTokens", test.failure)
			}
			service := fixture.ResetService(t)

			count, err := service.PurgeExpired(t.Context())

			testlogs.WantError(t, err, test.failure)
			if count != test.want {
				t.Errorf("purged %d, want %d", count, test.want)
			}
			if test.failure == nil {
				fixture.WantLog(t, map[string]any{"level": "INFO", "msg": "purged expired reset tokens", "count": number(test.want)})
			} else {
				fixture.WantLog(t)
			}
			fixture.Clock.Advance(-time.Second)
			fixture.WantLink(t, tokenLifetime)
			wantLinkCount(t, fixture, int64(test.total)+1-test.want)
		})
	}
}

func wantLinkCount(t *testing.T, fixture *credentialstest.Fixture, want int64) {
	t.Helper()
	if count := int64(len(testrows.ReadResetTokens(t, t.Context(), fixture.Pool))); count != want {
		t.Fatalf("remaining links = %d, want %d", count, want)
	}
}
