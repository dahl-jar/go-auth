package resettests

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

const rejectCommit = "deferred commit"

func armFailure(t *testing.T, fixture *credentialstest.Fixture, step string) error {
	t.Helper()
	if step == rejectCommit {
		execute(t, fixture, credentialstest.RejectCommit)
		return nil
	}
	fault := errors.New("fault")
	fixture.Fault(step, fault)
	return fault
}

func wantFailure(t *testing.T, fixture *credentialstest.Fixture, step string, err, fault error) {
	t.Helper()
	const uniqueViolation = "23505"
	if step == rejectCommit {
		failure, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || failure.Code != uniqueViolation {
			t.Fatalf("commit error = %v, want SQLSTATE %s", err, uniqueViolation)
		}
	} else {
		credentialstest.WantError(t, err, fault)
	}
	fixture.WantLog(t)
}

func priorNotice(t *testing.T, fixture *credentialstest.Fixture) {
	t.Helper()
	postgresstoretest.InsertOutboxRow(t, fixture.Pool, postgresstoretest.OutboxRow{Kind: outbox.KindPasswordChanged, Recipient: credentialstest.OwnerEmail, CreatedAt: fixture.Now, NextAttemptAt: fixture.Now, ExpiresAt: fixture.Now.Add(noticeLifetime)})
}

func TestShouldRejectUnsafePasswords(t *testing.T) {
	for _, kind := range []string{"short", "bcrypt"} {
		t.Run("should preserve link when password fails "+kind+" check", func(t *testing.T) {
			fixture, before, input := prepared(t)
			var want error
			input.NewPassword, want = fixture.PasswordCase(t, kind, nil)
			service := fixture.ResetService(t)

			err := service.Reset(t.Context(), input)

			fixture.WantLog(t, refused("password rejected", fixture.UserID))
			fixture.WantRefusal(t, before, err, want, 1)
		})
	}
}

func TestShouldAcceptLinkAfterRefusedPassword(t *testing.T) {
	fixture, _, input := prepared(t)
	unsafe := input
	password, want := fixture.PasswordCase(t, "short", nil)
	unsafe.NewPassword = password
	service := fixture.ResetService(t)
	credentialstest.WantError(t, service.Reset(t.Context(), unsafe), want)
	fixture.Logs.Reset()

	err := service.Reset(t.Context(), input)

	credentialstest.WantError(t, err, nil)
	fixture.WantLog(t, success(fixture.UserID))
}

func TestShouldPreserveUnexpectedErrors(t *testing.T) {
	const cancelled = "cancelled entry"
	for _, kind := range []string{"fault", "cancel", cancelled} {
		t.Run("should return error silently on "+kind, func(t *testing.T) {
			fixture, before, input := prepared(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			attempts := 1
			var want error
			if kind == cancelled {
				cancel()
				attempts = 0
				want = context.Canceled
			} else {
				input.NewPassword, want = fixture.PasswordCase(t, kind, cancel)
			}
			service := fixture.ResetService(t)

			err := service.Reset(ctx, input)

			fixture.WantLog(t)
			fixture.WantRefusal(t, before, err, want, attempts)
		})
	}
}

func TestShouldRollBackReplacement(t *testing.T) {
	for _, step := range []struct{ key, label string }{
		{"begin", "starting transaction"},
		{"LockUserByID", "locking user"},
		{"LockResetToken", "locking reset link"},
		{"ReplacePasswordHash", "replacing password"},
		{"MarkEmailVerified", "verifying email"},
		{"RevokeSessions", "revoking sessions"},
		{"DeleteResetTokens", "clearing reset links"},
		{"DeleteResetMail", "clearing reset mail"},
		{"Enqueue", "queuing notice"},
		{rejectCommit, "committing transaction"},
	} {
		t.Run("should roll back reset when "+step.label+" fails", func(t *testing.T) {
			fixture, before, input := prepared(t)
			if step.key == rejectCommit {
				priorNotice(t, fixture)
				before = fixture.Read(t)
			}
			fault := armFailure(t, fixture, step.key)
			service := fixture.ResetService(t)

			err := service.Reset(t.Context(), input)

			wantFailure(t, fixture, step.key, err, fault)
			fixture.WantUnchanged(t, before, 1)
		})
	}
}
