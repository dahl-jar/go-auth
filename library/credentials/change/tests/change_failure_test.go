package changetests

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func TestShouldRejectUnsafePasswords(t *testing.T) {
	for _, kind := range []string{"short", "bcrypt"} {
		t.Run("should refuse when password violates "+kind+" rule", func(t *testing.T) {
			fixture, before := prepareChange(t)
			input := changeInput(fixture)
			replacement, want := fixture.PasswordCase(t, kind, nil)
			input.NewPassword = replacement
			service := fixture.ChangeService(t)

			err := service.Change(t.Context(), input)

			wantWarning(t, fixture, passwordRejected)
			fixture.WantRefusal(t, before, err, want, 0)
		})
	}
}

func TestShouldPreserveUnexpectedErrors(t *testing.T) {
	for _, kind := range []string{"fault", "cancel", "cancelled entry"} {
		t.Run("should return error silently when encountering "+kind, func(t *testing.T) {
			fixture, before := prepareChange(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			input := changeInput(fixture)
			want := context.Canceled
			if kind == "cancelled entry" {
				cancel()
			} else {
				input.NewPassword, want = fixture.PasswordCase(t, kind, cancel)
			}
			service := fixture.ChangeService(t)

			err := service.Change(ctx, input)

			fixture.WantLog(t)
			fixture.WantRefusal(t, before, err, want, 0)
		})
	}
	t.Run("should return error silently when hash is malformed", func(t *testing.T) {
		fixture, _ := prepareChange(t)
		updateOwner(t, t.Context(), fixture, credentialstest.OwnerEmail, "bad", nil)
		before := fixture.Read(t)
		service := fixture.ChangeService(t)

		err := service.Change(t.Context(), changeInput(fixture))

		fixture.WantLog(t)
		fixture.WantRefusal(t, before, err, password.ErrHashMalformed, 0)
	})
}

func storedRows(t *testing.T, ctx context.Context, fixture *credentialstest.Fixture) []string {
	t.Helper()
	result := []string{}
	for _, query := range []string{credentialstest.ReadUsers, credentialstest.ReadLinks, credentialstest.ReadSessions} {
		rows, err := fixture.Pool.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			for _, field := range rows.RawValues() {
				result = append(result, string(field))
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func TestShouldRollBackReplacement(t *testing.T) {
	for _, step := range []struct{ key, label string }{
		{"UserByID", "reading user"},
		{"begin", "starting transaction"},
		{"LockUserByID", "locking user"},
		{"ReplacePasswordHash", "replacing password"},
		{"RevokeSessions", "revoking sessions"},
		{"DeleteResetTokens", "clearing reset links"},
		{"DeleteResetMail", "clearing reset mail"},
		{"Enqueue", "queuing notice"},
	} {
		t.Run("should preserve credentials when "+step.label+" fails", func(t *testing.T) {
			fixture, before := prepareChange(t)
			fault := errors.New("fault")
			fixture.Fault(step.key, fault)
			service := fixture.ChangeService(t)

			err := service.Change(t.Context(), changeInput(fixture))

			fixture.WantLog(t)
			fixture.WantRefusal(t, before, err, fault, 0)
		})
	}
	t.Run("should preserve credentials when commit fails", func(t *testing.T) {
		const uniqueViolation = "23505"
		fixture, _ := prepareChange(t)
		postgresstoretest.InsertOutboxRow(t, fixture.Pool, postgresstoretest.OutboxRow{Kind: outbox.KindPasswordChanged, Recipient: credentialstest.OwnerEmail, CreatedAt: fixture.Now, NextAttemptAt: fixture.Now, ExpiresAt: fixture.Now.Add(noticeLifetime)})
		if _, err := fixture.Pool.Exec(t.Context(), credentialstest.RejectCommit); err != nil {
			t.Fatal(err)
		}
		before := fixture.Read(t)
		service := fixture.ChangeService(t)

		err := service.Change(t.Context(), changeInput(fixture))

		if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != uniqueViolation {
			t.Errorf("commit error = %v, want SQLSTATE %s", err, uniqueViolation)
		}
		fixture.WantLog(t)
		fixture.WantUnchanged(t, before, 0)
	})
}
