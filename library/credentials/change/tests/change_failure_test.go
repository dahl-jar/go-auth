package changetests

import (
	"context"
	"testing"

	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func TestShouldRejectUnsafePasswords(t *testing.T) {
	for _, kind := range []string{"short", "bcrypt"} {
		t.Run("should refuse when password violates "+kind+" rule", func(t *testing.T) {
			fixture, before := prepareChange(t)
			input := changeInput(fixture)
			replacement, want := fixture.PasswordCase(t, kind)
			input.NewPassword = replacement
			service := fixture.ChangeService(t)

			err := service.Change(t.Context(), input)

			wantWarning(t, fixture, "password rejected")
			fixture.WantRefusal(t, before, err, want, 0)
		})
	}
}

func TestShouldPreserveUnexpectedErrors(t *testing.T) {
	t.Run("should return error silently when encountering fault", func(t *testing.T) {
		fixture, before := prepareChange(t)
		input := changeInput(fixture)
		replacement, want := fixture.PasswordCase(t, "fault")
		input.NewPassword = replacement
		service := fixture.ChangeService(t)

		err := service.Change(t.Context(), input)

		fixture.WantLog(t)
		fixture.WantRefusal(t, before, err, want, 0)
	})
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
	for _, query := range []string{testrows.ReadUsersQuery, testrows.ReadResetTokensQuery, testrows.ReadRefreshTokensQuery} {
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
	const uniqueViolation = "23505"
	fixture, _ := prepareChange(t)
	now := fixture.Clock.Now()
	postgresstoretest.InsertOutboxRow(t, fixture.Pool, postgresstoretest.OutboxRow{Kind: outbox.KindPasswordChanged, Recipient: credentialstest.OwnerEmail, CreatedAt: now, NextAttemptAt: now, ExpiresAt: now.Add(noticeLifetime)})
	if _, err := fixture.Pool.Exec(t.Context(), credentialstest.RejectCommit); err != nil {
		t.Fatal(err)
	}
	before := fixture.Read(t)
	service := fixture.ChangeService(t)

	err := service.Change(t.Context(), changeInput(fixture))

	if !testlocks.HasCode(err, uniqueViolation) {
		t.Errorf("commit error = %v, want SQLSTATE %s", err, uniqueViolation)
	}
	fixture.WantLog(t)
	fixture.WantUnchanged(t, before, 0)
}
