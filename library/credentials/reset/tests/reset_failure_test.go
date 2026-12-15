package resettests

import (
	"testing"

	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func wantCommitFailure(t *testing.T, fixture *credentialstest.Fixture, err error) {
	t.Helper()
	const uniqueViolation = "23505"
	if !testlocks.HasCode(err, uniqueViolation) {
		t.Fatalf("commit error = %v, want SQLSTATE %s", err, uniqueViolation)
	}
	fixture.WantLog(t)
}

func priorNotice(t *testing.T, fixture *credentialstest.Fixture) {
	t.Helper()
	now := fixture.Clock.Now()
	postgresstoretest.InsertOutboxRow(t, fixture.Pool, postgresstoretest.OutboxRow{Kind: outbox.KindPasswordChanged, Recipient: credentialstest.OwnerEmail, CreatedAt: now, NextAttemptAt: now, ExpiresAt: now.Add(noticeLifetime)})
}

func TestShouldRejectUnsafePasswords(t *testing.T) {
	for _, kind := range []string{"short", "bcrypt"} {
		t.Run("should preserve link when password fails "+kind+" check", func(t *testing.T) {
			fixture, before, input := prepared(t)
			var want error
			input.NewPassword, want = fixture.PasswordCase(t, kind)
			service := fixture.ResetService(t)

			err := service.Reset(t.Context(), input)

			fixture.WantLog(t, refused("password rejected", fixture.UserID))
			fixture.WantRefusal(t, before, err, want, 1)
		})
	}
}

func TestShouldPreserveUnexpectedErrors(t *testing.T) {
	fixture, before, input := prepared(t)
	replacement, want := fixture.PasswordCase(t, "fault")
	input.NewPassword = replacement
	service := fixture.ResetService(t)

	err := service.Reset(t.Context(), input)

	fixture.WantLog(t)
	fixture.WantRefusal(t, before, err, want, 1)
}

func TestShouldRollBackReplacement(t *testing.T) {
	fixture, _, input := prepared(t)
	priorNotice(t, fixture)
	before := fixture.Read(t)
	execute(t, fixture, credentialstest.RejectCommit)
	service := fixture.ResetService(t)

	err := service.Reset(t.Context(), input)

	wantCommitFailure(t, fixture, err)
	fixture.WantUnchanged(t, before, 1)
}
