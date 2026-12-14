package sessiontests

import (
	"crypto/rand"
	"testing"

	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func TestShouldLogSessionEvents(t *testing.T) {
	t.Run("should stay silent for an unknown owner", func(t *testing.T) {
		fixture := verifiedFixture(t)

		err := fixture.service.RevokeAll(t.Context(), fixture.userID+1)

		must(t, err)
		fixture.wantSilent(t)
	})
	t.Run("should log a successful login", func(t *testing.T) {
		fixture := verifiedFixture(t)

		grant, err := fixture.service.Login(t.Context(), fixture.input)

		fixture.wantGrant(t, grant, err)
		fixture.wantEvent(t, info, loginMessage, "", fixture.userID, fixture.secrets(grant)...)
	})
	t.Run("should log rotation", func(t *testing.T) {
		fixture := verifiedFixture(t)
		original := fixture.startSession(t, ordinary)
		fixture.logs.Reset()

		rotated, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		must(t, err)
		fixture.wantEvent(t, info, "rotated refresh token", "", fixture.userID, fixture.secrets(original, rotated)...)
	})
	t.Run("should log replay", func(t *testing.T) {
		fixture, original, successor := beforeReplay(t)

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantEvent(t, warn, refreshWarning, "token replay", fixture.userID, fixture.secrets(original, successor)...)
	})
	t.Run("should log a revoked token", func(t *testing.T) {
		fixture, successor, secrets := afterReplay(t)

		grant, err := fixture.service.Refresh(t.Context(), successor.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantEvent(t, warn, refreshWarning, "token revoked", fixture.userID, secrets...)
	})
	t.Run("should log bulk revocation", func(t *testing.T) {
		fixture, secrets := beforeBulkRevocation(t)

		err := fixture.service.RevokeAll(t.Context(), fixture.userID)

		must(t, err)
		fixture.wantEvent(t, info, "revoked sessions", "", fixture.userID, secrets...)
	})
	t.Run("should log an expired token", func(t *testing.T) {
		fixture, fresh, secrets := afterExpiry(t)

		grant, err := fixture.service.Refresh(t.Context(), fresh.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantEvent(t, warn, refreshWarning, "token expired", fixture.userID, secrets...)
	})
	t.Run("should log a missing owner", func(t *testing.T) {
		fixture, fresh, secrets := afterExpiry(t)
		fixture.exec(t, mocks.SoftDelete, fixture.userID)

		grant, err := fixture.service.Refresh(t.Context(), fresh.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantEvent(t, warn, refreshWarning, "owner not found", 0, secrets...)
	})
	t.Run("should log an empty token", func(t *testing.T) {
		fixture, _, secrets := afterExpiry(t)
		fixture.exec(t, mocks.SoftDelete, fixture.userID)

		grant, err := fixture.service.Refresh(t.Context(), "")

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantEvent(t, warn, refreshWarning, "empty token", 0, secrets...)
	})
}

func TestShouldLogLoginWarnings(t *testing.T) {
	fixture := verifiedFixture(t)
	unverifiedID, unverified, deleted := fixture.seedInactiveUsers(t)
	for _, tc := range []struct {
		name, identifier, plaintext, reason string
		userID                              int64
		err                                 error
	}{
		{"unknown user", rand.Text(), fixture.input.Password, "user not found", 0, session.ErrInvalidCredentials},
		{"deleted user", deleted, fixture.input.Password, "user not found", 0, session.ErrInvalidCredentials},
		{"wrong password", fixture.user.Username, rand.Text(), "wrong password", fixture.userID, session.ErrInvalidCredentials},
		{"unverified user", unverified, fixture.input.Password, "email not verified", unverifiedID, session.ErrEmailNotVerified},
	} {
		t.Run("should log "+tc.name, func(t *testing.T) {
			input := session.LoginInput{Identifier: tc.identifier, Password: tc.plaintext}

			grant, err := fixture.service.Login(t.Context(), input)

			fixture.wantDeniedLogin(t, grant, err, tc.err)
			fixture.wantEvent(t, warn, loginWarning, tc.reason, tc.userID, tc.identifier, tc.plaintext, fixture.user.PasswordHash)
		})
	}
}
