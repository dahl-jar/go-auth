package sessiontests

import (
	"context"
	"errors"
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

const endedSession = "invalid access token: session ended"

func TestShouldLogoutOneSession(t *testing.T) {
	t.Run("should end only the selected session", func(t *testing.T) {
		fixture, original, sibling := twoSessions(t)

		err := fixture.service.Logout(t.Context(), original.RefreshToken)

		testlogs.Must(t, err)
		fixture.wantEvent(t, "INFO", "logged out", "", 0, original.RefreshToken, testrows.TokenDigest(t, fixture.config.TokenHashKey, original.RefreshToken))
		fixture.wantSelectedLogout(t, fixture.clock.Now())
		fixture.wantEndedSessionAccess(t, original, sibling)
	})
	t.Run("should ignore repeated logout", func(t *testing.T) {
		fixture, token, loggedOutAt := afterLogout(t)

		err := fixture.service.Logout(t.Context(), token)

		testlogs.Must(t, err)
		fixture.wantSilent(t)
		fixture.wantSelectedLogout(t, loggedOutAt)
	})
}

func TestShouldRevokeOwnerSessions(t *testing.T) {
	fixture, prior, other, loggedOutAt := beforeRevokeAll(t)
	fixture.logs.Reset()

	err := fixture.service.RevokeAll(t.Context(), fixture.userID)

	testlogs.Must(t, err)
	fixture.wantOwnerRevoked(t, loggedOutAt, other)
	fixture.wantAccessIsolation(t, prior, other)
	fixture.wantEvent(t, "INFO", "revoked sessions", "", fixture.userID, fixture.secrets(t, prior)...)
}

func TestShouldCheckLiveCredentials(t *testing.T) {
	for _, tc := range []struct{ name, query, suffix string }{
		{"should reject a soft-deleted user", mocks.SoftDelete, ": user not found"},
		{"should reject a malformed access token", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := verifiedFixture(t)
			original := fixture.startSession(t, ordinary)
			fixture.requireLiveAccess(t, original.AccessToken)
			token, expected := fixture.invalidateAccess(t, original.AccessToken, tc.query, tc.suffix)

			userID, err := fixture.service.CheckAccessToken(t.Context(), token)

			wantInvalidAccess(t, userID, err, expected)
		})
	}
}

func TestShouldPreserveStoreFailures(t *testing.T) {
	t.Run("should return the user lookup error", func(t *testing.T) {
		fixture := verifiedFixture(t)
		fixture.exec(t, mocks.Rename)

		grant, err := fixture.service.Login(t.Context(), fixture.input)

		wantUndefinedColumn(t, grant, err)
		fixture.wantRows(t, 0)
	})
	t.Run("should cancel the access check", func(t *testing.T) {
		fixture, original, ctx := cancelledFixture(t)

		userID, err := fixture.service.CheckAccessToken(ctx, original.AccessToken)

		if userID != 0 || !errors.Is(err, context.Canceled) {
			t.Errorf("access check: %d %v", userID, err)
		}
		fixture.wantUnchanged(t, original)
	})
	t.Run("should cancel logout", func(t *testing.T) {
		fixture, original, ctx := cancelledFixture(t)

		err := fixture.service.Logout(ctx, original.RefreshToken)

		wantCancelled(t, err)
		fixture.wantUnchanged(t, original)
	})
	t.Run("should cancel bulk revocation", func(t *testing.T) {
		fixture, original, ctx := cancelledFixture(t)

		err := fixture.service.RevokeAll(ctx, fixture.userID)

		wantCancelled(t, err)
		fixture.wantUnchanged(t, original)
	})
}

func TestShouldRejectAnotherOwnersSession(t *testing.T) {
	fixture := verifiedFixture(t)
	other := fixture.other(t)
	issuer := fixture.config.AccessTokens
	claims, err := issuer.Parse(other.AccessToken)
	testlogs.Must(t, err)
	token, err := issuer.Issue(fixture.userID, fixture.user.CredentialVersion, claims.SessionID)
	testlogs.Must(t, err)

	userID, err := fixture.service.CheckAccessToken(t.Context(), token)

	wantInvalidAccess(t, userID, err, endedSession)
}

func TestShouldRejectAccessAtSessionExpiry(t *testing.T) {
	fixture := verifiedFixture(t)
	fixture.config.SessionLifetime = time.Second
	fixture.build(t)
	original := fixture.startSession(t, ordinary)
	fixture.clock.Set(original.RefreshExpiresAt)

	userID, err := fixture.service.CheckAccessToken(t.Context(), original.AccessToken)

	wantInvalidAccess(t, userID, err, endedSession)
}
