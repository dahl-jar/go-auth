package sessiontests

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func TestShouldLogoutOneSession(t *testing.T) {
	t.Run("should revoke the successor after rotation", func(t *testing.T) {
		fixture, first, successor := rotatedSessions(t)

		err := fixture.service.Logout(t.Context(), first.RefreshToken)

		must(t, err)
		fixture.wantEvent(t, info, logoutMessage, "", 0, first.RefreshToken, successor.RefreshToken)
		fixture.wantSuccessorRevoked(t)
	})
	t.Run("should reject the logged out successor", func(t *testing.T) {
		fixture, first, successor := rotatedSessions(t)
		must(t, fixture.service.Logout(t.Context(), first.RefreshToken))

		grant, err := fixture.service.Refresh(t.Context(), successor.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantSuccessorRevoked(t)
	})
	t.Run("should log the selected logout", func(t *testing.T) {
		fixture, original := twoSessions(t)

		err := fixture.service.Logout(t.Context(), original.RefreshToken)

		must(t, err)
		fixture.wantEvent(t, info, logoutMessage, "", 0, original.RefreshToken, digest(fixture.config.TokenHashKey, original.RefreshToken))
		fixture.wantSelectedLogout(t, fixture.now)
	})
	for _, name := range []string{"repeated", "unknown"} {
		t.Run("should ignore "+name+" logout", func(t *testing.T) {
			fixture, token, loggedOutAt := afterLogout(t)
			if name == "unknown" {
				token = rand.Text()
			}

			err := fixture.service.Logout(t.Context(), token)

			must(t, err)
			fixture.wantSilent(t)
			fixture.wantSelectedLogout(t, loggedOutAt)
		})
	}
}

func TestShouldRevokeOwnerSessions(t *testing.T) {
	fixture, prior, other, loggedOutAt := beforeRevokeAll(t)

	err := fixture.service.RevokeAll(t.Context(), fixture.userID)

	must(t, err)
	fixture.wantOwnerRevoked(t, loggedOutAt, other)
	fixture.wantAccessIsolation(t, prior, other)
}

func TestShouldCheckLiveCredentials(t *testing.T) {
	t.Run("should accept the live owner before invalidation", func(t *testing.T) {
		fixture := verifiedFixture(t)
		original := fixture.startSession(t, ordinary)

		userID, err := fixture.service.CheckAccessToken(t.Context(), original.AccessToken)

		wantOwner(t, userID, err, fixture.userID)
	})
	for _, tc := range []struct{ name, query, suffix string }{
		{"should reject a stale credential version", mocks.Bump, changed},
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
	t.Run("should cancel login", func(t *testing.T) {
		fixture, original, ctx := cancelledFixture(t)

		grant, err := fixture.service.Login(ctx, fixture.input)

		wantRefusal(t, grant, err, context.Canceled)
		fixture.wantUnchanged(t, original)
	})
	t.Run("should cancel refresh", func(t *testing.T) {
		fixture, original, ctx := cancelledFixture(t)

		grant, err := fixture.service.Refresh(ctx, original.RefreshToken)

		wantRefusal(t, grant, err, context.Canceled)
		fixture.wantUnchanged(t, original)
	})
	t.Run("should cancel the version read", func(t *testing.T) {
		fixture, original, ctx := cancelledFixture(t)

		userID, err := fixture.service.CheckAccessToken(ctx, original.AccessToken)

		if userID != 0 || !errors.Is(err, context.Canceled) {
			t.Errorf("version read: %d %v", userID, err)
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
