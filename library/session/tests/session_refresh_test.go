package sessiontests

import (
	"crypto/rand"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func TestShouldPreserveRefreshDeadline(t *testing.T) {
	for name, persistent := range map[string]bool{"ordinary": ordinary, "remembered": remember} {
		t.Run("should preserve "+name+" deadline", func(t *testing.T) {
			fixture, original := beforeRotation(t, persistent)
			fixture.logs.Reset()

			rotated, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

			testlogs.Must(t, err)
			fixture.wantClaims(t, rotated, fixture.user.CredentialVersion+1)
			fixture.wantRotation(t, original, rotated, persistent)
			fixture.wantEvent(t, "INFO", "rotated refresh token", "", fixture.userID, fixture.secrets(t, original, rotated)...)
		})
	}
}

func TestShouldRejectInactiveRefreshTokens(t *testing.T) {
	for _, tc := range []struct {
		name        string
		prepare     func(*testing.T, *sessionFixture, string) string
		reason      string
		loggedOwner bool
	}{
		{"should reject an unknown token", func(_ *testing.T, _ *sessionFixture, _ string) string { return rand.Text() }, "", false},
		{"should reject a deleted owner", func(t *testing.T, fixture *sessionFixture, token string) string {
			t.Helper()
			fixture.exec(t, mocks.SoftDelete, fixture.userID)
			return token
		}, "owner not found", false},
		{"should reject a token after logout", func(t *testing.T, fixture *sessionFixture, token string) string {
			t.Helper()
			testlogs.Must(t, fixture.service.Logout(t.Context(), token))
			return token
		}, "token revoked", true},
		{"should reject a token at expiry", func(_ *testing.T, fixture *sessionFixture, token string) string {
			fixture.clock.Advance(day)
			return token
		}, "token expired", true},
		{"should reject an expired token", func(_ *testing.T, fixture *sessionFixture, token string) string {
			fixture.clock.Advance(day + time.Second)
			return token
		}, "token expired", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := verifiedFixture(t)
			sibling := fixture.startSession(t, remember)
			original := fixture.startSession(t, ordinary)
			token := tc.prepare(t, fixture, original.RefreshToken)
			fixture.logs.Reset()

			grant, err := fixture.service.Refresh(t.Context(), token)

			wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
			fixture.wantSibling(t, sibling)
			if tc.reason != "" {
				var ownerID int64
				if tc.loggedOwner {
					ownerID = fixture.userID
				}
				fixture.wantEvent(t, "WARN", refreshWarning, tc.reason, ownerID, fixture.secrets(t, sibling, original)...)
			}
		})
	}
}

func TestShouldRejectEmptyRefreshWithoutStorage(t *testing.T) {
	fixture := newFixture(t)
	fixture.pool.Close()

	grant, err := fixture.service.Refresh(t.Context(), "")

	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	fixture.wantEvent(t, "WARN", refreshWarning, "empty token", 0)
}

func TestShouldIgnoreEmptyLogoutWithoutStorage(t *testing.T) {
	fixture := newFixture(t)
	fixture.pool.Close()

	err := fixture.service.Logout(t.Context(), "")

	testlogs.Must(t, err)
	fixture.wantSilent(t)
}

func TestShouldRollbackFailedRotation(t *testing.T) {
	for _, tc := range []constraint{insertFailure, {"should roll back on link failure", "no_link", mocks.RequireUnlinked}, commitFailure} {
		t.Run(tc.title, func(t *testing.T) {
			fixture := verifiedFixture(t)
			original := fixture.startSession(t, ordinary)
			fixture.exec(t, tc.query)
			fixture.logs.Reset()

			grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

			wantViolation(t, grant, err, tc.name)
			fixture.wantSilent(t)
			fixture.wantOriginalSession(t, original)
		})
	}
}

func TestShouldContainRefreshReplay(t *testing.T) {
	t.Run("should contain replay after expiry", func(t *testing.T) {
		fixture := verifiedFixture(t)
		original := fixture.startSession(t, ordinary)
		fixture.startSession(t, remember)
		other := fixture.other(t)
		rotatedAt := fixture.clock.Advance(time.Minute)
		fixture.rotateSession(t, original)
		replayedAt := original.RefreshExpiresAt.Add(time.Second)
		fixture.clock.Set(replayedAt)

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		records := fixture.wantRows(t, 4)
		if !records[0].revokedAt(rotatedAt) || !records[0].pointsTo(records[3]) || !records[1].revokedAt(replayedAt) || !records[3].revokedAt(replayedAt) || !records[2].active() || records[2].UserID != other.UserID {
			t.Error("replay containment crossed owner or missed session")
		}
		fixture.clock.Set(rotatedAt)
		fixture.wantAccessIsolation(t, original, other)
	})
	t.Run("should revoke sessions for deleted owner", func(t *testing.T) {
		fixture := verifiedFixture(t)
		first := fixture.startSession(t, ordinary)
		fixture.rotateSession(t, first)
		fixture.startSession(t, remember)
		fixture.exec(t, mocks.SoftDelete, fixture.userID)
		fixture.logs.Reset()

		grant, err := fixture.service.Refresh(t.Context(), first.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantDeletedOwnerRevoked(t)
		fixture.wantEvent(t, "WARN", refreshWarning, "token replay", fixture.userID, fixture.secrets(t, first)...)
	})
}

func TestShouldExposeFailedReplayRevocation(t *testing.T) {
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	fixture.startSession(t, remember)
	fixture.rotateSession(t, original)
	fixture.exec(t, testlocks.BlockRefreshRevocation)
	fixture.logs.Reset()

	grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	wantViolation(t, grant, err, testlocks.NoRevokeConstraint)
	fixture.wantEvent(t, "WARN", refreshWarning, "token replay", fixture.userID)
	records := fixture.wantRows(t, 3)
	if !records[1].active() || !records[2].active() {
		t.Error("failed revocation persisted")
	}
}
