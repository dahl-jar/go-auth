package sessiontests

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func TestShouldPreserveRefreshDeadline(t *testing.T) {
	for name, persistent := range map[string]bool{"ordinary": ordinary, "remembered": remember} {
		t.Run("should preserve "+name+" deadline", func(t *testing.T) {
			fixture, original := beforeRotation(t, persistent)

			rotated, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

			must(t, err)
			fixture.wantClaims(t, rotated, fixture.user.CredentialVersion+1)
			fixture.wantRotation(t, original, rotated, persistent)
		})
	}
}

func TestShouldRejectInactiveRefreshTokens(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, *sessionFixture, string) string
	}{
		{"should reject an unknown token", func(_ *testing.T, _ *sessionFixture, _ string) string { return rand.Text() }},
		{"should reject a deleted owner", func(t *testing.T, fixture *sessionFixture, token string) string {
			t.Helper()
			fixture.exec(t, mocks.SoftDelete, fixture.userID)
			return token
		}},
		{"should reject a token after logout", func(t *testing.T, fixture *sessionFixture, token string) string {
			t.Helper()
			must(t, fixture.service.Logout(t.Context(), token))
			return token
		}},
		{"should reject a token at expiry", func(_ *testing.T, fixture *sessionFixture, token string) string {
			fixture.now = fixture.now.Add(day)
			return token
		}},
		{"should reject an expired token", func(_ *testing.T, fixture *sessionFixture, token string) string {
			fixture.now = fixture.now.Add(day + time.Second)
			return token
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := verifiedFixture(t)
			sibling := fixture.startSession(t, remember)
			original := fixture.startSession(t, ordinary)
			token := tc.prepare(t, fixture, original.RefreshToken)

			grant, err := fixture.service.Refresh(t.Context(), token)

			wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
			fixture.wantSibling(t, sibling)
		})
	}
}

func TestShouldRejectEmptyRefreshWithoutStorage(t *testing.T) {
	fixture := newFixture(t)
	fixture.pool.Close()

	grant, err := fixture.service.Refresh(t.Context(), "")

	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	fixture.wantEvent(t, warn, refreshWarning, "empty token", 0)
}

func TestShouldIgnoreEmptyLogoutWithoutStorage(t *testing.T) {
	fixture := newFixture(t)
	fixture.pool.Close()

	err := fixture.service.Logout(t.Context(), "")

	must(t, err)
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
		fixture.wantEvent(t, warn, refreshWarning, "token replay", fixture.userID)
	})
	t.Run("should contain replay after expiry", func(t *testing.T) {
		fixture, original, other, rotatedAt := replayFixture(t)
		replayedAt := fixture.now

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)
		fixture.now = rotatedAt

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantContainedReplay(t, rotatedAt, replayedAt, other)
		fixture.wantAccessIsolation(t, original, other)
	})
}

func TestShouldExposeFailedReplayRevocation(t *testing.T) {
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	fixture.startSession(t, remember)
	fixture.rotateSession(t, original)
	fixture.exec(t, mocks.RequireActive)
	fixture.logs.Reset()

	grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	wantViolation(t, grant, err, "no_revoke")
	fixture.wantEvent(t, warn, refreshWarning, "token replay", fixture.userID)
	records := fixture.wantRows(t, 3)
	if !records[1].active() || !records[2].active() {
		t.Error("failed revocation persisted")
	}
}

func TestShouldAllowOneConcurrentRotation(t *testing.T) {
	const timeout = 10 * time.Second
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	start := make(chan struct{})
	results := make(chan rotationResult, workers)
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()

	for range workers {
		go func() {
			<-start
			grant, err := fixture.service.Refresh(ctx, original.RefreshToken)
			results <- rotationResult{grant, err}
		}()
	}
	close(start)

	fixture.wantConcurrentRotation(t, <-results, <-results)
}
