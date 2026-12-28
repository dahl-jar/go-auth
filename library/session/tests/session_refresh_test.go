package sessiontests

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

const replayDelay = 11 * time.Second

func TestShouldRespectIdleLimit(t *testing.T) {
	const idleLimit = 3 * day
	fixture := verifiedFixture(t)
	fixture.config.IdleLimit = idleLimit
	fixture.build(t)
	original := fixture.startSession(t, remember)
	fixture.clock.Advance(idleLimit)

	grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	if end := fixture.clock.Now(); !original.RefreshExpiresAt.Equal(end) {
		t.Errorf("idle deadline %v, want %v", original.RefreshExpiresAt, end)
	}
}

func TestShouldKeepFixedSessionEnd(t *testing.T) {
	fixture := verifiedFixture(t)
	end := fixture.clock.Now().Add(month)
	latest := fixture.startSession(t, remember)
	for range month/day - 1 {
		fixture.clock.Advance(day)
		latest = fixture.rotateSession(t, latest)
	}
	fixture.clock.Set(end)

	grant, err := fixture.service.Refresh(t.Context(), latest.RefreshToken)

	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	if !latest.RefreshExpiresAt.Equal(end) {
		t.Errorf("last deadline %v, want %v", latest.RefreshExpiresAt, end)
	}
}

func TestShouldRenewIdleLimit(t *testing.T) {
	fixture, original := beforeRotation(t)
	fixture.logs.Reset()
	ctx := postgresstoretest.Canceled(t.Context())

	rotated, err := fixture.service.Refresh(ctx, original.RefreshToken)

	testlogs.Must(t, err)
	fixture.wantClaims(t, rotated, fixture.user.CredentialVersion+1)
	fixture.wantRotation(t, original, rotated, fixture.clock.Now().Add(week), remember)
	fixture.wantEvent(t, "INFO", "rotated refresh token", "", fixture.userID, fixture.secrets(t, original, rotated)...)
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := verifiedFixture(t)
			sibling := fixture.startSession(t, remember)
			original := fixture.startSession(t, ordinary)
			token := tc.prepare(t, fixture, original.RefreshToken)
			fixture.logs.Reset()

			grant, err := fixture.service.Refresh(t.Context(), token)

			wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
			fixture.wantSibling(t, sibling, 2)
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
	t.Run("should preserve new login at expiry", func(t *testing.T) {
		fixture := verifiedFixture(t)
		original := fixture.startSession(t, remember)
		fixture.clock.Advance(day)
		fixture.rotateSession(t, original)
		fixture.clock.Advance(week)
		fresh := fixture.freshLogin(t)

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		fixture.wantLoginPreserved(t, original, fresh, grant, err)
		if fixture.wantRows(t, 4)[1].RevokedAt != nil {
			t.Error("expired successor was revoked")
		}
	})
	t.Run("should end only the owner's sessions on active replay", func(t *testing.T) {
		fixture, original, latest := rotationChain(t, 1)
		fixture.startSession(t, remember)
		other := fixture.other(t)
		replayedAt := fixture.clock.Advance(replayDelay)
		fixture.logs.Reset()
		ctx := postgresstoretest.Canceled(t.Context())

		grant, err := fixture.service.Refresh(ctx, original.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		fixture.wantEvent(t, "WARN", refreshWarning, "token replay", fixture.userID, fixture.secrets(t, original, latest, other)...)
		records := fixture.wantRows(t, 4)
		if !records[1].revokedAt(replayedAt) || !records[2].revokedAt(replayedAt) {
			t.Error("latest or sibling session survived replay")
		}
		fixture.wantAccessIsolation(t, latest, other)
		refreshed, err := fixture.service.Refresh(t.Context(), other.RefreshToken)
		wantOwner(t, refreshed.UserID, err, other.UserID)
	})
	t.Run("should revoke sessions for deleted owner", func(t *testing.T) {
		fixture := verifiedFixture(t)
		first := fixture.startSession(t, ordinary)
		fixture.rotateSession(t, first)
		fixture.startSession(t, remember)
		fixture.exec(t, mocks.SoftDelete, fixture.userID)
		fixture.clock.Advance(time.Minute)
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
	fixture.clock.Advance(time.Minute)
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

func TestShouldShareOneRotation(t *testing.T) {
	const timeout = 5 * time.Second
	fixture := repeatableReadFixture(t)
	original := fixture.startSession(t, ordinary)
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	barrier := testlocks.NewBarrier()
	defer barrier.Release()
	config := fixture.config
	config.Now = func() time.Time {
		if err := barrier.Pause(ctx); err != nil {
			t.Error(err)
		}
		return fixture.clock.Now()
	}
	service := testsetup.NewSessionService(t, config)
	var rotated, reused session.Grant

	first := testlocks.Start(t, ctx, func(ctx context.Context) error {
		var err error
		rotated, err = service.Refresh(ctx, original.RefreshToken)
		return err
	})
	barrier.WaitUntil(t, ctx, first.Result)
	second := testlocks.Start(t, ctx, func(ctx context.Context) error {
		var err error
		reused, err = fixture.service.Refresh(ctx, original.RefreshToken)
		return err
	})
	testlocks.WaitForBlocked(t, ctx, fixture.pool, testlocks.TransactionLockWait, second.Done)
	barrier.Release()
	firstError, secondError := <-first.Result, <-second.Result

	fixture.wantGrant(t, rotated, firstError)
	fixture.wantGrant(t, reused, secondError)
	if rotated.RefreshToken != reused.RefreshToken {
		t.Error("overlapping refreshes returned different tokens")
	}
	fixture.wantRotation(t, original, rotated, original.RefreshExpiresAt, ordinary)
}

func TestShouldReturnTheLatestRefreshToken(t *testing.T) {
	const window = 10 * time.Second
	t.Run("should recover the current grant before the cutoff", func(t *testing.T) {
		fixture, original, latest := twiceRotated(t, window-time.Nanosecond)

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		testlogs.Must(t, err)
		if grant.RefreshToken != latest.RefreshToken || !grant.RefreshExpiresAt.Equal(latest.RefreshExpiresAt) || !latest.RefreshExpiresAt.Equal(original.RefreshExpiresAt.Add(time.Second)) || !grant.Persistent {
			t.Error("did not preserve current session")
		}
		fixture.wantClaims(t, grant, fixture.user.CredentialVersion+1)
		fixture.requireLiveAccess(t, grant.AccessToken)
		fixture.wantRows(t, 3)
		fixture.wantEvent(t, "INFO", "reused refresh token", "", fixture.userID, fixture.secrets(t, original, latest, grant)...)
	})
	t.Run("should contain replay at the first cutoff", func(t *testing.T) {
		fixture, original, _ := twiceRotated(t, window)

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		if !fixture.wantRows(t, 3)[2].revokedAt(fixture.clock.Now()) {
			t.Error("current session survived replay")
		}
	})
}

func TestShouldRejectAnEndedSession(t *testing.T) {
	const revoked, expired, deleted = "token revoked", "token expired", "owner not found"
	for _, test := range []struct {
		name, reason string
	}{
		{"should refuse reuse after logout", revoked},
		{"should refuse reuse at expiry", expired},
		{"should refuse reuse for a deleted owner", deleted},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := verifiedFixture(t)
			sibling := fixture.startSession(t, remember)
			original := fixture.startSession(t, ordinary)
			fixture.clock.Advance(day - time.Second)
			latest := fixture.rotateSession(t, original)
			ownerID := fixture.userID
			switch test.reason {
			case revoked:
				testlogs.Must(t, fixture.service.Logout(t.Context(), latest.RefreshToken))
			case expired:
				fixture.clock.Set(latest.RefreshExpiresAt)
			case deleted:
				fixture.exec(t, mocks.SoftDelete, fixture.userID)
				ownerID = 0
			}
			fixture.logs.Reset()

			grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

			wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
			fixture.wantSibling(t, sibling, 3)
			fixture.wantEvent(t, "WARN", refreshWarning, test.reason, ownerID, fixture.secrets(t, sibling, original, latest)...)
		})
	}
}

func TestShouldContainReplayAfterAnUpgrade(t *testing.T) {
	t.Run("should revoke active random successor", func(t *testing.T) {
		fixture := verifiedFixture(t)
		original := fixture.startSession(t, ordinary)
		successor := fixture.startSession(t, ordinary)
		fixture.linkSessions(t)
		fixture.logs.Reset()

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
		if !fixture.wantRows(t, 2)[1].revokedAt(fixture.clock.Now()) {
			t.Error("random successor survived replay")
		}
		fixture.wantEvent(t, "WARN", refreshWarning, "token replay", fixture.userID, fixture.secrets(t, original, successor)...)
	})
	t.Run("should preserve new login when random successor ended", func(t *testing.T) {
		fixture := verifiedFixture(t)
		original := fixture.startSession(t, ordinary)
		successor := fixture.startSession(t, ordinary)
		fixture.linkSessions(t)
		testlogs.Must(t, fixture.service.Logout(t.Context(), successor.RefreshToken))
		fresh := fixture.freshLogin(t)

		grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

		fixture.wantLoginPreserved(t, original, fresh, grant, err)
	})
}

func TestShouldLimitReuseSteps(t *testing.T) {
	const limit = 10
	for _, test := range []struct {
		name      string
		rotations int
		want      func(*sessionFixture, *testing.T, session.Grant, session.Grant, error)
	}{
		{"should return the latest token after ten rotations", limit, (*sessionFixture).wantLatestToken},
		{"should refuse reuse after eleven rotations", limit + 1, (*sessionFixture).wantRotationLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, original, latest := rotationChain(t, test.rotations)

			grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

			test.want(fixture, t, latest, grant, err)
			fixture.wantActiveToken(t, latest, test.rotations)
		})
	}
}

func TestShouldReportFailedActivityCheck(t *testing.T) {
	fixture, original, latest := rotationChain(t, 1)
	fixture.clock.Advance(replayDelay)
	store := fixture.wrapStore(t)
	store.activityError = errors.New("activity check failed")

	grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

	wantRefusal(t, grant, err, store.activityError)
	if errors.Is(err, session.ErrInvalidRefreshToken) {
		t.Error("activity failure reported as invalid refresh")
	}
	fixture.wantSilent(t)
	fixture.wantActiveToken(t, latest, 1)
}

func TestShouldLimitRefreshTime(t *testing.T) {
	const limit = 5 * time.Second
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	store := fixture.wrapStore(t)
	before := time.Now()

	grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)

	after := time.Now()
	fixture.wantGrant(t, grant, err)
	deadline, _ := store.received.Deadline()
	if deadline.Before(before.Add(limit)) || deadline.After(after.Add(limit)) {
		t.Errorf("refresh deadline %v, want between %v and %v", deadline, before.Add(limit), after.Add(limit))
	}
}

func TestShouldKeepCallerValues(t *testing.T) {
	type requestKey struct{}
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	store := fixture.wrapStore(t)
	ctx := context.WithValue(t.Context(), requestKey{}, "request")

	grant, err := fixture.service.Refresh(ctx, original.RefreshToken)

	fixture.wantGrant(t, grant, err)
	if store.received.Value(requestKey{}) != "request" {
		t.Error("refresh lost the caller's context values")
	}
}
