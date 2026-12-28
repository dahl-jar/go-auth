package sessiontests

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func beforeRotation(t *testing.T) (*sessionFixture, session.Grant) {
	t.Helper()
	const offset = time.Microsecond - time.Nanosecond
	fixture := verifiedFixture(t)
	fixture.clock.Advance(offset)
	original := fixture.startSession(t, remember)
	fixture.clock.Set(original.RefreshExpiresAt.Add(-time.Microsecond))
	fixture.exec(t, mocks.Bump, fixture.userID)
	return fixture, original
}

func (fixture *sessionFixture) wantRotation(t *testing.T, original, rotated session.Grant, expires time.Time, persistent bool) {
	t.Helper()
	records := fixture.wantRows(t, 2)
	prior, successor := records[0], records[1]
	if !original.RefreshExpiresAt.Equal(prior.ExpiresAt) || !rotated.RefreshExpiresAt.Equal(successor.ExpiresAt) {
		t.Errorf("deadline differences: login %v, refresh %v", original.RefreshExpiresAt.Sub(prior.ExpiresAt), rotated.RefreshExpiresAt.Sub(successor.ExpiresAt))
	}
	now := fixture.clock.Now()
	if !prior.revokedAt(now) || !prior.pointsTo(successor) || !successor.active() || prior.TokenHash == successor.TokenHash || !successor.matches(t, rotated, now, expires, persistent, fixture.config.TokenHashKey) {
		t.Error("rotation lost deadline or link")
	}
}

func (fixture *sessionFixture) wantSibling(t *testing.T, sibling session.Grant, count int) {
	t.Helper()
	record := fixture.wantRows(t, count)[0]
	if !record.active() || record.TokenHash != testrows.TokenDigest(t, fixture.config.TokenHashKey, sibling.RefreshToken) {
		t.Error("changed sibling")
	}
}

func (fixture *sessionFixture) wantDeletedOwnerRevoked(t *testing.T) {
	t.Helper()
	var version, active int
	testlogs.Must(t, fixture.pool.QueryRow(t.Context(), mocks.State, fixture.userID).Scan(&version, &active))
	if active != 0 || version != fixture.user.CredentialVersion+1 {
		t.Errorf("active = %d, version = %d, want 0, %d", active, version, fixture.user.CredentialVersion+1)
	}
}

func repeatableReadFixture(t *testing.T) *sessionFixture {
	t.Helper()
	fixture := verifiedFixture(t)
	config := fixture.pool.Config()
	config.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	testlogs.Must(t, err)
	t.Cleanup(pool.Close)
	fixture.pool = pool
	fixture.config.Store = postgresstore.New(pool)
	fixture.build(t)
	return fixture
}

func twiceRotated(t *testing.T, elapsed time.Duration) (*sessionFixture, session.Grant, session.Grant) {
	t.Helper()
	const offset = time.Microsecond - time.Nanosecond
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, remember)
	start := fixture.clock.Now()
	fixture.clock.Advance(offset)
	intermediate := fixture.rotateSession(t, original)
	fixture.clock.Set(start.Add(time.Second))
	latest := fixture.rotateSession(t, intermediate)
	fixture.exec(t, mocks.Bump, fixture.userID)
	fixture.clock.Set(start.Add(elapsed))
	fixture.logs.Reset()
	return fixture, original, latest
}

func (fixture *sessionFixture) linkSessions(t *testing.T) {
	t.Helper()
	records := fixture.wantRows(t, 2)
	fixture.exec(t, mocks.LinkSessions, records[0].ID, records[1].ID, fixture.clock.Now())
}

func rotationChain(t *testing.T, rotations int) (*sessionFixture, session.Grant, session.Grant) {
	t.Helper()
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	latest := original
	for range rotations {
		latest = fixture.rotateSession(t, latest)
	}
	fixture.logs.Reset()
	return fixture, original, latest
}

func (fixture *sessionFixture) wantLatestToken(t *testing.T, latest, grant session.Grant, err error) {
	t.Helper()
	fixture.wantGrant(t, grant, err)
	if grant.RefreshToken != latest.RefreshToken {
		t.Error("did not return latest refresh token")
	}
}

func (fixture *sessionFixture) wantRotationLimit(t *testing.T, latest, grant session.Grant, err error) {
	t.Helper()
	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	fixture.wantEvent(t, "WARN", refreshWarning, "too many rotations", fixture.userID, fixture.secrets(t, latest)...)
}

func (fixture *sessionFixture) wantActiveToken(t *testing.T, latest session.Grant, rotations int) {
	t.Helper()
	record := fixture.wantRows(t, rotations+1)[rotations]
	if !record.active() || record.TokenHash != testrows.TokenDigest(t, fixture.config.TokenHashKey, latest.RefreshToken) {
		t.Error("changed latest session")
	}
}

func (fixture *sessionFixture) freshLogin(t *testing.T) session.Grant {
	t.Helper()
	fresh := fixture.startSession(t, ordinary)
	fixture.logs.Reset()
	return fresh
}

func (fixture *sessionFixture) wantLoginPreserved(t *testing.T, original, fresh, grant session.Grant, err error) {
	t.Helper()
	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	fixture.wantEvent(t, "WARN", refreshWarning, "session ended", fixture.userID, fixture.secrets(t, original, fresh)...)
	fixture.requireLiveAccess(t, fresh.AccessToken)
	refreshed, err := fixture.service.Refresh(t.Context(), fresh.RefreshToken)
	fixture.wantGrant(t, refreshed, err)
}

type refreshStore struct {
	session.Store
	activityError error
	received      context.Context
}

func (store *refreshStore) InTransaction(ctx context.Context, work func(session.Tx) error) error {
	store.received = ctx
	return store.Store.InTransaction(ctx, func(transaction session.Tx) error {
		if store.activityError != nil {
			transaction = failedActivityCheck{Tx: transaction, failure: store.activityError}
		}
		return work(transaction)
	})
}

type failedActivityCheck struct {
	session.Tx
	failure error
}

func (transaction failedActivityCheck) IsSessionActive(context.Context, int64, string, time.Time) (bool, error) {
	return false, transaction.failure
}

func (fixture *sessionFixture) wrapStore(t *testing.T) *refreshStore {
	t.Helper()
	store := &refreshStore{Store: fixture.config.Store}
	fixture.config.Store = store
	fixture.build(t)
	return store
}
