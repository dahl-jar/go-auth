package sessiontests

import (
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func beforeRotation(t *testing.T, persistent bool) (*sessionFixture, session.Grant) {
	t.Helper()
	const offset = time.Microsecond - time.Nanosecond
	fixture := verifiedFixture(t)
	fixture.clock.Advance(offset)
	original := fixture.startSession(t, persistent)
	fixture.clock.Advance(time.Minute - offset)
	fixture.exec(t, mocks.Bump, fixture.userID)
	return fixture, original
}

func (fixture *sessionFixture) wantRotation(t *testing.T, original, rotated session.Grant, persistent bool) {
	t.Helper()
	records := fixture.wantRows(t, 2)
	prior, successor := records[0], records[1]
	if !original.RefreshExpiresAt.Equal(prior.ExpiresAt) || !rotated.RefreshExpiresAt.Equal(successor.ExpiresAt) {
		t.Errorf("deadline differences: login %v, refresh %v", original.RefreshExpiresAt.Sub(prior.ExpiresAt), rotated.RefreshExpiresAt.Sub(successor.ExpiresAt))
	}
	now := fixture.clock.Now()
	if !prior.revokedAt(now) || !prior.pointsTo(successor) || !successor.active() || prior.TokenHash == successor.TokenHash || !successor.matches(t, rotated, now, original.RefreshExpiresAt, persistent, fixture.config.TokenHashKey) {
		t.Error("rotation lost deadline or link")
	}
}

func (fixture *sessionFixture) wantSibling(t *testing.T, sibling session.Grant) {
	t.Helper()
	record := fixture.wantRows(t, 2)[0]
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
