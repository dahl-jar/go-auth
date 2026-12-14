package sessiontests

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func wantOpaqueTokens(t *testing.T, first, second string) {
	t.Helper()
	const encodedLength = 43
	const decodedLength = 32
	if first == second {
		t.Error("repeated refresh token")
	}
	for _, token := range []string{first, second} {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
		must(t, err)
		if len(decoded) != decodedLength || len(token) != encodedLength {
			t.Error("wrong refresh token length")
		}
	}
}

func beforeRotation(t *testing.T, persistent bool) (*sessionFixture, session.Grant) {
	t.Helper()
	const offset = time.Microsecond - time.Nanosecond
	fixture := verifiedFixture(t)
	fixture.now = fixture.now.Add(offset)
	original := fixture.startSession(t, persistent)
	fixture.now = fixture.now.Add(time.Minute - offset)
	fixture.exec(t, mocks.Bump, fixture.userID)
	return fixture, original
}

func (fixture *sessionFixture) wantRotation(t *testing.T, original, rotated session.Grant, persistent bool) {
	t.Helper()
	records := fixture.wantRows(t, 2)
	prior, successor := records[0], records[1]
	if !original.RefreshExpiresAt.Equal(prior.expires) || !rotated.RefreshExpiresAt.Equal(successor.expires) {
		t.Errorf("deadline differences: login %v, refresh %v", original.RefreshExpiresAt.Sub(prior.expires), rotated.RefreshExpiresAt.Sub(successor.expires))
	}
	if !prior.revokedAt(fixture.now) || !prior.pointsTo(successor) || !successor.active() || prior.hash == successor.hash || !successor.matches(rotated, fixture.now, original.RefreshExpiresAt, persistent, fixture.config.TokenHashKey) {
		t.Error("rotation lost deadline or link")
	}
}

func (fixture *sessionFixture) wantSibling(t *testing.T, sibling session.Grant) {
	t.Helper()
	record := fixture.wantRows(t, 2)[0]
	if !record.active() || record.hash != digest(fixture.config.TokenHashKey, sibling.RefreshToken) {
		t.Error("changed sibling")
	}
}

func (fixture *sessionFixture) wantDeletedOwnerRevoked(t *testing.T) {
	t.Helper()
	var version, active int
	must(t, fixture.pool.QueryRow(t.Context(), mocks.State, fixture.userID).Scan(&version, &active))
	if active != 0 || version != fixture.user.CredentialVersion+1 {
		t.Errorf("active = %d, version = %d, want 0, %d", active, version, fixture.user.CredentialVersion+1)
	}
}

func replayFixture(t *testing.T) (*sessionFixture, session.Grant, session.Grant, time.Time) {
	t.Helper()
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	fixture.startSession(t, remember)
	other := fixture.other(t)
	fixture.now = fixture.now.Add(time.Minute)
	rotatedAt := fixture.now
	fixture.rotateSession(t, original)
	fixture.now = original.RefreshExpiresAt.Add(time.Second)
	return fixture, original, other, rotatedAt
}

func (fixture *sessionFixture) wantContainedReplay(t *testing.T, rotatedAt, replayedAt time.Time, other session.Grant) {
	t.Helper()
	records := fixture.wantRows(t, 4)
	if !records[0].revokedAt(rotatedAt) || !records[0].pointsTo(records[3]) || !records[1].revokedAt(replayedAt) || !records[3].revokedAt(replayedAt) || !records[2].active() || records[2].owner != other.UserID {
		t.Error("replay containment crossed owner or missed session")
	}
}

type rotationResult struct {
	grant session.Grant
	err   error
}

func (fixture *sessionFixture) wantConcurrentRotation(t *testing.T, first, second rotationResult) {
	t.Helper()
	success, replay := first, second
	if success.err != nil {
		success, replay = replay, success
	}
	must(t, success.err)
	wantRefusal(t, replay.grant, replay.err, session.ErrInvalidRefreshToken)
	records := fixture.wantRows(t, 2)
	if success.grant.UserID != fixture.userID || !records[0].pointsTo(records[1]) || !records[0].revokedAt(fixture.now) || !records[1].revokedAt(fixture.now) || records[1].hash != digest(fixture.config.TokenHashKey, success.grant.RefreshToken) {
		t.Error("expected one revoked successor")
	}
}
