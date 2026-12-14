package sessiontests

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/session"
)

func wantInvalidAccess(t *testing.T, userID int64, err error, expected string) {
	t.Helper()
	if userID != 0 || !errors.Is(err, accesstoken.ErrInvalid) || err.Error() != expected {
		t.Errorf("invalid access: %d %v, want %s", userID, err, expected)
	}
}

func wantOwner(t *testing.T, userID int64, err error, expected int64) {
	t.Helper()
	must(t, err)
	if userID != expected {
		t.Errorf("user = %d, want %d", userID, expected)
	}
}

func (fixture *sessionFixture) requireLiveAccess(t *testing.T, token string) {
	t.Helper()
	userID, err := fixture.service.CheckAccessToken(t.Context(), token)
	wantOwner(t, userID, err, fixture.userID)
}

func (fixture *sessionFixture) wantAccessIsolation(t *testing.T, owner, other session.Grant) {
	t.Helper()
	userID, err := fixture.service.CheckAccessToken(t.Context(), owner.AccessToken)
	wantInvalidAccess(t, userID, err, accesstoken.ErrInvalid.Error()+changed)
	otherID, err := fixture.service.CheckAccessToken(t.Context(), other.AccessToken)
	wantOwner(t, otherID, err, other.UserID)
}

func twoSessions(t *testing.T) (*sessionFixture, session.Grant) {
	t.Helper()
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	fixture.startSession(t, ordinary)
	fixture.logs.Reset()
	return fixture, original
}

func (fixture *sessionFixture) wantSelectedLogout(t *testing.T, loggedOutAt time.Time) {
	t.Helper()
	records := fixture.wantRows(t, 2)
	if !records[0].revokedAt(loggedOutAt) || !records[1].active() {
		t.Error("logout changed wrong row or time")
	}
}

func rotatedSessions(t *testing.T) (*sessionFixture, session.Grant, session.Grant) {
	t.Helper()
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	successor := fixture.rotateSession(t, original)
	fixture.startSession(t, remember)
	fixture.logs.Reset()
	return fixture, original, successor
}

func (fixture *sessionFixture) wantSuccessorRevoked(t *testing.T) {
	t.Helper()
	records := fixture.wantRows(t, 3)
	if !records[1].revokedAt(fixture.now) || !records[2].active() {
		t.Error("logout missed successor or revoked another session")
	}
}

func beforeRevokeAll(t *testing.T) (*sessionFixture, session.Grant, session.Grant, time.Time) {
	t.Helper()
	fixture, prior := twoSessions(t)
	fixture.startSession(t, remember)
	other := fixture.other(t)
	loggedOutAt := fixture.now
	must(t, fixture.service.Logout(t.Context(), prior.RefreshToken))
	fixture.now = fixture.now.Add(time.Minute)
	return fixture, prior, other, loggedOutAt
}

func (fixture *sessionFixture) wantOwnerRevoked(t *testing.T, loggedOutAt time.Time, other session.Grant) {
	t.Helper()
	records := fixture.wantRows(t, 4)
	if !records[0].revokedAt(loggedOutAt) || !records[1].revokedAt(fixture.now) || !records[2].revokedAt(fixture.now) || !records[3].active() || records[3].owner != other.UserID {
		t.Error("incorrect bulk revocation")
	}
}

func cancelledFixture(t *testing.T) (*sessionFixture, session.Grant, context.Context) {
	t.Helper()
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return fixture, original, ctx
}

func (fixture *sessionFixture) wantUnchanged(t *testing.T, original session.Grant) {
	t.Helper()
	fixture.wantOriginalSession(t, original)
	fixture.wantOriginalHash(t)
}

func wantCancelled(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, context.Canceled) {
		t.Errorf("revocation: %v", err)
	}
}

func wantUndefinedColumn(t *testing.T, grant session.Grant, err error) {
	t.Helper()
	const undefinedColumn = "42703"
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || postgresError.Code != undefinedColumn || grant != (session.Grant{}) {
		t.Errorf("user lookup error = %v, want undefined column and no grant", err)
	}
}

func afterLogout(t *testing.T) (*sessionFixture, string, time.Time) {
	t.Helper()
	fixture, original := twoSessions(t)
	must(t, fixture.service.Logout(t.Context(), original.RefreshToken))
	fixture.logs.Reset()
	loggedOutAt := fixture.now
	fixture.now = fixture.now.Add(time.Minute)
	return fixture, original.RefreshToken, loggedOutAt
}

func (fixture *sessionFixture) invalidateAccess(t *testing.T, token, query, suffix string) (string, string) {
	t.Helper()
	if query == "" {
		malformed := rand.Text()
		_, parseError := fixture.config.AccessTokens.Parse(malformed)
		return malformed, parseError.Error()
	}
	fixture.exec(t, query, fixture.userID)
	return token, accesstoken.ErrInvalid.Error() + suffix
}
