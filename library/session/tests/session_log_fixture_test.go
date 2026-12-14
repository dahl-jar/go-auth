package sessiontests

import (
	"testing"

	"github.com/dahl-jar/go-auth/library/session"
)

func (fixture *sessionFixture) secrets(grants ...session.Grant) []string {
	secrets := []string{fixture.user.Username, fixture.input.Password}
	for _, grant := range grants {
		secrets = append(secrets, grant.AccessToken, grant.RefreshToken, digest(fixture.config.TokenHashKey, grant.RefreshToken))
	}
	return secrets
}

func beforeReplay(t *testing.T) (*sessionFixture, session.Grant, session.Grant) {
	t.Helper()
	fixture := verifiedFixture(t)
	original := fixture.startSession(t, ordinary)
	successor := fixture.rotateSession(t, original)
	fixture.logs.Reset()
	return fixture, original, successor
}

func afterReplay(t *testing.T) (*sessionFixture, session.Grant, []string) {
	t.Helper()
	fixture, original, successor := beforeReplay(t)
	grant, err := fixture.service.Refresh(t.Context(), original.RefreshToken)
	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	fixture.logs.Reset()
	return fixture, successor, fixture.secrets(original, successor)
}

func beforeBulkRevocation(t *testing.T) (*sessionFixture, []string) {
	t.Helper()
	fixture, successor, secrets := afterReplay(t)
	grant, err := fixture.service.Refresh(t.Context(), successor.RefreshToken)
	wantRefusal(t, grant, err, session.ErrInvalidRefreshToken)
	fixture.logs.Reset()
	return fixture, secrets
}

func afterExpiry(t *testing.T) (*sessionFixture, session.Grant, []string) {
	t.Helper()
	fixture, secrets := beforeBulkRevocation(t)
	must(t, fixture.service.RevokeAll(t.Context(), fixture.userID))
	fresh := fixture.startSession(t, ordinary)
	fixture.logs.Reset()
	fixture.now = fresh.RefreshExpiresAt
	return fixture, fresh, append(secrets, fresh.RefreshToken, digest(fixture.config.TokenHashKey, fresh.RefreshToken))
}
