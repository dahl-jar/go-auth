package sessiontests

import (
	"testing"

	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/session"
)

func (fixture *sessionFixture) secrets(t *testing.T, grants ...session.Grant) []string {
	t.Helper()
	secrets := []string{fixture.user.Username, fixture.input.Password}
	for _, grant := range grants {
		secrets = append(secrets, grant.AccessToken, grant.RefreshToken, testrows.TokenDigest(t, fixture.config.TokenHashKey, grant.RefreshToken))
	}
	return secrets
}
