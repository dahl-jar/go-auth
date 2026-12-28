package sessiontests

import (
	"bytes"
	"log/slog"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/session"
)

func TestShouldLogSessionEvents(t *testing.T) {
	t.Run("should stay silent for an unknown owner", func(t *testing.T) {
		fixture := verifiedFixture(t)

		err := fixture.service.RevokeAll(t.Context(), fixture.userID+1)

		testlogs.Must(t, err)
		fixture.wantSilent(t)
	})
}

func TestShouldRedactSessionRecords(t *testing.T) {
	t.Parallel()
	for _, tc := range sessionLogCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := tc.newLogger(&logs)

			logger.InfoContext(t.Context(), tc.event.message, slog.Any(tc.event.key, tc.record))

			tc.want(t, &logs, tc.event)
		})
	}
}

func TestShouldRedactNestedSessions(t *testing.T) {
	t.Parallel()
	newRefreshToken := session.NewRefreshToken{TokenHash: "TokenHash-marker"}
	loginInput := session.LoginInput{Identifier: "Identifier-marker", Password: "Password-marker"}
	grant := session.Grant{AccessToken: "AccessToken-marker", RefreshToken: "RefreshToken-marker"}
	hashKey := []byte("session-hash-marker")
	config := session.Config{TokenHashKey: hashKey}

	cases := []testlogs.NestedRecord{
		{Name: "should redact nested NewRefreshToken", Record: newRefreshToken, Markers: []string{newRefreshToken.TokenHash}},
		{Name: "should redact nested LoginInput", Record: loginInput, Markers: []string{loginInput.Identifier, loginInput.Password}},
		{Name: "should redact nested Grant", Record: grant, Markers: []string{grant.AccessToken, grant.RefreshToken}},
		{Name: "should redact nested Config", Record: config, Keys: [][]byte{hashKey}},
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			logs := testlogs.LogNested(t, tc.Record)

			testlogs.WantNestedRedacted(t, logs, tc.Markers, tc.Keys...)
		})
	}
}
