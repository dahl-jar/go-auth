package sessiontests

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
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
	config, cases := sessionLogCases()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := tc.newLogger(&logs)

			logger.InfoContext(t.Context(), tc.event.message, slog.Any(tc.event.key, tc.record))

			testlogs.WantNoSecrets(t, logs.Bytes(), nil, userMarker, tokenMarker, loginPassword, grantAccessToken, grantRefreshToken, fmt.Sprintf("%d", config.TokenHashKey))
			testlogs.WantNoKeySecrets(t, logs.Bytes(), nil, config.TokenHashKey)
			tc.want(t, &logs, tc.event)
		})
	}
}
