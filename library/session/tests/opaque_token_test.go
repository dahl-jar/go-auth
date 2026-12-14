package sessiontests

import (
	"slices"
	"testing"
)

func TestShouldIssueOpaqueRefreshTokens(t *testing.T) {
	fixture := verifiedFixture(t)
	first := fixture.startSession(t, ordinary)

	second, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantGrant(t, second, err)
	wantOpaqueTokens(t, first.RefreshToken, second.RefreshToken)
}

func TestShouldStoreOnlyRefreshDigests(t *testing.T) {
	fixture := verifiedFixture(t)
	originalKey := slices.Clone(fixture.config.TokenHashKey)
	clear(fixture.config.TokenHashKey)
	first := fixture.startSession(t, ordinary)

	second, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantGrant(t, second, err)
	records := fixture.wantRows(t, 2)
	if first.RefreshToken == second.RefreshToken || records[0].hash != digest(originalKey, first.RefreshToken) || records[1].hash != digest(originalKey, second.RefreshToken) {
		t.Error("incorrect stored digests")
	}
}
