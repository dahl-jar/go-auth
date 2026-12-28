package resettests

import (
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials/reset"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldRedactNestedResets(t *testing.T) {
	t.Parallel()
	input := reset.Input{Token: "Token-marker", NewPassword: "NewPassword-marker"}
	hashKey := []byte("reset-hash-marker")
	sealKey := []byte("reset-seal-marker")
	config := reset.Config{TokenHashKey: hashKey, TokenSealKeys: [][]byte{sealKey}}

	cases := []testlogs.NestedRecord{
		{Name: "should redact nested Input", Record: input, Markers: []string{input.Token, input.NewPassword}},
		{Name: "should redact nested Config", Record: config, Keys: [][]byte{hashKey, sealKey}},
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			logs := testlogs.LogNested(t, tc.Record)

			testlogs.WantNestedRedacted(t, logs, tc.Markers, tc.Keys...)
		})
	}
}
