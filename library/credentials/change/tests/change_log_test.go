package changetests

import (
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials/change"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldRedactNestedChanges(t *testing.T) {
	t.Parallel()
	input := change.Input{CurrentPassword: "CurrentPassword-marker", NewPassword: "NewPassword-marker", RefreshToken: "RefreshToken-marker"}
	hashKey := []byte("change-hash-marker")
	config := change.Config{TokenHashKey: hashKey}

	cases := []testlogs.NestedRecord{
		{Name: "should redact nested Input", Record: input, Markers: []string{input.CurrentPassword, input.NewPassword, input.RefreshToken}},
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
