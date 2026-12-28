package verificationtests

import (
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

func TestShouldRedactNestedVerification(t *testing.T) {
	t.Parallel()
	verifyInput := verification.VerifyInput{Token: "Token-marker", Username: "Username-marker", Password: "Password-marker"}
	hashKey := []byte("verification-hash-marker")
	config := verification.Config{TokenHashKey: hashKey}

	cases := []testlogs.NestedRecord{
		{Name: "should redact nested VerifyInput", Record: verifyInput, Markers: []string{verifyInput.Token, verifyInput.Username, verifyInput.Password}},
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
