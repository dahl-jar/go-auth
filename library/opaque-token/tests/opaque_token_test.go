package opaquetokentests

import (
	"encoding/base64"
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

func TestShouldIssueDistinctOpaqueTokens(t *testing.T) {
	t.Parallel()

	const wantBytes = 32
	first, second := opaquetoken.New(), opaquetoken.New()
	if first == second {
		t.Fatal("issued identical tokens")
	}
	encoding := base64.RawURLEncoding.Strict()
	for _, token := range []string{first, second} {
		raw, err := encoding.DecodeString(token)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != wantBytes || encoding.EncodeToString(raw) != token {
			t.Errorf("expected canonical raw URL encoding of %d bytes", wantBytes)
		}
	}
}
