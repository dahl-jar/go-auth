package opaquetokentests

import (
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

func TestShouldIssueDistinctOpaqueTokens(t *testing.T) {
	t.Parallel()

	firstToken, secondToken := opaquetoken.New(), opaquetoken.New()

	if firstToken == secondToken {
		t.Fatal("issued identical tokens")
	}
	wantCanonicalToken(t, firstToken)
	wantCanonicalToken(t, secondToken)
}
