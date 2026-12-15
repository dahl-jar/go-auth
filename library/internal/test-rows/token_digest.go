package testrows

import (
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

func TokenDigest(tb testing.TB, key []byte, token string) string {
	tb.Helper()
	hasher, err := opaquetoken.NewHasher(key)
	if err != nil {
		tb.Fatal(err)
	}
	return hasher.Digest(token)
}
