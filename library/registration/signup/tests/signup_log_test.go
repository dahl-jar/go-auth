package signuptests

import (
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/registration/signup"
)

func TestShouldRedactNestedSignup(t *testing.T) {
	t.Parallel()
	hashKey := []byte("signup-hash-marker")
	sealKey := []byte("signup-seal-marker")
	record := signup.Config{TokenHashKey: hashKey, TokenSealKeys: [][]byte{sealKey}}

	logs := testlogs.LogNested(t, record)

	testlogs.WantNestedRedacted(t, logs, nil, hashKey, sealKey)
}
