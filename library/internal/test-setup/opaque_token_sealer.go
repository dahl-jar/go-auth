package testsetup

import (
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

func NewTokenSealer(tb testing.TB, keys ...[]byte) *opaquetoken.Sealer {
	tb.Helper()
	sealer, err := opaquetoken.NewSealer(keys)
	if err != nil {
		tb.Fatal(err)
	}
	return sealer
}

func NewRandomTokenSealer(tb testing.TB) *opaquetoken.Sealer {
	tb.Helper()
	return NewTokenSealer(tb, RandomKey(tb, opaquetoken.SealKeyBytes))
}
