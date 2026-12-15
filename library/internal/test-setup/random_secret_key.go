package testsetup

import (
	"crypto/rand"
	"testing"
)

func RandomKey(tb testing.TB, size int) []byte {
	tb.Helper()
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		tb.Fatal(err)
	}
	return key
}
