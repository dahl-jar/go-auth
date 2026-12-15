package testsetup

import (
	"testing"

	"github.com/dahl-jar/go-auth/library/password"
)

const (
	fastArgon2MemoryKiB = 64
	fastArgon2Time      = 1
	fastArgon2Threads   = 1
)

func FastPasswordConfig() password.Config {
	return password.Config{
		Argon2MemoryKiB: fastArgon2MemoryKiB,
		Argon2Time:      fastArgon2Time,
		Argon2Threads:   fastArgon2Threads,
	}
}

func NewPasswordHasher(tb testing.TB, config password.Config) *password.Hasher {
	tb.Helper()
	hasher, err := password.NewHasher(config)
	if err != nil {
		tb.Fatal(err)
	}
	return hasher
}
