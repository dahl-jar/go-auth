package testsetup

import (
	"testing"

	"github.com/dahl-jar/go-auth/library/password"
)

func NewPasswordPolicy(tb testing.TB, config password.PolicyConfig) *password.Policy {
	tb.Helper()
	policy, err := password.NewPolicy(config)
	if err != nil {
		tb.Fatal(err)
	}
	return policy
}
