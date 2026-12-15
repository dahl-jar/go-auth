package passwordtests

import (
	"fmt"
	"testing"

	"github.com/dahl-jar/go-auth/library/password"
)

func TestShouldIdentifyPasswordRejections(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		rejected bool
	}{
		{"should recognize a short password", password.ErrTooShort, true},
		{"should recognize a password over the policy limit", password.ErrOverMaxLength, true},
		{"should recognize a common password", password.ErrCommon, true},
		{"should recognize a password over the hash limit", password.ErrTooLong, true},
		{"should recognize a wrapped rejection", fmt.Errorf("validate: %w", password.ErrCommon), true},
		{"should exclude a malformed hash", password.ErrHashMalformed, false},
		{"should exclude success", nil, false},
	}

	for _, candidate := range cases {
		t.Run(candidate.name, func(t *testing.T) {
			rejected := password.IsRejected(candidate.err)

			if rejected != candidate.rejected {
				t.Errorf("IsRejected(%v) = %t, want %t", candidate.err, rejected, candidate.rejected)
			}
		})
	}
}
