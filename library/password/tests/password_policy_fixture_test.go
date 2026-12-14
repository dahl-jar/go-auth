package passwordtests

import (
	"context"
	"errors"
	"testing"

	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/password/tests/mocks"
)

func newPolicy(t *testing.T, config password.PolicyConfig) *password.Policy {
	t.Helper()
	policy, err := password.NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

type policyCase struct {
	name  string
	input string
	want  error
}

func wantValidation(t *testing.T, err, expected error) {
	t.Helper()
	if !errors.Is(err, expected) {
		t.Errorf("Validate = %v, want %v", err, expected)
	}
}

type applicationCheck struct {
	calls  int
	ctx    context.Context
	input  string
	result error
}

func (check *applicationCheck) record(ctx context.Context, input string) error {
	check.calls++
	check.ctx, check.input = ctx, input
	return check.result
}

func (check *applicationCheck) wantResult(t *testing.T, ctx context.Context, err error) {
	t.Helper()
	if check.calls != 1 {
		t.Errorf("Check calls = %d, want 1", check.calls)
	}
	if check.ctx != ctx || check.input != mocks.Mixed {
		t.Error("Check received changed arguments")
	}
	if !errors.Is(err, check.result) || (err != nil && (errors.Unwrap(err) != nil || err.Error() != check.result.Error())) {
		t.Errorf("Validate = %v, want unchanged %v", err, check.result)
	}
}
