package passwordtests

import (
	"errors"
	"math"
	"strings"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/password/tests/mocks"
)

const (
	minimum    = 8
	defaultMin = 15
	defaultMax = 128
)

func TestShouldRejectInvalidLengths(t *testing.T) {
	t.Run("should accept a valid password with the largest maximum", func(t *testing.T) {
		policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{MaxLength: math.MaxInt})
		input := strings.Repeat("~", defaultMax+1)

		err := policy.Validate(t.Context(), input)

		testlogs.Must(t, err)
	})
	const (
		low      = "password: MinLength must be at least 8"
		reversed = "password: MaxLength must be at least MinLength"
	)
	for _, tc := range []struct {
		name         string
		lower, upper int
		want         string
	}{
		{"should reject a minimum below eight", minimum - 1, 0, low},
		{"should reject a negative minimum", -1, 0, low},
		{"should reject a negative maximum", 0, -1, "password: MaxLength must be nonnegative"},
		{"should reject reversed bounds", minimum + 1, minimum, reversed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := password.PolicyConfig{MinLength: tc.lower, MaxLength: tc.upper}

			policy, err := password.NewPolicy(config)

			if policy != nil || err == nil || err.Error() != tc.want {
				t.Errorf("NewPolicy = (%v, %v), want (nil, %s)", policy, err, tc.want)
			}
		})
	}
}

func TestShouldRejectUninitializedPolicy(t *testing.T) {
	const want = "password: uninitialized policy"
	for _, tc := range []struct {
		name   string
		policy *password.Policy
		input  string
	}{
		{"should reject nonempty input on a zero policy", &password.Policy{}, mocks.Mixed},
		{"should reject a nil policy", nil, mocks.Mixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			err := tc.policy.Validate(ctx, tc.input)

			if err == nil || err.Error() != want {
				t.Errorf("Validate = %v, want %s", err, want)
			}
		})
	}
}

func TestShouldCountUnicodeCodePoints(t *testing.T) {
	policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{})
	runPolicyCases(t, policy, []policyCase{
		{"should reject below minimum", strings.Repeat(mocks.Accent, defaultMin-1), password.ErrTooShort},
		{"should accept minimum", strings.Repeat(mocks.Accent, defaultMin), nil},
		{"should accept maximum", strings.Repeat(mocks.Accent, defaultMax), nil},
		{"should reject above maximum", strings.Repeat(mocks.Accent, defaultMax+1), password.ErrOverMaxLength},
	})
}

func TestShouldAllowEqualLimits(t *testing.T) {
	policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{MinLength: minimum, MaxLength: minimum})
	runPolicyCases(t, policy, []policyCase{
		{"should accept exact length", strings.Repeat("~", minimum), nil},
	})
}

func TestShouldRejectListedPasswordsBeforeApplicationChecks(t *testing.T) {
	check := new(applicationCheck)
	short := testsetup.NewPasswordPolicy(t, password.PolicyConfig{Check: check.record})
	bounded := testsetup.NewPasswordPolicy(t, password.PolicyConfig{MinLength: minimum, MaxLength: minimum + 1, Check: check.record})
	for _, tc := range []struct {
		name   string
		policy *password.Policy
		input  string
		want   error
	}{
		{"should reject short listed input by length", short, mocks.Listed, password.ErrTooShort},
		{"should reject a listed password", bounded, mocks.Listed, password.ErrCommon},
		{"should reject long listed input by length", bounded, mocks.LongListed, password.ErrOverMaxLength},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			err := tc.policy.Validate(ctx, tc.input)

			wantValidation(t, err, tc.want)
			if check.calls != 0 {
				t.Errorf("Check calls = %d, want 0", check.calls)
			}
		})
	}
}

func TestShouldSearchPasswordList(t *testing.T) {
	policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{MinLength: minimum, MaxLength: defaultMax})
	runPolicyCases(t, policy, []policyCase{
		{"should reject first entry", mocks.FirstEntry, password.ErrCommon},
		{"should reject last entry", mocks.LastEntry, password.ErrCommon},
		{"should accept a prefix", mocks.EntryPrefix, nil},
	})
}

func TestShouldMatchOnlyWholePasswords(t *testing.T) {
	policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{MinLength: minimum})
	runPolicyCases(t, policy, []policyCase{
		{"should preserve spaces", mocks.Spaced, nil},
		{"should preserve case", mocks.MixedCase, nil},
	})
}

func TestShouldReturnApplicationResult(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"should return the original refusal", errors.New("application refusal")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			check := applicationCheck{result: tc.want}
			policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{MinLength: minimum, Check: check.record})

			err := policy.Validate(ctx, mocks.Mixed)

			check.wantResult(t, ctx, err)
		})
	}
}

func runPolicyCases(t *testing.T, policy *password.Policy, examples []policyCase) {
	t.Helper()
	for _, example := range examples {
		t.Run(example.name, func(t *testing.T) {
			ctx := t.Context()

			err := policy.Validate(ctx, example.input)

			wantValidation(t, err, example.want)
		})
	}
}
