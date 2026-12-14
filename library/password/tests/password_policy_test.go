package passwordtests

import (
	"errors"
	"math"
	"strings"
	"testing"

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
		policy := newPolicy(t, password.PolicyConfig{MaxLength: math.MaxInt})
		input := strings.Repeat("~", defaultMax+1)

		err := policy.Validate(t.Context(), input)

		must(t, err)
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
		{"should reject a negative minimum", -1, 0, low},
		{"should reject a minimum below eight", minimum - 1, 0, low},
		{"should reject a negative maximum", 0, -1, "password: MaxLength must be nonnegative"},
		{"should reject reversed bounds", minimum + 1, minimum, reversed},
		{"should reject a maximum below the default minimum", 0, defaultMin - 1, reversed},
		{"should reject a minimum above the default maximum", defaultMax + 1, 0, reversed},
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
		{"should reject empty input on a zero policy", &password.Policy{}, ""},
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
	policy := newPolicy(t, password.PolicyConfig{})
	for _, tc := range []policyCase{
		{"should reject below minimum", strings.Repeat(mocks.Accent, defaultMin-1), password.ErrTooShort},
		{"should accept minimum", strings.Repeat(mocks.Accent, defaultMin), nil},
		{"should accept maximum", strings.Repeat(mocks.Accent, defaultMax), nil},
		{"should reject above maximum", strings.Repeat(mocks.Accent, defaultMax+1), password.ErrOverMaxLength},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			err := policy.Validate(ctx, tc.input)

			wantValidation(t, err, tc.want)
		})
	}
}

func TestShouldAllowEqualLimits(t *testing.T) {
	policy := newPolicy(t, password.PolicyConfig{MinLength: minimum, MaxLength: minimum})
	for _, tc := range []policyCase{
		{"should reject shorter input", strings.Repeat("~", minimum-1), password.ErrTooShort},
		{"should accept exact length", strings.Repeat("~", minimum), nil},
		{"should reject longer input", strings.Repeat("~", minimum+1), password.ErrOverMaxLength},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			err := policy.Validate(ctx, tc.input)

			wantValidation(t, err, tc.want)
		})
	}
}

func TestShouldRejectListedPasswordsBeforeApplicationChecks(t *testing.T) {
	check := new(applicationCheck)
	short := newPolicy(t, password.PolicyConfig{Check: check.record})
	bounded := newPolicy(t, password.PolicyConfig{MinLength: minimum, MaxLength: minimum + 1, Check: check.record})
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
	policy := newPolicy(t, password.PolicyConfig{MinLength: minimum, MaxLength: defaultMax})
	for _, tc := range []policyCase{
		{"should reject first entry", mocks.FirstEntry, password.ErrCommon},
		{"should reject middle entry", mocks.MiddleEntry, password.ErrCommon},
		{"should reject last entry", mocks.LastEntry, password.ErrCommon},
		{"should accept a prefix", mocks.EntryPrefix, nil},
		{"should accept a value between entries", mocks.BetweenEntries, nil},
		{"should reject empty input by length", "", password.ErrTooShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			err := policy.Validate(ctx, tc.input)

			wantValidation(t, err, tc.want)
		})
	}
}

func TestShouldMatchOnlyWholePasswords(t *testing.T) {
	policy := newPolicy(t, password.PolicyConfig{MinLength: minimum})
	for _, tc := range []policyCase{
		{"should preserve spaces", mocks.Spaced, nil},
		{"should preserve case", mocks.MixedCase, nil},
		{"should accept a listed substring", mocks.Embedded, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			err := policy.Validate(ctx, tc.input)

			wantValidation(t, err, tc.want)
		})
	}
}

func TestShouldReturnApplicationResult(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"should accept application approval", nil},
		{"should return the original refusal", errors.New("application refusal")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			check := applicationCheck{result: tc.want}
			policy := newPolicy(t, password.PolicyConfig{MinLength: minimum, Check: check.record})

			err := policy.Validate(ctx, mocks.Mixed)

			check.wantResult(t, ctx, err)
		})
	}
}
