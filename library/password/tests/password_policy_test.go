package passwordtests

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/dahl-jar/go-auth/library/password"
)

const (
	minimum    = 8
	defaultMin = 15
	defaultMax = 128
	listed     = "password"
	mixed      = " pAsSwOrD e\u0301 "
)

func newPolicy(t *testing.T, config password.PolicyConfig) *password.Policy {
	t.Helper()
	p, err := password.NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestShouldRejectInvalidLengths(t *testing.T) {
	t.Run("should accept a valid password with the largest maximum", func(t *testing.T) {
		p := newPolicy(t, password.PolicyConfig{MaxLength: math.MaxInt})
		if err := p.Validate(t.Context(), strings.Repeat("~", defaultMax+1)); err != nil {
			t.Fatal(err)
		}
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
			p, err := password.NewPolicy(password.PolicyConfig{MinLength: tc.lower, MaxLength: tc.upper})
			if p != nil || err == nil || err.Error() != tc.want {
				t.Errorf("NewPolicy = (%v, %v), want (nil, %s)", p, err, tc.want)
			}
		})
	}
}

func TestShouldRejectUninitializedPolicy(t *testing.T) {
	const want = "password: uninitialized policy"
	for _, tc := range []struct {
		name  string
		p     *password.Policy
		input string
	}{
		{"should reject empty input on a zero policy", &password.Policy{}, ""},
		{"should reject nonempty input on a zero policy", &password.Policy{}, mixed},
		{"should reject a nil policy", nil, mixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.Validate(t.Context(), tc.input); err == nil || err.Error() != want {
				t.Errorf("Validate = %v, want %s", err, want)
			}
		})
	}
}

type policyCase struct {
	name  string
	input string
	want  error
}

func validateCases(t *testing.T, config password.PolicyConfig, cases []policyCase) {
	t.Helper()
	p := newPolicy(t, config)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := p.Validate(t.Context(), tc.input); !errors.Is(err, tc.want) {
				t.Errorf("Validate = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestShouldCountUnicodeCodePoints(t *testing.T) {
	validateCases(t, password.PolicyConfig{}, []policyCase{
		{"should reject below minimum", strings.Repeat(accent, defaultMin-1), password.ErrTooShort},
		{"should accept minimum", strings.Repeat(accent, defaultMin), nil},
		{"should accept maximum", strings.Repeat(accent, defaultMax), nil},
		{"should reject above maximum", strings.Repeat(accent, defaultMax+1), password.ErrOverMaxLength},
	})
}

func TestShouldAllowEqualLimits(t *testing.T) {
	validateCases(t, password.PolicyConfig{MinLength: minimum, MaxLength: minimum}, []policyCase{
		{"should reject shorter input", strings.Repeat("~", minimum-1), password.ErrTooShort},
		{"should accept exact length", strings.Repeat("~", minimum), nil},
		{"should reject longer input", strings.Repeat("~", minimum+1), password.ErrOverMaxLength},
	})
}

func TestShouldRejectListedPasswordsBeforeApplicationChecks(t *testing.T) {
	var calls int
	check := func(context.Context, string) error {
		calls++
		return nil
	}
	validateCases(t, password.PolicyConfig{Check: check}, []policyCase{
		{"should reject short listed input by length", listed, password.ErrTooShort},
	})
	validateCases(t, password.PolicyConfig{MinLength: minimum, MaxLength: minimum + 1, Check: check}, []policyCase{
		{"should reject a listed password", listed, password.ErrCommon},
		{"should reject long listed input by length", "password123", password.ErrOverMaxLength},
	})
	if calls != 0 {
		t.Errorf("Check calls = %d, want 0", calls)
	}
}

func TestShouldSearchPasswordList(t *testing.T) {
	validateCases(t, password.PolicyConfig{MinLength: minimum, MaxLength: defaultMax}, []policyCase{
		{"should reject first entry", "!@#$%^&*", password.ErrCommon},
		{"should reject middle entry", "george99", password.ErrCommon},
		{"should reject last entry", "ятебялюблю", password.ErrCommon},
		{"should accept a prefix", "georgeto", nil},
		{"should accept a value between entries", "george88", nil},
		{"should reject empty input by length", "", password.ErrTooShort},
	})
}

func TestShouldMatchOnlyWholePasswords(t *testing.T) {
	validateCases(t, password.PolicyConfig{MinLength: minimum}, []policyCase{
		{"should preserve spaces", " password ", nil},
		{"should preserve case", "pAsSwOrD", nil},
		{"should accept a listed substring", "prefix-password-suffix", nil},
	})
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
			var calls int
			check := func(got context.Context, input string) error {
				calls++
				if got != ctx || input != mixed {
					t.Error("Check received changed arguments")
				}
				return tc.want
			}
			p := newPolicy(t, password.PolicyConfig{MinLength: minimum, Check: check})
			err := p.Validate(ctx, mixed)
			if calls != 1 {
				t.Errorf("Check calls = %d, want 1", calls)
			}
			if !errors.Is(err, tc.want) || (err != nil && (errors.Unwrap(err) != nil || err.Error() != tc.want.Error())) {
				t.Errorf("Validate = %v, want unchanged %v", err, tc.want)
			}
		})
	}
}
