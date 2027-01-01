package password

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

const (
	defaultMinLength = 15
	defaultMaxLength = 128
	minAllowedLength = 8
)

var (
	ErrTooShort      = errors.New("password: password is too short")
	ErrOverMaxLength = errors.New("password: password exceeds MaxLength")
	ErrCommon        = errors.New("password: password is too common")
)

//go:embed top_passwords.txt
var passwordList string

type PolicyConfig struct {
	MinLength int
	MaxLength int
	Check     func(ctx context.Context, password string) error
}

type Policy struct {
	config PolicyConfig
}

func NewPolicy(config PolicyConfig) (*Policy, error) {
	if config.MinLength == 0 {
		config.MinLength = defaultMinLength
	}
	if config.MaxLength == 0 {
		config.MaxLength = defaultMaxLength
	}
	if config.MinLength < minAllowedLength {
		return nil, fmt.Errorf("password: MinLength must be at least %d", minAllowedLength)
	}
	if config.MaxLength < 0 {
		return nil, errors.New("password: MaxLength must be nonnegative")
	}
	if config.MaxLength < config.MinLength {
		return nil, errors.New("password: MaxLength must be at least MinLength")
	}
	return &Policy{config: config}, nil
}

func (policy *Policy) Validate(ctx context.Context, password string) error {
	if policy == nil || policy.config.MinLength == 0 {
		return errors.New("password: uninitialized policy")
	}
	limit := policy.config.MaxLength
	if limit <= math.MaxInt/utf8.UTFMax && len(password) > limit*utf8.UTFMax {
		return ErrOverMaxLength
	}
	length := utf8.RuneCountInString(password)
	if length < policy.config.MinLength {
		return ErrTooShort
	}
	if length > limit {
		return ErrOverMaxLength
	}
	if isCommon(password) {
		return ErrCommon
	}
	if policy.config.Check != nil {
		return policy.config.Check(ctx, password)
	}
	return nil
}

func isCommon(password string) bool {
	lowerBound, upperBound := 0, len(passwordList)
	for lowerBound < upperBound {
		midpoint := lowerBound + (upperBound-lowerBound)/2
		start := lowerBound + 1 + strings.LastIndexByte(passwordList[lowerBound:midpoint], '\n')
		end := midpoint + strings.IndexByte(passwordList[midpoint:upperBound], '\n')
		switch strings.Compare(password, passwordList[start:end]) {
		case -1:
			upperBound = start
		case 1:
			lowerBound = end + 1
		default:
			return true
		}
	}
	return false
}

func (policy *Policy) MinLength() int {
	if policy == nil {
		return 0
	}
	return policy.config.MinLength
}
