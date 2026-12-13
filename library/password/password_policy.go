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

//go:embed common_passwords.txt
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

func (p *Policy) Validate(ctx context.Context, password string) error {
	if p == nil || p.config.MinLength == 0 {
		return errors.New("password: uninitialized policy")
	}
	limit := p.config.MaxLength
	if limit <= math.MaxInt/utf8.UTFMax && len(password) > limit*utf8.UTFMax {
		return ErrOverMaxLength
	}
	length := utf8.RuneCountInString(password)
	if length < p.config.MinLength {
		return ErrTooShort
	}
	if length > limit {
		return ErrOverMaxLength
	}
	if isCommon(password) {
		return ErrCommon
	}
	if p.config.Check != nil {
		return p.config.Check(ctx, password)
	}
	return nil
}

func isCommon(password string) bool {
	lo, hi := 0, len(passwordList)
	for lo < hi {
		mid := lo + (hi-lo)/2
		start := lo + 1 + strings.LastIndexByte(passwordList[lo:mid], '\n')
		end := mid + strings.IndexByte(passwordList[mid:hi], '\n')
		switch strings.Compare(password, passwordList[start:end]) {
		case -1:
			hi = start
		case 1:
			lo = end + 1
		default:
			return true
		}
	}
	return false
}
