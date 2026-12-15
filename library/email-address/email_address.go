package emailaddress

import (
	"errors"
	"regexp"
	"strings"
)

const (
	maxEmailBytes = 254
	maxLocalBytes = 64
	maxLabelBytes = 63
)

var (
	ErrInvalid   = errors.New("emailaddress: invalid email")
	atomPattern  = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_\x60{|}~-]+$")
	labelPattern = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$")
)

func Normalize(email string) (string, error) {
	if len(email) > maxEmailBytes {
		return "", ErrInvalid
	}
	local, domain, found := strings.Cut(email, "@")
	if !found || len(local) == 0 || len(local) > maxLocalBytes || !strings.Contains(domain, ".") {
		return "", ErrInvalid
	}
	for atom := range strings.SplitSeq(local, ".") {
		if !atomPattern.MatchString(atom) {
			return "", ErrInvalid
		}
	}
	if !validDomain(domain) {
		return "", ErrInvalid
	}
	return strings.ToLower(email), nil
}

func validDomain(domain string) bool {
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) > maxLabelBytes || !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}
