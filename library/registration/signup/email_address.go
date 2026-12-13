package signup

import (
	"regexp"
	"strings"

	"github.com/dahl-jar/go-auth/library/registration"
)

const (
	maxEmailBytes = 254
	maxLocalBytes = 64
	maxLabelBytes = 63
)

var (
	atomPattern  = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_\x60{|}~-]+$")
	labelPattern = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$")
)

func normalizeEmail(email string) (string, error) {
	if len(email) > maxEmailBytes {
		return "", registration.ErrInvalidEmail
	}
	local, domain, found := strings.Cut(email, "@")
	if !found || len(local) == 0 || len(local) > maxLocalBytes || !strings.Contains(domain, ".") {
		return "", registration.ErrInvalidEmail
	}
	for atom := range strings.SplitSeq(local, ".") {
		if !atomPattern.MatchString(atom) {
			return "", registration.ErrInvalidEmail
		}
	}
	if !validDomain(domain) {
		return "", registration.ErrInvalidEmail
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
