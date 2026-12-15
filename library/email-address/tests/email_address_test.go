package emailaddresstests

import (
	"errors"
	"strings"
	"testing"

	emailaddress "github.com/dahl-jar/go-auth/library/email-address"
	"github.com/dahl-jar/go-auth/library/email-address/tests/mocks"
)

func TestShouldRejectInvalidAddresses(t *testing.T) {
	for _, address := range mocks.InvalidEmails() {
		t.Run("should reject "+address.Name, func(t *testing.T) {
			email := address.Email

			normalized, err := emailaddress.Normalize(email)

			if normalized != "" || !errors.Is(err, emailaddress.ErrInvalid) {
				t.Errorf("Normalize(%q) = (%q, %v), want empty address and ErrInvalid", email, normalized, err)
			}
		})
	}
}

func TestShouldLowercaseValidAddresses(t *testing.T) {
	for _, email := range []string{mocks.LongestEmail(), "A.B+1@A-B.C.CO"} {
		t.Run("should lowercase "+email, func(t *testing.T) {
			expected := strings.ToLower(email)

			normalized, err := emailaddress.Normalize(email)

			if err != nil || normalized != expected {
				t.Errorf("Normalize(%q) = (%q, %v), want (%q, nil)", email, normalized, err, expected)
			}
		})
	}
}
