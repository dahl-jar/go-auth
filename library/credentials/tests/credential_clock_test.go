package credentialstests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
)

func TestShouldTruncateCredentialTime(t *testing.T) {
	const input = "2026-12-15T12:00:00.123456789+01:00"
	const expected = "2026-12-15T11:00:00.123456Z"
	instant, err := time.Parse(time.RFC3339Nano, input)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	now := func() time.Time { reads++; return instant }

	result := credentials.NowUTC(now)

	if reads != 1 || result.Location() != time.UTC || result.Format(time.RFC3339Nano) != expected {
		t.Fatalf("clock read %d times, got %v, want one read at %s", reads, result, expected)
	}
}
