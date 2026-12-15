package verificationtests

import (
	"slices"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

func purgeBatch(t *testing.T, age time.Duration) (*registrationtest.Fixture, registrationtest.Snapshot) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	fixture.Verification.PurgeBatch = 1
	fixture.Seed(t, fixture.Input, link)
	fixture.Seed(t, registrationtest.Other(), link)
	want := fixture.Read(t)
	fixture.Advance(age)

	return fixture, want
}

func afterPurge(want registrationtest.Snapshot) registrationtest.Snapshot {
	i := 0
	if len(want.Tokens) > 1 && want.Tokens[1].Digest < want.Tokens[0].Digest {
		i = 1
	}
	want.Tokens = slices.Delete(want.Tokens, i, i+1)

	return want
}

func wantPurge(t *testing.T, fixture *registrationtest.Fixture, count int64, err error, expected int64) {
	t.Helper()
	testlogs.Must(t, err)
	if count != expected {
		t.Fatalf("purged %d, want %d", count, expected)
	}
	fixture.Expect(t, registrationtest.Purged(expected))
}

func closedPool(t *testing.T) (*registrationtest.Fixture, *verification.Service, error) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	service := fixture.NewVerification(t, nil)
	return fixture, service, testlocks.ClosePool(t, fixture.Pool)
}

func wantClosedPool(t *testing.T, fixture *registrationtest.Fixture, err, closedErr error) {
	t.Helper()
	testlogs.WantError(t, err, closedErr)
	fixture.Expect(t)
	fixture.Starts(t, 0)
}

func wantZeroCount(t *testing.T, count int64) {
	t.Helper()
	if count != 0 {
		t.Fatalf("purge count=%d", count)
	}
}
