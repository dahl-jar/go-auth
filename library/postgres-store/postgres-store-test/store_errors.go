package postgresstoretest

import (
	"testing"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func WantLocked(t *testing.T, err error) {
	t.Helper()
	if !testlocks.HasCode(err, mocks.LockUnavailable) {
		t.Fatal("expected row lock")
	}
}

func WantConstraint(t *testing.T, err error, name string) {
	t.Helper()
	if !testlocks.HasCode(err, mocks.CheckViolation) || !testlocks.HasConstraint(err, name) {
		t.Fatalf("expected violation of %s, got %v", name, err)
	}
}

func WantUninitialized(t *testing.T, failure error) {
	t.Helper()
	if failure == nil || failure.Error() != "postgresstore: uninitialized store" {
		t.Fatal("wrong initialization error", failure)
	}
}
