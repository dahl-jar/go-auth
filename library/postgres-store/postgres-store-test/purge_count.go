package postgresstoretest

import (
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func WantPurge(t *testing.T, count int64, err error, want int64) {
	t.Helper()
	testlogs.Must(t, err)
	if count != want {
		t.Fatalf("deleted %d rows, want %d", count, want)
	}
}
