package testlogs

import "testing"

func WantHashStarts(t *testing.T, actual, want int64) {
	t.Helper()
	if actual != want {
		t.Fatalf("hash starts = %d, want %d", actual, want)
	}
}
