package testlogs

import (
	"errors"
	"testing"
)

func WantError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || !errors.Is(want, err) || (err != nil && err.Error() != want.Error()) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}
