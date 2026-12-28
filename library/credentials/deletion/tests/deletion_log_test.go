package deletiontests

import (
	"testing"

	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldRedactNestedDeletion(t *testing.T) {
	t.Parallel()
	record := deletion.Input{CurrentPassword: "CurrentPassword-marker"}

	logs := testlogs.LogNested(t, record)

	testlogs.WantNestedRedacted(t, logs, []string{record.CurrentPassword})
}
