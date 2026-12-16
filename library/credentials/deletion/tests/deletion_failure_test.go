package deletiontests

import (
	"errors"
	"testing"

	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/deletion/tests/mocks"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldPreserveDeletionErrors(t *testing.T) {
	fault := errors.New("fault")
	for step, store := range map[string]*mocks.DeletionStore{
		"lookup": {ReadError: fault},
		"mark":   {MarkError: fault},
		"notice": {MailError: fault},
		"commit": {},
	} {
		t.Run("should preserve errors during "+step, func(t *testing.T) {
			fixture, before := prepareDeletion(t)
			config := deletionConfig(fixture)
			store.Store, config.Store = config.Store, store
			if step == "commit" {
				_, err := fixture.Pool.Exec(t.Context(), credentialstest.RejectCommit)
				testlogs.Must(t, err)
			}
			service := deletionService(t, config)

			err := service.Delete(t.Context(), deletionInput(fixture))

			fixture.WantLog(t)
			if step == "commit" {
				if !testlocks.HasCode(err, uniqueViolation) {
					t.Errorf("commit error = %v, want SQLSTATE %s", err, uniqueViolation)
				}
			} else {
				testlogs.WantError(t, err, fault)
			}
			if store.MailError != nil || step == "commit" {
				fixture.WantUnchanged(t, before, 0)
			}
		})
	}
}
