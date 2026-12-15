package outboxtests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

func TestShouldGrowPause(t *testing.T) {
	fixture := newFixture(t)
	batch := fixture.preparePauses(t, 1, pauseCap, []error{mocks.ErrFault, mocks.ErrFault, mocks.ErrFault, mocks.ErrFault, nil}, []time.Duration{pauseStart, shortSend, pauseCap, pauseCap, 0})
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)

	fixture.wantPauses(t, batch)
}

func TestShouldResetPauseOnAcceptance(t *testing.T) {
	fixture := newFixture(t)
	batch := fixture.preparePauses(t, 2, poll, []error{mocks.ErrFault, mocks.ErrFault, nil, mocks.ErrFault, nil}, []time.Duration{0, pauseStart, 0, 0, 0})
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)

	fixture.wantPauses(t, batch)
}

func TestShouldKeepFailureCountOnMessageFailures(t *testing.T) {
	for _, fault := range messageFaults() {
		t.Run("should pause on third outage after "+fault.name, func(t *testing.T) {
			fixture := newFixture(t)
			batch := fixture.prepareFailures(t, fault)
			relay := fixture.newRelay(t)

			fixture.start(t, relay.Run)

			fixture.wantBatch(t, batch)
		})
	}
}
