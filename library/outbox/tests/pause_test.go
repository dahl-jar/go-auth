package outboxtests

import (
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

func TestShouldPauseAfterFailures(t *testing.T) {
	fixture := newFixture(t)
	batch := fixture.preparePauses(t, 0, shortSend, 4*shortSend, []error{mocks.ErrFault, mocks.ErrFault, mocks.ErrFault, nil}, []time.Duration{0, 0, shortSend, 0})
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)

	fixture.wantPauses(t, batch)
}

func TestShouldGrowPause(t *testing.T) {
	fixture := newFixture(t)
	batch := fixture.preparePauses(t, 1, pauseStart, pauseCap, []error{mocks.ErrFault, mocks.ErrFault, mocks.ErrFault, mocks.ErrFault, nil}, []time.Duration{pauseStart, shortSend, pauseCap, pauseCap, 0})
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)

	fixture.wantPauses(t, batch)
}

func TestShouldResetPauseOnAcceptance(t *testing.T) {
	fixture := newFixture(t)
	batch := fixture.preparePauses(t, 2, pauseStart, poll, []error{mocks.ErrFault, mocks.ErrFault, nil, mocks.ErrFault, nil}, []time.Duration{0, pauseStart, 0, 0, 0})
	relay := fixture.newRelay(t)

	fixture.start(t, relay.Run)

	fixture.wantPauses(t, batch)
}

func TestShouldSkipPauseOnMessageFailures(t *testing.T) {
	for _, fault := range messageFaults() {
		t.Run("should keep sending after repeated "+fault.name, func(t *testing.T) {
			fixture := newFixture(t)
			batch := fixture.prepareFailures(t, fault, []string{fault.reason, fault.reason, fault.reason}, 0)
			relay := fixture.newRelay(t)

			fixture.start(t, relay.Run)

			fixture.wantBatch(t, batch)
		})
	}
}

func TestShouldKeepFailureCountOnMessageFailures(t *testing.T) {
	for _, fault := range messageFaults() {
		t.Run("should pause on third outage after "+fault.name, func(t *testing.T) {
			fixture := newFixture(t)
			batch := fixture.prepareFailures(t, fault, []string{unavailable, unavailable, fault.reason, unavailable}, 4)
			relay := fixture.newRelay(t)

			fixture.start(t, relay.Run)

			fixture.wantBatch(t, batch)
		})
		t.Run("should skip further pause on "+fault.name, func(t *testing.T) {
			fixture := newFixture(t)
			batch := fixture.prepareFailures(t, fault, []string{unavailable, unavailable, unavailable, fault.reason}, 3)
			relay := fixture.newRelay(t)

			fixture.start(t, relay.Run)

			fixture.wantBatch(t, batch)
		})
	}
}
