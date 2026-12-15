package testsetup

import (
	"sync"
	"time"
)

type Clock struct {
	mu      sync.Mutex
	current time.Time
}

func NewClock(start time.Time) *Clock {
	return &Clock{current: start}
}

func (clock *Clock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.current
}

func (clock *Clock) Advance(duration time.Duration) time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.current = clock.current.Add(duration)
	return clock.current
}

func (clock *Clock) Set(at time.Time) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.current = at
}
