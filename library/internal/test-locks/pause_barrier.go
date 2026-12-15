package testlocks

import (
	"context"
	"sync"
	"testing"
)

type Barrier struct {
	arrived     chan struct{}
	release     chan struct{}
	arriveOnce  sync.Once
	releaseOnce sync.Once
}

func NewBarrier() *Barrier {
	return &Barrier{
		arrived: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (barrier *Barrier) Pause(ctx context.Context) error {
	barrier.arriveOnce.Do(func() { close(barrier.arrived) })
	select {
	case <-barrier.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (barrier *Barrier) Release() {
	barrier.releaseOnce.Do(func() { close(barrier.release) })
}

func (barrier *Barrier) Ready() <-chan struct{} {
	return barrier.arrived
}

func (barrier *Barrier) WaitUntil(t *testing.T, ctx context.Context, done <-chan error) {
	t.Helper()
	select {
	case <-barrier.arrived:
	case err := <-done:
		t.Fatalf("operation ended before barrier: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
