package testlocks

import (
	"context"
	"testing"
)

type Work struct {
	Done   <-chan struct{}
	Result <-chan error
}

func Start(t *testing.T, ctx context.Context, run func(context.Context) error) Work {
	t.Helper()
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	result := make(chan error, 1)
	t.Cleanup(func() {
		cancel()
		<-done
	})
	go func() {
		defer close(done)
		result <- run(workerCtx)
	}()
	return Work{Done: done, Result: result}
}
