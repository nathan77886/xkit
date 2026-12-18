package xasync

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunnerZeroValue(t *testing.T) {
	var r Runner
	var ran atomic.Int32
	if err := r.Go(context.Background(), func(context.Context) {
		ran.Add(1)
	}); err != nil {
		t.Fatalf("Go failed: %v", err)
	}
	if err := r.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if ran.Load() != 1 {
		t.Fatalf("expected 1 run, got %d", ran.Load())
	}
	if err := r.Go(context.Background(), func(context.Context) {}); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
}

func TestRunnerConcurrencyAndPanic(t *testing.T) {
	var panicCount atomic.Int32
	r := New(
		WithConcurrency(2),
		WithPanicHandler(func(any, []byte) {
			panicCount.Add(1)
		}),
	)

	var active atomic.Int32
	var maxActive atomic.Int32
	var mu sync.Mutex

	for i := 0; i < 6; i++ {
		idx := i
		err := r.Go(context.Background(), func(context.Context) {
			cur := active.Add(1)
			mu.Lock()
			if cur > maxActive.Load() {
				maxActive.Store(cur)
			}
			mu.Unlock()
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)
			if idx == 3 {
				panic("boom")
			}
		})
		if err != nil {
			t.Fatalf("Go %d failed: %v", i, err)
		}
	}

	if err := r.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if maxActive.Load() > 2 {
		t.Fatalf("concurrency exceeded limit: %d", maxActive.Load())
	}
	if panicCount.Load() != 1 {
		t.Fatalf("expected 1 panic captured, got %d", panicCount.Load())
	}
}

func TestRunnerCancelWhileWaitingForSlot(t *testing.T) {
	r := New(WithConcurrency(1))
	release := make(chan struct{})
	started := make(chan struct{})

	if err := r.Go(context.Background(), func(context.Context) {
		close(started)
		<-release
	}); err != nil {
		t.Fatalf("first Go failed: %v", err)
	}
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := r.Go(ctx, func(context.Context) {})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	close(release)
	if err := r.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}
