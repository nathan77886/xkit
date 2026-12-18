package xasync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
)

// ErrClosed is returned when submitting a task to a closing or closed Runner.
var ErrClosed = errors.New("xasync: runner closed")

// Option configures a Runner.
type Option func(*Runner)

// WithConcurrency sets the maximum number of concurrently executing tasks.
// Non-positive values mean unbounded concurrency.
func WithConcurrency(n int) Option {
	return func(r *Runner) {
		r.limit = n
	}
}

// WithLogger sets the logger used for recovered panic stack traces.
func WithLogger(l *slog.Logger) Option {
	return func(r *Runner) {
		r.logger = l
	}
}

// WithPanicHandler sets a custom callback invoked when a task panics.
func WithPanicHandler(fn func(recovered any, stack []byte)) Option {
	return func(r *Runner) {
		r.onPanic = fn
	}
}

// Runner executes background tasks with bounded concurrency, panic recovery,
// and coordinated graceful draining. Its zero value is ready for use.
type Runner struct {
	limit   int
	logger  *slog.Logger
	onPanic func(any, []byte)

	once    sync.Once
	sem     chan struct{}
	closing chan struct{}

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// New creates a configured Runner.
func New(opts ...Option) *Runner {
	r := &Runner{}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	r.ensureInit()
	return r
}

func (r *Runner) ensureInit() {
	r.once.Do(func() {
		r.closing = make(chan struct{})
		if r.limit > 0 {
			r.sem = make(chan struct{}, r.limit)
		}
	})
}

// Go schedules fn on the Runner. It blocks if the concurrency limit is reached
// until a slot is free, ctx is canceled, or the Runner starts closing.
func (r *Runner) Go(ctx context.Context, fn func(context.Context)) error {
	if fn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r.ensureInit()

	if r.sem != nil {
		select {
		case <-r.closing:
			return ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		case r.sem <- struct{}{}:
		}
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		if r.sem != nil {
			<-r.sem
		}
		return ErrClosed
	}
	r.wg.Add(1)
	r.mu.Unlock()

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				stack := debug.Stack()
				if r.onPanic != nil {
					r.onPanic(rec, stack)
				} else if r.logger != nil {
					r.logger.Error("xasync task panic",
						slog.String("panic", fmt.Sprint(rec)),
						slog.String("stack", string(stack)),
					)
				} else {
					slog.Default().Error("xasync task panic",
						slog.String("panic", fmt.Sprint(rec)),
						slog.String("stack", string(stack)),
					)
				}
			}
			if r.sem != nil {
				<-r.sem
			}
			r.wg.Done()
		}()
		fn(ctx)
	}()

	return nil
}

// Close rejects new tasks and waits for all active tasks to finish or ctx to expire.
func (r *Runner) Close(ctx context.Context) error {
	r.ensureInit()
	if ctx == nil {
		ctx = context.Background()
	}

	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.closing)
	}
	r.mu.Unlock()

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
