package xapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Module represents an explicit lifecycle component managed by App.
type Module interface {
	Name() string
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

// ReadinessProbe checks whether the service is ready to receive traffic.
type ReadinessProbe func(ctx context.Context) error

// Option configures an App.
type Option func(*App)

// WithLogger sets the structured logger used by App.
func WithLogger(l *slog.Logger) Option {
	return func(a *App) {
		a.logger = l
	}
}

// WithShutdownTimeout sets the maximum duration allowed for stopping modules.
func WithShutdownTimeout(d time.Duration) Option {
	return func(a *App) {
		if d > 0 {
			a.shutdownTimeout = d
		}
	}
}

// App manages explicit module startup, health probes, signal handling,
// and strict reverse-order graceful shutdown.
type App struct {
	logger          *slog.Logger
	shutdownTimeout time.Duration

	mu      sync.Mutex
	modules []Module
	names   map[string]struct{}
	started []Module
	probes  []ReadinessProbe
	ready   atomic.Bool
}

// New creates a new App instance.
func New(opts ...Option) *App {
	a := &App{
		logger:          slog.Default(),
		shutdownTimeout: 15 * time.Second,
		names:           make(map[string]struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Register adds one or more modules in explicit startup order.
// Duplicate or empty module names return an error.
func (a *App) Register(mods ...Module) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, m := range mods {
		if m == nil {
			return errors.New("xapp: nil module")
		}
		name := m.Name()
		if name == "" {
			return errors.New("xapp: module name is empty")
		}
		if _, dup := a.names[name]; dup {
			return fmt.Errorf("xapp: duplicate module %q", name)
		}
		a.names[name] = struct{}{}
		a.modules = append(a.modules, m)
	}
	return nil
}

// MustRegister registers modules and panics on error.
func (a *App) MustRegister(mods ...Module) {
	if err := a.Register(mods...); err != nil {
		panic(err)
	}
}

// AddReadinessProbe registers a probe evaluated by /readyz.
func (a *App) AddReadinessProbe(probe ReadinessProbe) {
	if probe == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.probes = append(a.probes, probe)
}

// Start starts all registered modules in order. If module K fails to start,
// previously started modules K-1..0 are stopped in strict reverse order.
func (a *App) Start(ctx context.Context) error {
	a.mu.Lock()
	mods := append([]Module(nil), a.modules...)
	a.started = a.started[:0]
	a.mu.Unlock()

	for _, m := range mods {
		if err := m.Start(ctx); err != nil {
			a.logger.Error("xapp module start failed",
				slog.String("module", m.Name()),
				slog.Any("err", err),
			)
			rollbackCtx, cancel := context.WithTimeout(context.Background(), a.shutdownTimeout)
			rollbackErr := a.Stop(rollbackCtx)
			cancel()
			return errors.Join(fmt.Errorf("xapp: start %s: %w", m.Name(), err), rollbackErr)
		}
		a.mu.Lock()
		a.started = append(a.started, m)
		a.mu.Unlock()
	}

	a.ready.Store(true)
	return nil
}

// Stop stops all started modules in strict reverse startup order.
func (a *App) Stop(ctx context.Context) error {
	a.ready.Store(false)

	a.mu.Lock()
	started := append([]Module(nil), a.started...)
	a.started = nil
	a.mu.Unlock()

	var errs []error
	for i := len(started) - 1; i >= 0; i-- {
		m := started[i]
		if err := m.Stop(ctx); err != nil {
			a.logger.Error("xapp module stop failed",
				slog.String("module", m.Name()),
				slog.Any("err", err),
			)
			errs = append(errs, fmt.Errorf("xapp: stop %s: %w", m.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// Run starts the application, blocks until ctx is canceled or SIGINT/SIGTERM
// is received, and performs graceful reverse-order shutdown.
func (a *App) Run(ctx context.Context) error {
	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	if err := a.Start(sigCtx); err != nil {
		return err
	}

	<-sigCtx.Done()

	stopCtx, cancel := context.WithTimeout(context.Background(), a.shutdownTimeout)
	defer cancel()
	return a.Stop(stopCtx)
}

// HealthMux returns a standard net/http.ServeMux exposing /livez and /readyz.
func (a *App) HealthMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/livez", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !a.ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		a.mu.Lock()
		probes := append([]ReadinessProbe(nil), a.probes...)
		a.mu.Unlock()
		for _, probe := range probes {
			if err := probe(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("probe failed\n"))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	return mux
}
