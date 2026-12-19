package xoutbox

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/nathan77886/xkit/mq"
	"github.com/nathan77886/xkit/xasync"
)

// Record represents a durable outbox event persisted inside a domain transaction.
type Record struct {
	ID          string
	Subject     string
	Payload     []byte
	Headers     map[string]string
	Attempts    int
	NextRetryAt time.Time
	CreatedAt   time.Time
}

// Store is the DB-agnostic persistence contract for outbox records.
type Store interface {
	InsertTx(ctx context.Context, rec Record) error
	FetchPending(ctx context.Context, now time.Time, limit int) ([]Record, error)
	MarkPublished(ctx context.Context, id string, publishedAt time.Time) error
	MarkFailed(ctx context.Context, id string, nextRetryAt time.Time, lastErr string, dead bool) error
}

// DeadLetterStore is an optional extension of Store supporting dead-letter replay.
type DeadLetterStore interface {
	Store
	RequeueDead(ctx context.Context, ids []string, now time.Time) (int, error)
}

// LeaseAcquirer runs fn while holding a distributed single-active lease.
type LeaseAcquirer interface {
	WithLease(ctx context.Context, key string, ttl time.Duration, fn func(leaseCtx context.Context) error) error
}

// Config configures the outbox Relay worker.
type Config struct {
	Name          string
	Store         Store
	Queue         mq.Queue
	Lease         LeaseAcquirer
	LeaseKey      string
	LeaseTTL      time.Duration
	PollInterval  time.Duration
	BatchSize     int
	MaxAttempts  int
	BaseBackoff  time.Duration
	MaxBackoff   time.Duration
	IsPermanent  ErrorClassifier
	Logger       *slog.Logger
}

// Relay polls pending outbox records and publishes them to mq.Queue using xasync.Runner.
// Implements xapp.Module.
type Relay struct {
	cfg    Config
	runner *xasync.Runner

	mu         sync.Mutex
	dispatchMu sync.Mutex
	cancel     context.CancelFunc
}

// NewRelay constructs a validated outbox Relay.
func NewRelay(cfg Config) (*Relay, error) {
	if cfg.Store == nil || cfg.Queue == nil {
		return nil, errors.New("xoutbox: Store and Queue are required")
	}
	if cfg.Name == "" {
		cfg.Name = "xoutbox-relay"
	}
	if cfg.LeaseKey == "" {
		cfg.LeaseKey = "outbox:relay:leader"
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = 10 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 200 * time.Millisecond
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 50
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 500 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Relay{
		cfg:    cfg,
		runner: xasync.New(xasync.WithConcurrency(1), xasync.WithLogger(cfg.Logger)),
	}, nil
}

// Name implements xapp.Module.
func (r *Relay) Name() string { return r.cfg.Name }

// Start begins the background relay loop.
func (r *Relay) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.cancel != nil {
		r.mu.Unlock()
		return nil
	}
	loopCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.mu.Unlock()

	return r.runner.Go(loopCtx, func(runCtx context.Context) {
		r.runLoop(runCtx)
	})
}

// Stop stops the relay loop and drains active work.
func (r *Relay) Stop(ctx context.Context) error {
	r.mu.Lock()
	cancel := r.cancel
	r.cancel = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return r.runner.Close(ctx)
}

func (r *Relay) runLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		if r.cfg.Lease != nil {
			_ = r.cfg.Lease.WithLease(ctx, r.cfg.LeaseKey, r.cfg.LeaseTTL, func(leaseCtx context.Context) error {
				r.pollUntilDone(leaseCtx)
				return nil
			})
			select {
			case <-ctx.Done():
				return
			case <-time.After(r.cfg.PollInterval):
			}
		} else {
			r.pollUntilDone(ctx)
			return
		}
	}
}

func (r *Relay) pollUntilDone(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()

	for {
		_, _ = r.DispatchOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// DispatchOnce fetches one batch of pending outbox records and publishes them.
func (r *Relay) DispatchOnce(ctx context.Context) (int, error) {
	r.dispatchMu.Lock()
	defer r.dispatchMu.Unlock()

	now := time.Now().UTC()
	recs, err := r.cfg.Store.FetchPending(ctx, now, r.cfg.BatchSize)
	if err != nil {
		return 0, err
	}
	published := 0
	for _, rec := range recs {
		if ctx.Err() != nil {
			return published, ctx.Err()
		}
		err := r.cfg.Queue.Enqueue(ctx, rec.Subject, rec.Payload,
			mq.WithMsgID(rec.ID),
			mq.WithHeaders(rec.Headers),
		)
		if err != nil {
			if r.isPermanent(err) {
				if mErr := r.cfg.Store.MarkFailed(ctx, rec.ID, now, err.Error(), true); mErr != nil {
					return published, mErr
				}
				continue
			}
			attempts := rec.Attempts + 1
			dead := attempts >= r.cfg.MaxAttempts
			delay := r.backoff(attempts)
			_ = r.cfg.Store.MarkFailed(ctx, rec.ID, time.Now().UTC().Add(delay), err.Error(), dead)
			continue
		}
		if mErr := r.cfg.Store.MarkPublished(ctx, rec.ID, time.Now().UTC()); mErr == nil {
			published++
		}
	}
	return published, nil
}

// RequeueDead resets dead-lettered records for retry when the configured Store
// implements DeadLetterStore. Returns ErrDeadLetterUnsupported otherwise.
func (r *Relay) RequeueDead(ctx context.Context, ids ...string) (int, error) {
	dlStore, ok := r.cfg.Store.(DeadLetterStore)
	if !ok {
		return 0, ErrDeadLetterUnsupported
	}
	if len(ids) == 0 {
		return 0, nil
	}
	r.dispatchMu.Lock()
	defer r.dispatchMu.Unlock()
	return dlStore.RequeueDead(ctx, ids, time.Now().UTC())
}

func (r *Relay) isPermanent(err error) bool {
	if IsPermanent(err) {
		return true
	}
	return r.cfg.IsPermanent != nil && r.cfg.IsPermanent(err)
}

func (r *Relay) backoff(attempt int) time.Duration {
	if attempt <= 1 {
		return r.cfg.BaseBackoff
	}
	shift := attempt - 1
	if shift > 10 {
		shift = 10
	}
	d := r.cfg.BaseBackoff * time.Duration(1<<shift)
	if d > r.cfg.MaxBackoff {
		return r.cfg.MaxBackoff
	}
	return d
}
