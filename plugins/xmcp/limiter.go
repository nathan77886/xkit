package xmcp

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Rate and concurrency limiting errors.
var (
	ErrRateLimitExceeded        = errors.New("xmcp: rate limit exceeded")
	ErrConcurrencyLimitExceeded = errors.New("xmcp: concurrency limit exceeded")
)

const (
	defaultRequestsPerWindow = 60
	defaultLimitWindow       = time.Minute
	defaultMaxConcurrent     = 2
	defaultSlotLeaseTTL      = 30 * time.Second
	sweepAcquireInterval     = 256
)

// Limiter guards per-principal request rate and in-flight concurrency.
type Limiter interface {
	Acquire(ctx context.Context, key string) (release func(), err error)
}

// LimitConfig configures MemoryLimiter.
type LimitConfig struct {
	RequestsPerWindow int
	Window            time.Duration
	MaxConcurrent     int
	SlotLeaseTTL      time.Duration
	// MaxKeys optionally bounds the number of distinct tracked keys to prevent
	// unbounded memory growth under high-cardinality keys. Zero means no hard cap
	// (expired buckets are still swept periodically).
	MaxKeys int
	Now     func() time.Time
}

type limitBucket struct {
	reqs  []time.Time
	slots map[uint64]time.Time
}

// MemoryLimiter enforces per-key sliding-window rate limits and lease-owned
// concurrency slots. Each Acquire allocates a unique slotID so a late release()
// after lease expiration can never release another caller's slot.
type MemoryLimiter struct {
	requestsPerWindow int
	window            time.Duration
	maxConcurrent     int
	slotLeaseTTL      time.Duration
	maxKeys           int
	now               func() time.Time

	mu           sync.Mutex
	nextSlotID   uint64
	acquireCount uint64
	lastSweep    time.Time
	buckets      map[string]*limitBucket
}

// NewMemoryLimiter constructs a MemoryLimiter with safe defaults.
func NewMemoryLimiter(cfg LimitConfig) *MemoryLimiter {
	reqs := cfg.RequestsPerWindow
	if reqs <= 0 {
		reqs = defaultRequestsPerWindow
	}
	win := cfg.Window
	if win <= 0 {
		win = defaultLimitWindow
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrent
	}
	leaseTTL := cfg.SlotLeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultSlotLeaseTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &MemoryLimiter{
		requestsPerWindow: reqs,
		window:            win,
		maxConcurrent:     maxConc,
		slotLeaseTTL:      leaseTTL,
		maxKeys:           cfg.MaxKeys,
		now:               nowFn,
		lastSweep:         nowFn(),
		buckets:           make(map[string]*limitBucket),
	}
}

// Acquire reserves a rate-limit token and a lease-owned concurrency slot for key.
func (l *MemoryLimiter) Acquire(ctx context.Context, key string) (func(), error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if key == "" {
		key = "_default"
	}

	now := l.now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.acquireCount++
	if l.acquireCount%sweepAcquireInterval == 0 || now.Sub(l.lastSweep) >= l.window {
		l.sweepExpiredLocked(now, cutoff)
	}

	b := l.buckets[key]
	if b == nil {
		if l.maxKeys > 0 && len(l.buckets) >= l.maxKeys {
			l.sweepExpiredLocked(now, cutoff)
			if len(l.buckets) >= l.maxKeys {
				return nil, ErrRateLimitExceeded
			}
		}
		b = &limitBucket{slots: make(map[uint64]time.Time, l.maxConcurrent)}
		l.buckets[key] = b
	}

	pruneBucket(b, now, cutoff)

	if len(b.slots) >= l.maxConcurrent {
		return nil, ErrConcurrencyLimitExceeded
	}
	if len(b.reqs) >= l.requestsPerWindow {
		return nil, ErrRateLimitExceeded
	}

	l.nextSlotID++
	slotID := l.nextSlotID
	b.slots[slotID] = now.Add(l.slotLeaseTTL)
	b.reqs = append(b.reqs, now)

	var once sync.Once
	release := func() {
		once.Do(func() {
			l.releaseSlot(key, slotID)
		})
	}
	return release, nil
}

func (l *MemoryLimiter) sweepExpiredLocked(now, cutoff time.Time) {
	for k, b := range l.buckets {
		pruneBucket(b, now, cutoff)
		if len(b.slots) == 0 && len(b.reqs) == 0 {
			delete(l.buckets, k)
		}
	}
	l.lastSweep = now
}

func (l *MemoryLimiter) releaseSlot(key string, slotID uint64) {
	now := l.now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.buckets[key]
	if b == nil {
		return
	}
	delete(b.slots, slotID)
	pruneBucket(b, now, cutoff)
	if len(b.slots) == 0 && len(b.reqs) == 0 {
		delete(l.buckets, key)
	}
}

func pruneBucket(b *limitBucket, now, cutoff time.Time) {
	for id, exp := range b.slots {
		if !now.Before(exp) {
			delete(b.slots, id)
		}
	}
	keep := 0
	for _, ts := range b.reqs {
		if ts.After(cutoff) {
			b.reqs[keep] = ts
			keep++
		}
	}
	b.reqs = b.reqs[:keep]
}
