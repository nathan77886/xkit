package xkv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/nathan77886/xkit/xasync"
)

const defaultReleaseBudget = 2 * time.Second

// LockOption configures WithLock and WithLease behavior.
type LockOption func(*lockConfig)

type lockConfig struct {
	releaseBudget time.Duration
	renewInterval time.Duration
	runner        *xasync.Runner
}

// WithReleaseBudget sets the independent timeout used when releasing a lock.
func WithReleaseBudget(d time.Duration) LockOption {
	return func(c *lockConfig) {
		if d > 0 {
			c.releaseBudget = d
		}
	}
}

// WithRenewInterval sets the renewal cadence for WithLease (defaults to ttl/3).
func WithRenewInterval(d time.Duration) LockOption {
	return func(c *lockConfig) {
		if d > 0 {
			c.renewInterval = d
		}
	}
}

// WithRunner supplies an existing xasync.Runner for WithLease background renewal.
func WithRunner(r *xasync.Runner) LockOption {
	return func(c *lockConfig) {
		c.runner = r
	}
}

func randomToken32() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("xkv: token rand: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// WithLock acquires a distributed lock using a 32-byte random token and SET NX PX,
// executes fn, and releases the lock via compare-and-delete using an independent
// bounded releaseBudget context (never reusing a canceled caller ctx).
func WithLock(ctx context.Context, store Store, key string, ttl time.Duration, fn func(ctx context.Context) error, opts ...LockOption) error {
	if err := ValidateKeyAndTTL(key, ttl); err != nil {
		return err
	}
	cfg := lockConfig{releaseBudget: defaultReleaseBudget}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	token, err := randomToken32()
	if err != nil {
		return err
	}
	acquired, err := store.SetNX(ctx, key, []byte(token), ttl)
	if err != nil {
		return err
	}
	if !acquired {
		return ErrLockNotHeld
	}

	defer func() {
		relCtx, cancel := context.WithTimeout(context.Background(), cfg.releaseBudget)
		defer cancel()
		_, _ = store.CompareAndDelete(relCtx, key, token)
	}()

	return fn(ctx)
}

// WithLease acquires a distributed lock and renews it on a background loop driven by
// xasync.Runner. If renewal loses ownership or expires before returning, leaseCtx is
// canceled immediately so fn can abort safely.
func WithLease(ctx context.Context, store Store, key string, ttl time.Duration, fn func(leaseCtx context.Context) error, opts ...LockOption) error {
	if err := ValidateKeyAndTTL(key, ttl); err != nil {
		return err
	}
	cfg := lockConfig{
		releaseBudget: defaultReleaseBudget,
		renewInterval: ttl / 3,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.renewInterval <= 0 {
		cfg.renewInterval = time.Millisecond
	}

	token, err := randomToken32()
	if err != nil {
		return err
	}
	acquired, err := store.SetNX(ctx, key, []byte(token), ttl)
	if err != nil {
		return err
	}
	if !acquired {
		return ErrLockNotHeld
	}

	leaseCtx, cancelLease := context.WithCancel(ctx)
	stopRenew := make(chan struct{})
	var ownedRunner *xasync.Runner
	runner := cfg.runner
	if runner == nil {
		ownedRunner = xasync.New(xasync.WithConcurrency(1))
		runner = ownedRunner
	}

	var deadlineUnixNano atomic.Int64
	deadlineUnixNano.Store(time.Now().Add(ttl).UnixNano())

	renewDone := make(chan struct{})
	if err := runner.Go(context.Background(), func(context.Context) {
		defer close(renewDone)
		ticker := time.NewTicker(cfg.renewInterval)
		defer ticker.Stop()

		for {
			select {
			case <-stopRenew:
				return
			case <-leaseCtx.Done():
				return
			case <-ticker.C:
				start := time.Now()
				if start.UnixNano() >= deadlineUnixNano.Load() {
					cancelLease()
					return
				}
				rem := time.Until(time.Unix(0, deadlineUnixNano.Load()))
				if rem <= 0 {
					cancelLease()
					return
				}
				rCtx, rCancel := context.WithTimeout(context.Background(), rem)
				ok, renewErr := store.CompareAndExpire(rCtx, key, token, ttl)
				rCancel()

				// Guard against stale renewal responses arriving after previous lease deadline.
				if renewErr != nil || !ok || time.Now().UnixNano() >= deadlineUnixNano.Load() {
					cancelLease()
					return
				}
				deadlineUnixNano.Store(start.Add(ttl).UnixNano())
			}
		}
	}); err != nil {
		cancelLease()
		relCtx, cancel := context.WithTimeout(context.Background(), cfg.releaseBudget)
		_, _ = store.CompareAndDelete(relCtx, key, token)
		cancel()
		return err
	}

	defer func() {
		close(stopRenew)
		cancelLease()
		<-renewDone
		if ownedRunner != nil {
			closeCtx, cancelClose := context.WithTimeout(context.Background(), cfg.releaseBudget)
			_ = ownedRunner.Close(closeCtx)
			cancelClose()
		}
		relCtx, cancel := context.WithTimeout(context.Background(), cfg.releaseBudget)
		_, _ = store.CompareAndDelete(relCtx, key, token)
		cancel()
	}()

	return fn(leaseCtx)
}
