package xkv

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// GetOrLoad implements strict Cache-Aside semantics:
// - Cache hit returns decoded value directly.
// - Corrupt/unmarshalable cache payload is treated as a miss.
// - Only a miss with a non-error loader writes back to KV.
func GetOrLoad[T any](ctx context.Context, store Store, key string, ttl time.Duration, loader func(ctx context.Context) (T, error)) (T, error) {
	var zero T
	if err := ValidateKeyAndTTL(key, ttl); err != nil {
		return zero, err
	}
	if raw, err := store.Get(ctx, key); err == nil {
		var cached T
		if jsonErr := json.Unmarshal(raw, &cached); jsonErr == nil {
			return cached, nil
		}
	}

	val, err := loader(ctx)
	if err != nil {
		return zero, err
	}
	if encoded, encErr := json.Marshal(val); encErr == nil {
		_ = store.Set(ctx, key, encoded, ttl)
	}
	return val, nil
}

// Delete invalidates one or more keys after a committed database write.
func Delete(ctx context.Context, store Store, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	return store.Del(ctx, keys...)
}

// VersionedDoc represents a versioned configuration document stored in a backing repository.
type VersionedDoc[V any] struct {
	Value   V
	Version int64
	Exists  bool
}

// DocRepo is the backing versioned CAS repository contract for CachedDocStore.
type DocRepo[K comparable, V any] interface {
	Load(ctx context.Context, id K) (VersionedDoc[V], error)
	Create(ctx context.Context, id K, val V) error
	UpdateCAS(ctx context.Context, id K, expectedVersion int64, val V) error
}

// CachedDocStore combines a versioned CAS DocRepo with WithLock and lazy Cache-Aside KV.
// Reads return defaultVal without creating a DB row when absent; writes lazily create on first update.
type CachedDocStore[K comparable, V any] struct {
	store      Store
	repo       DocRepo[K, V]
	keyFn      func(K) string
	lockKeyFn  func(K) string
	defaultFn  func() V
	cacheTTL   time.Duration
	lockTTL    time.Duration
}

// CachedDocConfig configures CachedDocStore.
type CachedDocConfig[K comparable, V any] struct {
	Store     Store
	Repo      DocRepo[K, V]
	KeyFn     func(K) string
	LockKeyFn func(K) string
	DefaultFn func() V
	CacheTTL  time.Duration
	LockTTL   time.Duration
}

// NewCachedDocStore constructs a CachedDocStore.
func NewCachedDocStore[K comparable, V any](cfg CachedDocConfig[K, V]) (*CachedDocStore[K, V], error) {
	if cfg.Store == nil || cfg.Repo == nil || cfg.KeyFn == nil || cfg.DefaultFn == nil {
		return nil, errors.New("xkv: CachedDocConfig requires Store, Repo, KeyFn, and DefaultFn")
	}
	if cfg.CacheTTL <= 0 || cfg.LockTTL <= 0 {
		return nil, ErrInvalidTTL
	}
	lockKeyFn := cfg.LockKeyFn
	if lockKeyFn == nil {
		lockKeyFn = func(k K) string { return "lock:" + cfg.KeyFn(k) }
	}
	return &CachedDocStore[K, V]{
		store:     cfg.Store,
		repo:      cfg.Repo,
		keyFn:     cfg.KeyFn,
		lockKeyFn: lockKeyFn,
		defaultFn: cfg.DefaultFn,
		cacheTTL:  cfg.CacheTTL,
		lockTTL:   cfg.LockTTL,
	}, nil
}

// Get returns the document from cache or backing repo; returns defaultFn() if absent without writing to DB.
func (s *CachedDocStore[K, V]) Get(ctx context.Context, id K) (V, error) {
	return GetOrLoad(ctx, s.store, s.keyFn(id), s.cacheTTL, func(ctx context.Context) (V, error) {
		doc, err := s.repo.Load(ctx, id)
		if err != nil {
			var zero V
			return zero, err
		}
		if !doc.Exists {
			return s.defaultFn(), nil
		}
		return doc.Value, nil
	})
}

// Update serializes writes per entity via WithLock, lazily creates if missing or updates via version CAS,
// and deletes the cache key after commit (never writes cache on write path).
func (s *CachedDocStore[K, V]) Update(ctx context.Context, id K, mutate func(cur V) (V, error)) (V, error) {
	var updated V
	err := WithLock(ctx, s.store, s.lockKeyFn(id), s.lockTTL, func(ctx context.Context) error {
		doc, err := s.repo.Load(ctx, id)
		if err != nil {
			return err
		}
		cur := doc.Value
		if !doc.Exists {
			cur = s.defaultFn()
		}
		next, err := mutate(cur)
		if err != nil {
			return err
		}
		if !doc.Exists {
			if err := s.repo.Create(ctx, id, next); err != nil {
				return err
			}
		} else {
			if err := s.repo.UpdateCAS(ctx, id, doc.Version, next); err != nil {
				return err
			}
		}
		updated = next
		_ = Delete(ctx, s.store, s.keyFn(id))
		return nil
	})
	return updated, err
}
