package xkv_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/nathan77886/xkit/plugins/xkv"
	"github.com/nathan77886/xkit/plugins/xkv/kvtest"
	"github.com/redis/go-redis/v9"
)

func runStoreSuite(t *testing.T, store xkv.Store) {
	t.Helper()
	ctx := context.Background()

	// Reject ttl <= 0
	if err := store.Set(ctx, "k1", []byte("v1"), 0); !errors.Is(err, xkv.ErrInvalidTTL) {
		t.Fatalf("expected ErrInvalidTTL, got %v", err)
	}

	// WithLock releases even if caller ctx is canceled inside fn.
	cancelCtx, cancel := context.WithCancel(ctx)
	err := xkv.WithLock(cancelCtx, store, "lock:order:1", time.Second, func(ctx context.Context) error {
		cancel()
		return nil
	})
	if err != nil {
		t.Fatalf("WithLock failed: %v", err)
	}
	// Lock must be released now.
	if err := xkv.WithLock(ctx, store, "lock:order:1", time.Second, func(context.Context) error {
		return nil
	}); err != nil {
		t.Fatalf("re-acquire after release failed: %v", err)
	}

	// WithLease renews and cancels leaseCtx immediately if lock is stolen/deleted.
	leaseLost := make(chan struct{})
	err = xkv.WithLease(ctx, store, "lease:actor:1", 80*time.Millisecond, func(leaseCtx context.Context) error {
		// Wait for at least one renewal, then delete key externally to simulate loss.
		time.Sleep(45 * time.Millisecond)
		_ = store.Del(ctx, "lease:actor:1")
		select {
		case <-leaseCtx.Done():
			close(leaseLost)
			return nil
		case <-time.After(time.Second):
			return errors.New("leaseCtx was not canceled on ownership loss")
		}
	}, xkv.WithRenewInterval(20*time.Millisecond))
	if err != nil {
		t.Fatalf("WithLease failed: %v", err)
	}
	<-leaseLost

	// NonceStore
	nonces := xkv.NewNonceStore(store, "nonce:")
	if err := nonces.ClaimNX(ctx, "n1", time.Minute); err != nil {
		t.Fatalf("ClaimNX: %v", err)
	}
	if err := nonces.ClaimNX(ctx, "n1", time.Minute); !errors.Is(err, xkv.ErrNonceExists) {
		t.Fatalf("expected ErrNonceExists, got %v", err)
	}
	if err := nonces.MarkCommitted(ctx, "n1", time.Minute); err != nil {
		t.Fatalf("MarkCommitted: %v", err)
	}
	exists, err := nonces.Exists(ctx, "n1")
	if err != nil || !exists {
		t.Fatalf("Exists=%v err=%v", exists, err)
	}

	// Cache-Aside GetOrLoad handles corrupt payload as miss and never caches errors.
	_ = store.Set(ctx, "item:1", []byte("{corrupt"), time.Minute)
	calls := 0
	val, err := xkv.GetOrLoad(ctx, store, "item:1", time.Minute, func(context.Context) (string, error) {
		calls++
		return "loaded", nil
	})
	if err != nil || val != "loaded" || calls != 1 {
		t.Fatalf("GetOrLoad: val=%q calls=%d err=%v", val, calls, err)
	}
	val2, err := xkv.GetOrLoad(ctx, store, "item:1", time.Minute, func(context.Context) (string, error) {
		calls++
		return "should-not-call", nil
	})
	if err != nil || val2 != "loaded" || calls != 1 {
		t.Fatalf("expected cache hit, got val=%q calls=%d err=%v", val2, calls, err)
	}
}

type memDocRepo struct {
	mu   sync.Mutex
	docs map[string]xkv.VersionedDoc[map[string]int]
}

func (r *memDocRepo) Load(_ context.Context, id string) (xkv.VersionedDoc[map[string]int], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.docs[id]
	if !ok {
		return xkv.VersionedDoc[map[string]int]{}, nil
	}
	return d, nil
}

func (r *memDocRepo) Create(_ context.Context, id string, val map[string]int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.docs[id] = xkv.VersionedDoc[map[string]int]{Value: val, Version: 1, Exists: true}
	return nil
}

func (r *memDocRepo) UpdateCAS(_ context.Context, id string, expectedVersion int64, val map[string]int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.docs[id]
	if !ok || cur.Version != expectedVersion {
		return errors.New("cas conflict")
	}
	r.docs[id] = xkv.VersionedDoc[map[string]int]{Value: val, Version: cur.Version + 1, Exists: true}
	return nil
}

func TestMemStoreAndCachedDocStore(t *testing.T) {
	if _, err := kvtest.NewMemStore("", "dev"); !errors.Is(err, xkv.ErrInvalidPrefix) {
		t.Fatalf("expected ErrInvalidPrefix, got %v", err)
	}
	mem, err := kvtest.NewMemStore("demo", "test")
	if err != nil {
		t.Fatalf("NewMemStore: %v", err)
	}
	runStoreSuite(t, mem)

	repo := &memDocRepo{docs: make(map[string]xkv.VersionedDoc[map[string]int])}
	docStore, err := xkv.NewCachedDocStore(xkv.CachedDocConfig[string, map[string]int]{
		Store:     mem,
		Repo:      repo,
		KeyFn:     func(k string) string { return "cfg:" + k },
		DefaultFn: func() map[string]int { return map[string]int{"limit": 10} },
		CacheTTL:  time.Minute,
		LockTTL:   time.Second,
	})
	if err != nil {
		t.Fatalf("NewCachedDocStore: %v", err)
	}
	got, err := docStore.Get(context.Background(), "tenant-1")
	if err != nil || got["limit"] != 10 {
		t.Fatalf("default Get: %+v err=%v", got, err)
	}
	if len(repo.docs) != 0 {
		t.Fatalf("read must not create db row")
	}
	updated, err := docStore.Update(context.Background(), "tenant-1", func(cur map[string]int) (map[string]int, error) {
		cur["limit"] = 25
		return cur, nil
	})
	if err != nil || updated["limit"] != 25 || repo.docs["tenant-1"].Version != 1 {
		t.Fatalf("Update failed: %+v err=%v", updated, err)
	}
	got2, err := docStore.Get(context.Background(), "tenant-1")
	if err != nil || got2["limit"] != 25 {
		t.Fatalf("Get after update: %+v err=%v", got2, err)
	}
}

func TestRedisStoreWithMiniredis(t *testing.T) {
	mr := miniredis.RunT(t)
	cli := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = cli.Close() }()

	store, err := xkv.NewRedisStore(cli, "app", "prod")
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	if store.Prefix() != "app:prod:" {
		t.Fatalf("Prefix=%q", store.Prefix())
	}
	runStoreSuite(t, store)
}
