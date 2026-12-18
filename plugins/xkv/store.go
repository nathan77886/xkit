package xkv

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidPrefix = errors.New("xkv: namespace and env must be non-empty without ':'")
	ErrInvalidKey    = errors.New("xkv: key must be non-empty")
	ErrInvalidTTL    = errors.New("xkv: ttl must be positive")
	ErrNotFound      = errors.New("xkv: key not found")
	ErrLockNotHeld   = errors.New("xkv: lock already held")
	ErrNonceExists   = errors.New("xkv: nonce already claimed")
)

// Store is the provider-neutral KV backend contract with mandatory positive TTLs
// and atomic token-checked lock primitives.
type Store interface {
	Prefix() string
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error)
	Del(ctx context.Context, keys ...string) error
	CompareAndDelete(ctx context.Context, key, token string) (bool, error)
	CompareAndExpire(ctx context.Context, key, token string, ttl time.Duration) (bool, error)
}

// BuildPrefix validates namespace and env and returns "{namespace}:{env}:".
func BuildPrefix(namespace, env string) (string, error) {
	ns := strings.TrimSpace(namespace)
	ev := strings.TrimSpace(env)
	if ns == "" || ev == "" || strings.Contains(ns, ":") || strings.Contains(ev, ":") {
		return "", fmt.Errorf("%w: namespace=%q env=%q", ErrInvalidPrefix, namespace, env)
	}
	return ns + ":" + ev + ":", nil
}

// ValidateKeyAndTTL enforces non-empty key and strictly positive TTL.
func ValidateKeyAndTTL(key string, ttl time.Duration) error {
	if strings.TrimSpace(key) == "" {
		return ErrInvalidKey
	}
	if ttl <= 0 {
		return ErrInvalidTTL
	}
	return nil
}

// NonceStore provides replay and idempotency protection backed by Store.
type NonceStore struct {
	store  Store
	prefix string
}

// NewNonceStore creates a NonceStore under the given key prefix (e.g. "nonce:").
func NewNonceStore(store Store, prefix string) *NonceStore {
	if prefix == "" {
		prefix = "nonce:"
	}
	return &NonceStore{store: store, prefix: prefix}
}

// ClaimNX atomically claims a nonce with a pending marker. Returns ErrNonceExists if already present.
func (n *NonceStore) ClaimNX(ctx context.Context, nonce string, ttl time.Duration) error {
	if strings.TrimSpace(nonce) == "" {
		return ErrInvalidKey
	}
	ok, err := n.store.SetNX(ctx, n.prefix+nonce, []byte("pending"), ttl)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNonceExists
	}
	return nil
}

// MarkCommitted overwrites a nonce as committed with a positive retention TTL.
func (n *NonceStore) MarkCommitted(ctx context.Context, nonce string, ttl time.Duration) error {
	if strings.TrimSpace(nonce) == "" {
		return ErrInvalidKey
	}
	return n.store.Set(ctx, n.prefix+nonce, []byte("committed"), ttl)
}

// Exists reports whether the nonce currently exists in the store.
func (n *NonceStore) Exists(ctx context.Context, nonce string) (bool, error) {
	if strings.TrimSpace(nonce) == "" {
		return false, ErrInvalidKey
	}
	_, err := n.store.Get(ctx, n.prefix+nonce)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
