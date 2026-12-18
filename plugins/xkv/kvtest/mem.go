package kvtest

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/nathan77886/xkit/plugins/xkv"
)

type entry struct {
	val       []byte
	expiresAt time.Time
}

// MemStore is a pure in-memory implementation of xkv.Store for fast unit testing.
type MemStore struct {
	prefix string

	mu    sync.Mutex
	items map[string]entry
	nowFn func() time.Time
}

// NewMemStore creates an in-memory xkv.Store with a validated "{namespace}:{env}:" prefix.
func NewMemStore(namespace, env string) (*MemStore, error) {
	prefix, err := xkv.BuildPrefix(namespace, env)
	if err != nil {
		return nil, err
	}
	return &MemStore{
		prefix: prefix,
		items:  make(map[string]entry),
		nowFn:  time.Now,
	}, nil
}

// Prefix returns the enforced "{namespace}:{env}:" prefix.
func (m *MemStore) Prefix() string { return m.prefix }

func (m *MemStore) now() time.Time { return m.nowFn() }

func (m *MemStore) fullKey(key string) string { return m.prefix + key }

func (m *MemStore) getLiveLocked(fk string) (entry, bool) {
	e, ok := m.items[fk]
	if !ok {
		return entry{}, false
	}
	if !e.expiresAt.After(m.now()) {
		delete(m.items, fk)
		return entry{}, false
	}
	return e, true
}

func (m *MemStore) Get(_ context.Context, key string) ([]byte, error) {
	if key == "" {
		return nil, xkv.ErrInvalidKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.getLiveLocked(m.fullKey(key))
	if !ok {
		return nil, xkv.ErrNotFound
	}
	return append([]byte(nil), e.val...), nil
}

func (m *MemStore) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if err := xkv.ValidateKeyAndTTL(key, ttl); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[m.fullKey(key)] = entry{
		val:       append([]byte(nil), value...),
		expiresAt: m.now().Add(ttl),
	}
	return nil
}

func (m *MemStore) SetNX(_ context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := xkv.ValidateKeyAndTTL(key, ttl); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fk := m.fullKey(key)
	if _, ok := m.getLiveLocked(fk); ok {
		return false, nil
	}
	m.items[fk] = entry{
		val:       append([]byte(nil), value...),
		expiresAt: m.now().Add(ttl),
	}
	return true, nil
}

func (m *MemStore) Del(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		if k != "" {
			delete(m.items, m.fullKey(k))
		}
	}
	return nil
}

func (m *MemStore) CompareAndDelete(_ context.Context, key, token string) (bool, error) {
	if key == "" {
		return false, xkv.ErrInvalidKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fk := m.fullKey(key)
	e, ok := m.getLiveLocked(fk)
	if !ok || !bytes.Equal(e.val, []byte(token)) {
		return false, nil
	}
	delete(m.items, fk)
	return true, nil
}

func (m *MemStore) CompareAndExpire(_ context.Context, key, token string, ttl time.Duration) (bool, error) {
	if err := xkv.ValidateKeyAndTTL(key, ttl); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fk := m.fullKey(key)
	e, ok := m.getLiveLocked(fk)
	if !ok || !bytes.Equal(e.val, []byte(token)) {
		return false, nil
	}
	e.expiresAt = m.now().Add(ttl)
	m.items[fk] = e
	return true, nil
}
