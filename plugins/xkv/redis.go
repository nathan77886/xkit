package xkv

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	luaCompareAndDelete = `if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end`
	luaCompareAndExpire = `if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("pexpire", KEYS[1], ARGV[2]) else return 0 end`
)

// RedisStore implements Store over github.com/redis/go-redis/v9 with mandatory
// "{namespace}:{env}:" key prefix and positive TTL enforcement.
type RedisStore struct {
	client redis.UniversalClient
	prefix string
}

// NewRedisStore creates a RedisStore after validating the "{namespace}:{env}:" prefix.
func NewRedisStore(client redis.UniversalClient, namespace, env string) (*RedisStore, error) {
	if client == nil {
		return nil, errors.New("xkv: nil redis client")
	}
	prefix, err := BuildPrefix(namespace, env)
	if err != nil {
		return nil, err
	}
	return &RedisStore{
		client: client,
		prefix: prefix,
	}, nil
}

// Prefix returns the enforced "{namespace}:{env}:" prefix.
func (s *RedisStore) Prefix() string {
	return s.prefix
}

func (s *RedisStore) fullKey(key string) string {
	return s.prefix + key
}

// Get fetches the raw bytes for key, returning ErrNotFound when absent.
func (s *RedisStore) Get(ctx context.Context, key string) ([]byte, error) {
	if key == "" {
		return nil, ErrInvalidKey
	}
	res, err := s.client.Get(ctx, s.fullKey(key)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	return res, err
}

// Set writes value with a mandatory positive TTL.
func (s *RedisStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := ValidateKeyAndTTL(key, ttl); err != nil {
		return err
	}
	return s.client.Set(ctx, s.fullKey(key), value, ttl).Err()
}

// SetNX atomically sets key only if absent, enforcing a positive TTL.
func (s *RedisStore) SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := ValidateKeyAndTTL(key, ttl); err != nil {
		return false, err
	}
	return s.client.SetNX(ctx, s.fullKey(key), value, ttl).Result()
}

// Del deletes one or more keys under the store prefix.
func (s *RedisStore) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	full := make([]string, 0, len(keys))
	for _, k := range keys {
		if k != "" {
			full = append(full, s.fullKey(k))
		}
	}
	if len(full) == 0 {
		return nil
	}
	return s.client.Del(ctx, full...).Err()
}

// CompareAndDelete atomically deletes key only when its value equals token.
func (s *RedisStore) CompareAndDelete(ctx context.Context, key, token string) (bool, error) {
	if key == "" {
		return false, ErrInvalidKey
	}
	n, err := s.client.Eval(ctx, luaCompareAndDelete, []string{s.fullKey(key)}, token).Int64()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// CompareAndExpire atomically extends key's TTL only when its value equals token.
func (s *RedisStore) CompareAndExpire(ctx context.Context, key, token string, ttl time.Duration) (bool, error) {
	if err := ValidateKeyAndTTL(key, ttl); err != nil {
		return false, err
	}
	ms := ttl.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	n, err := s.client.Eval(ctx, luaCompareAndExpire, []string{s.fullKey(key)}, token, ms).Int64()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}
