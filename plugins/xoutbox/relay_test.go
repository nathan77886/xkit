package xoutbox_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/nathan77886/xkit/mq"
	"github.com/nathan77886/xkit/plugins/xoutbox"
)

type memOutboxStore struct {
	mu        sync.Mutex
	records   map[string]xoutbox.Record
	published map[string]bool
	dead      map[string]bool
}

func newMemOutboxStore() *memOutboxStore {
	return &memOutboxStore{
		records:   make(map[string]xoutbox.Record),
		published: make(map[string]bool),
		dead:      make(map[string]bool),
	}
}

func (s *memOutboxStore) InsertTx(_ context.Context, rec xoutbox.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.ID] = rec
	return nil
}

func (s *memOutboxStore) FetchPending(_ context.Context, now time.Time, limit int) ([]xoutbox.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []xoutbox.Record
	for _, r := range s.records {
		if s.published[r.ID] || s.dead[r.ID] {
			continue
		}
		if !r.NextRetryAt.IsZero() && r.NextRetryAt.After(now) {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *memOutboxStore) MarkPublished(_ context.Context, id string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.published[id] = true
	return nil
}

func (s *memOutboxStore) MarkFailed(_ context.Context, id string, nextRetryAt time.Time, _ string, dead bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	r.Attempts++
	r.NextRetryAt = nextRetryAt
	s.records[id] = r
	if dead {
		s.dead[id] = true
	}
	return nil
}

type fakeQueue struct {
	mu      sync.Mutex
	failFor map[string]int
	sent    []string
}

func (q *fakeQueue) Enqueue(_ context.Context, subject string, _ []byte, opts ...mq.PublishOption) error {
	po := mq.ApplyPublishOptions(opts...)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.failFor[po.MsgID] > 0 {
		q.failFor[po.MsgID]--
		return errors.New("publish failed")
	}
	q.sent = append(q.sent, subject+":"+po.MsgID)
	return nil
}

func (q *fakeQueue) Consume(context.Context, string, mq.HandlerFunc, ...mq.SubscribeOption) (mq.Subscription, error) {
	return nil, nil
}

type noopLease struct{}

func (noopLease) WithLease(ctx context.Context, _ string, _ time.Duration, fn func(context.Context) error) error {
	return fn(ctx)
}

func TestRelayPublishRetryAndDeadLetter(t *testing.T) {
	store := newMemOutboxStore()
	queue := &fakeQueue{failFor: map[string]int{"e2": 5}}

	_ = store.InsertTx(context.Background(), xoutbox.Record{ID: "e1", Subject: "orders.created", Payload: []byte("1")})
	_ = store.InsertTx(context.Background(), xoutbox.Record{ID: "e2", Subject: "orders.created", Payload: []byte("2")})

	relay, err := xoutbox.NewRelay(xoutbox.Config{
		Store:        store,
		Queue:        queue,
		Lease:        noopLease{},
		PollInterval: 10 * time.Millisecond,
		MaxAttempts:  2,
		BaseBackoff:  5 * time.Millisecond,
		MaxBackoff:   20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := relay.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	time.Sleep(80 * time.Millisecond)
	cancel()
	if err := relay.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if !store.published["e1"] {
		t.Fatalf("expected e1 to be published")
	}
	if !store.dead["e2"] {
		t.Fatalf("expected e2 to be marked dead after MaxAttempts")
	}
}
