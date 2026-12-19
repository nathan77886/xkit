package xoutbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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

type deadLetterMemStore struct {
	*memOutboxStore
}

func (s *deadLetterMemStore) RequeueDead(_ context.Context, ids []string, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	requeued := 0
	for _, id := range ids {
		if !s.dead[id] {
			continue
		}
		delete(s.dead, id)
		rec := s.records[id]
		rec.Attempts = 0
		rec.NextRetryAt = now
		s.records[id] = rec
		requeued++
	}
	return requeued, nil
}

type httpStatusError struct {
	code int
}

func (e httpStatusError) Error() string {
	return fmt.Sprintf("http status %d", e.code)
}

type funcQueue struct {
	mu      sync.Mutex
	handler func(msgID string) error
	sent    []string
}

func (q *funcQueue) Enqueue(_ context.Context, subject string, _ []byte, opts ...mq.PublishOption) error {
	po := mq.ApplyPublishOptions(opts...)
	q.mu.Lock()
	h := q.handler
	q.mu.Unlock()
	if h != nil {
		if err := h(po.MsgID); err != nil {
			return err
		}
	}
	q.mu.Lock()
	q.sent = append(q.sent, subject+":"+po.MsgID)
	q.mu.Unlock()
	return nil
}

func (q *funcQueue) Consume(context.Context, string, mq.HandlerFunc, ...mq.SubscribeOption) (mq.Subscription, error) {
	return nil, nil
}

func TestPermanentErrorHelpersAndHTTPStatus(t *testing.T) {
	if xoutbox.Permanent(nil) != nil {
		t.Fatalf("Permanent(nil) must return nil")
	}
	if xoutbox.IsPermanent(nil) {
		t.Fatalf("IsPermanent(nil) must be false")
	}

	sentinel := errors.New("bad schema")
	wrapped := fmt.Errorf("dispatch: %w", xoutbox.Permanent(sentinel))
	if !xoutbox.IsPermanent(wrapped) {
		t.Fatalf("expected wrapped PermanentError to be classified permanent")
	}
	if !errors.Is(wrapped, sentinel) {
		t.Fatalf("expected errors.Is to unwrap sentinel through PermanentError")
	}
	if xoutbox.IsPermanent(sentinel) {
		t.Fatalf("unwrapped sentinel should not be permanent")
	}

	cases := []struct {
		code int
		want bool
	}{
		{http.StatusOK, false},
		{http.StatusFound, false},
		{http.StatusBadRequest, true},
		{http.StatusUnauthorized, true},
		{http.StatusForbidden, true},
		{http.StatusNotFound, true},
		{http.StatusRequestTimeout, false},
		{http.StatusUnprocessableEntity, true},
		{http.StatusTooManyRequests, false},
		{http.StatusInternalServerError, false},
		{http.StatusServiceUnavailable, false},
	}
	for _, tc := range cases {
		if got := xoutbox.IsPermanentHTTPStatus(tc.code); got != tc.want {
			t.Errorf("IsPermanentHTTPStatus(%d) = %v, want %v", tc.code, got, tc.want)
		}
	}
}

func TestRelayPermanentErrorShortCircuitAndTransientRetry(t *testing.T) {
	store := &deadLetterMemStore{memOutboxStore: newMemOutboxStore()}
	ctx := context.Background()

	_ = store.InsertTx(ctx, xoutbox.Record{ID: "perm-wrap", Subject: "events.a", Payload: []byte("1")})
	_ = store.InsertTx(ctx, xoutbox.Record{ID: "perm-http", Subject: "events.b", Payload: []byte("2")})
	_ = store.InsertTx(ctx, xoutbox.Record{ID: "retry-408", Subject: "events.c", Payload: []byte("3")})
	_ = store.InsertTx(ctx, xoutbox.Record{ID: "retry-429", Subject: "events.d", Payload: []byte("4")})

	queue := &funcQueue{
		handler: func(msgID string) error {
			switch msgID {
			case "perm-wrap":
				return xoutbox.Permanent(errors.New("invalid payload"))
			case "perm-http":
				return httpStatusError{code: http.StatusUnprocessableEntity}
			case "retry-408":
				return httpStatusError{code: http.StatusRequestTimeout}
			case "retry-429":
				return httpStatusError{code: http.StatusTooManyRequests}
			default:
				return nil
			}
		},
	}

	relay, err := xoutbox.NewRelay(xoutbox.Config{
		Store:       store,
		Queue:       queue,
		MaxAttempts: 5,
		BaseBackoff: time.Millisecond,
		MaxBackoff:  5 * time.Millisecond,
		IsPermanent: func(err error) bool {
			var he httpStatusError
			if errors.As(err, &he) {
				return xoutbox.IsPermanentHTTPStatus(he.code)
			}
			return false
		},
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}

	// Single DispatchOnce must dead-letter permanent errors immediately on attempt 1,
	// while keeping HTTP 408 and 429 alive for backoff retries.
	if _, err := relay.DispatchOnce(ctx); err != nil {
		t.Fatalf("DispatchOnce: %v", err)
	}

	store.mu.Lock()
	if !store.dead["perm-wrap"] || store.records["perm-wrap"].Attempts != 1 {
		t.Fatalf("expected perm-wrap dead on attempt 1, dead=%v attempts=%d", store.dead["perm-wrap"], store.records["perm-wrap"].Attempts)
	}
	if !store.dead["perm-http"] || store.records["perm-http"].Attempts != 1 {
		t.Fatalf("expected perm-http dead on attempt 1, dead=%v attempts=%d", store.dead["perm-http"], store.records["perm-http"].Attempts)
	}
	if store.dead["retry-408"] || store.records["retry-408"].Attempts != 1 {
		t.Fatalf("expected retry-408 alive after attempt 1, dead=%v attempts=%d", store.dead["retry-408"], store.records["retry-408"].Attempts)
	}
	if store.dead["retry-429"] || store.records["retry-429"].Attempts != 1 {
		t.Fatalf("expected retry-429 alive after attempt 1, dead=%v attempts=%d", store.dead["retry-429"], store.records["retry-429"].Attempts)
	}
	store.mu.Unlock()

	// Drive remaining attempts for transient 408/429 until MaxAttempts=5 marks them dead.
	for attempt := 2; attempt <= 5; attempt++ {
		time.Sleep(8 * time.Millisecond)
		if _, err := relay.DispatchOnce(ctx); err != nil {
			t.Fatalf("DispatchOnce attempt %d: %v", attempt, err)
		}
	}

	store.mu.Lock()
	if !store.dead["retry-408"] || store.records["retry-408"].Attempts != 5 {
		t.Fatalf("expected retry-408 dead after 5 attempts, dead=%v attempts=%d", store.dead["retry-408"], store.records["retry-408"].Attempts)
	}
	if !store.dead["retry-429"] || store.records["retry-429"].Attempts != 5 {
		t.Fatalf("expected retry-429 dead after 5 attempts, dead=%v attempts=%d", store.dead["retry-429"], store.records["retry-429"].Attempts)
	}
	store.mu.Unlock()
}

func TestRelayRequeueDeadAndUnsupportedStore(t *testing.T) {
	ctx := context.Background()

	// Base Store does not implement DeadLetterStore -> must return ErrDeadLetterUnsupported.
	baseStore := newMemOutboxStore()
	baseRelay, err := xoutbox.NewRelay(xoutbox.Config{
		Store: baseStore,
		Queue: &funcQueue{},
	})
	if err != nil {
		t.Fatalf("NewRelay base: %v", err)
	}
	if _, err := baseRelay.RequeueDead(ctx, "e1"); !errors.Is(err, xoutbox.ErrDeadLetterUnsupported) {
		t.Fatalf("expected ErrDeadLetterUnsupported, got %v", err)
	}

	// DeadLetterStore supports requeueing dead records and publishing cleanly.
	dlStore := &deadLetterMemStore{memOutboxStore: newMemOutboxStore()}
	_ = dlStore.InsertTx(ctx, xoutbox.Record{ID: "dl-1", Subject: "events.replay", Payload: []byte("ok")})

	failOnce := true
	queue := &funcQueue{
		handler: func(_ string) error {
			if failOnce {
				failOnce = false
				return xoutbox.Permanent(errors.New("temporary misconfig"))
			}
			return nil
		},
	}

	relay, err := xoutbox.NewRelay(xoutbox.Config{
		Store: dlStore,
		Queue: queue,
	})
	if err != nil {
		t.Fatalf("NewRelay dl: %v", err)
	}

	if n, err := relay.DispatchOnce(ctx); err != nil || n != 0 {
		t.Fatalf("first DispatchOnce = (%d, %v), want (0, nil)", n, err)
	}
	if !dlStore.dead["dl-1"] {
		t.Fatalf("expected dl-1 to be dead-lettered")
	}

	requeued, err := relay.RequeueDead(ctx, "dl-1")
	if err != nil || requeued != 1 {
		t.Fatalf("RequeueDead = (%d, %v), want (1, nil)", requeued, err)
	}

	published, err := relay.DispatchOnce(ctx)
	if err != nil || published != 1 {
		t.Fatalf("replay DispatchOnce = (%d, %v), want (1, nil)", published, err)
	}
	if !dlStore.published["dl-1"] {
		t.Fatalf("expected dl-1 to be published after RequeueDead")
	}
}
