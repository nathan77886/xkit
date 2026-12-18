package xnats_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nathan77886/xkit/mq"
	"github.com/nathan77886/xkit/plugins/xnats"
	"github.com/nathan77886/xkit/plugins/xnats/natsrpc"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

func startEmbeddedNATS(t *testing.T) (*server.Server, *nats.Conn) {
	t.Helper()
	opts := &server.Options{
		Host:      "127.0.0.1",
		Port:      -1,
		JetStream: true,
		StoreDir:  t.TempDir(),
	}
	ns, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(5 * time.Second) {
		t.Fatalf("nats server not ready")
	}
	conn, err := nats.Connect(ns.ClientURL())
	if err != nil {
		ns.Shutdown()
		t.Fatalf("nats.Connect: %v", err)
	}
	t.Cleanup(func() {
		conn.Close()
		ns.Shutdown()
	})
	return ns, conn
}

func TestSubjectForKeyDeterministic(t *testing.T) {
	s1 := xnats.SubjectForKey("orders.cmd", 8, "entity-42")
	s2 := xnats.SubjectForKey("orders.cmd", 8, "entity-42")
	if s1 != s2 {
		t.Fatalf("non-deterministic shard: %s vs %s", s1, s2)
	}
}

func TestBroadcastQueueAndRPC(t *testing.T) {
	_, conn := startEmbeddedNATS(t)
	ctx := context.Background()

	// Broadcast
	b, err := xnats.NewBroadcast(conn)
	if err != nil {
		t.Fatalf("NewBroadcast: %v", err)
	}
	gotCh := make(chan string, 1)
	sub, err := b.Subscribe(ctx, "events.test", func(_ context.Context, msg *mq.Message) error {
		gotCh <- string(msg.Data)
		return nil
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	_ = conn.Flush()

	if err := b.Publish(ctx, "events.test", []byte("hi"), mq.WithMsgID("m1")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	select {
	case v := <-gotCh:
		if v != "hi" {
			t.Fatalf("got %q", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("broadcast timeout")
	}

	// Queue enforces MaxDeliver > 0 and redelivers on error.
	q, err := xnats.NewQueue(conn, "TEST_JOBS")
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	if _, err := q.EnsureStream(ctx, []string{"jobs.>"}, jetstream.MemoryStorage); err != nil {
		t.Fatalf("EnsureStream: %v", err)
	}
	if _, err := q.Consume(ctx, "jobs.work", func(context.Context, *mq.Message) error { return nil }); !errors.Is(err, xnats.ErrInvalidMaxDeliv) {
		t.Fatalf("expected ErrInvalidMaxDeliv, got %v", err)
	}

	var attempts atomic.Int32
	done := make(chan struct{})
	qsub, err := q.Consume(ctx, "jobs.work", func(_ context.Context, msg *mq.Message) error {
		if attempts.Add(1) == 1 {
			return errors.New("transient")
		}
		close(done)
		return nil
	}, mq.WithDurable("worker1"), mq.WithMaxDeliver(3), mq.WithAckWait(500*time.Millisecond))
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	defer func() { _ = qsub.Unsubscribe() }()

	if err := q.Enqueue(ctx, "jobs.work", []byte("payload"), mq.WithMsgID("job-1")); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("queue consume timeout")
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected redelivery, attempts=%d", attempts.Load())
	}

	// natsrpc
	srv, err := natsrpc.NewServer(conn, "rpc-q")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	type addReq struct{ A, B int }
	type addResp struct{ Sum int }
	if err := natsrpc.Handle(srv, "math.add", func(_ context.Context, req addReq) (addResp, error) {
		return addResp{Sum: req.A + req.B}, nil
	}); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_ = conn.Flush()

	cli, err := natsrpc.NewReplyClient[addReq, addResp](conn, 2*time.Second)
	if err != nil {
		t.Fatalf("NewReplyClient: %v", err)
	}
	res, err := cli.Call(ctx, "math.add", addReq{A: 7, B: 5})
	if err != nil || res.Sum != 12 {
		t.Fatalf("Call: %+v err=%v", res, err)
	}
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	// Pending correlation map
	var p natsrpc.Pending[string]
	ch, err := p.Register("c1")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := p.Register("c1"); !errors.Is(err, natsrpc.ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID, got %v", err)
	}
	p.Resolve("c1", "ok")
	if v := <-ch; v != "ok" {
		t.Fatalf("pending got %q", v)
	}
}
