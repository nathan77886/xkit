package xrealtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nathan77886/xkit/plugins/xrealtime"
	"github.com/nathan77886/xkit/xctx"
)

type memTransport struct {
	mu       sync.Mutex
	sent     []xrealtime.Frame
	sentCh   chan xrealtime.Frame
	block    chan struct{}
	closed   bool
	closeStr string
}

func newMemTransport() *memTransport {
	return &memTransport{sentCh: make(chan xrealtime.Frame, 64)}
}

func (m *memTransport) ReadFrame() (xrealtime.Frame, error) { return xrealtime.Frame{}, errors.New("eof") }
func (m *memTransport) WriteFrame(f xrealtime.Frame) error {
	if m.block != nil {
		<-m.block
	}
	m.mu.Lock()
	m.sent = append(m.sent, f)
	m.mu.Unlock()
	select {
	case m.sentCh <- f:
	default:
	}
	return nil
}
func (m *memTransport) Close(reason string) error {
	m.mu.Lock()
	m.closed = true
	m.closeStr = reason
	m.mu.Unlock()
	return nil
}

func TestRouterExplicitGenericAndSeal(t *testing.T) {
	r := xrealtime.NewRouter(nil)
	type pingReq struct{ Msg string }
	type pingResp struct{ Echo string }

	xrealtime.Register(r, "ping", func(_ context.Context, _ *xrealtime.Session, req pingReq) (pingResp, error) {
		return pingResp{Echo: req.Msg + "!"}, nil
	})
	r.Seal()

	// Post-seal registration must panic.
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		xrealtime.Register(r, "late", func(_ context.Context, _ *xrealtime.Session, req pingReq) (pingResp, error) {
			return pingResp{}, nil
		})
	}()
	if !panicked {
		t.Fatalf("expected panic on Register after Seal")
	}

	payload, _ := json.Marshal(pingReq{Msg: "hi"})
	respFrame, err := r.Dispatch(context.Background(), nil, xrealtime.Frame{Op: "ping", RequestID: "r1", Payload: payload})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	var out pingResp
	if err := json.Unmarshal(respFrame.Payload, &out); err != nil || out.Echo != "hi!" {
		t.Fatalf("unexpected resp: %+v err=%v", out, err)
	}
}

func TestReconnectBarrierAndSlowClientEviction(t *testing.T) {
	hub := xrealtime.NewHub(xrealtime.HubConfig{NodeID: "gw-1"})
	ctx := context.Background()

	fastTr := newMemTransport()
	fastSess := xrealtime.NewSession("c-fast", xctx.Identity{SubjectID: "u1"}, 1, fastTr, 16)
	_ = hub.Attach(ctx, fastSess)

	slowTr := newMemTransport()
	slowTr.block = make(chan struct{})
	slowSess := xrealtime.NewSession("c-slow", xctx.Identity{SubjectID: "u2"}, 1, slowTr, 1)
	_ = hub.Attach(ctx, slowSess)

	hub.JoinGroup("room-1", slowSess)

	// Start 3-phase reconnect for fastSess
	hub.SubscribePending("room-1", fastSess)

	// Broadcast seq=5 (stale wrt snapshot seq=5) and seq=6 (newer than snapshot)
	hub.BroadcastGroup("room-1", xrealtime.Frame{Op: "delta", Seq: 5, Payload: []byte(`"old"`)})
	hub.BroadcastGroup("room-1", xrealtime.Frame{Op: "delta", Seq: 6, Payload: []byte(`"new"`)})
	// Push extra frames to overflow slowSess queue (capacity 1) without blocking fastSess
	hub.BroadcastGroup("room-1", xrealtime.Frame{Op: "delta", Seq: 7, Payload: []byte(`"new2"`)})
	hub.BroadcastGroup("room-1", xrealtime.Frame{Op: "delta", Seq: 8, Payload: []byte(`"new3"`)})

	// Activate fastSess with snapshot at Seq=5 -> must receive snapshot(5), then delta(6), delta(7), delta(8)
	if err := hub.Activate("room-1", fastSess, xrealtime.Frame{Op: "snapshot", Seq: 5}); err != nil {
		t.Fatalf("Activate: %v", err)
	}

	var received []xrealtime.Frame
	for i := 0; i < 4; i++ {
		select {
		case f := <-fastTr.sentCh:
			received = append(received, f)
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for frame %d", i)
		}
	}
	if received[0].Op != "snapshot" || received[0].Seq != 5 {
		t.Fatalf("first frame must be snapshot seq=5, got %+v", received[0])
	}
	if received[1].Seq != 6 || received[2].Seq != 7 || received[3].Seq != 8 {
		t.Fatalf("unexpected replay sequence: %+v", received)
	}

	// Slow consumer must have been evicted with slow_consumer reason.
	select {
	case <-slowSess.Done():
		if slowSess.CloseReason() != "slow_consumer" {
			t.Fatalf("unexpected close reason: %q", slowSess.CloseReason())
		}
	case <-time.After(time.Second):
		t.Fatalf("expected slow consumer to be evicted")
	}
	close(slowTr.block)
	_ = fastSess.Close("done")
}

func TestGenerationTimerInvalidationAndSignature(t *testing.T) {
	var fired atomic.Int32
	gt := xrealtime.NewGenerationTimer(func(ev xrealtime.TimerEvent) {
		fired.Add(1)
	})
	defer gt.Close()

	// Schedule and bump generation before expiry -> callback must be invalidated.
	gt.Schedule(xrealtime.TimerSpec{ID: "turn", Signature: "r1", Delay: 25 * time.Millisecond})
	gt.BumpGeneration()
	time.Sleep(50 * time.Millisecond)
	if fired.Load() != 0 {
		t.Fatalf("expected 0 firings after BumpGeneration, got %d", fired.Load())
	}

	// Duplicate signature keeps active deadline instead of resetting.
	gt.Schedule(xrealtime.TimerSpec{ID: "turn", Signature: "r2", Delay: 30 * time.Millisecond})
	time.Sleep(15 * time.Millisecond)
	gt.Schedule(xrealtime.TimerSpec{ID: "turn", Signature: "r2", Delay: 300 * time.Millisecond})
	time.Sleep(35 * time.Millisecond)
	if fired.Load() != 1 {
		t.Fatalf("expected original timer to fire without reset, got %d", fired.Load())
	}
}

type counterEngine struct {
	count int
}

func (e *counterEngine) HandleCommand(_ context.Context, subjectID string, cmd xrealtime.Frame) (xrealtime.StepResult, error) {
	e.count++
	b, _ := json.Marshal(map[string]any{"by": subjectID, "count": e.count})
	return xrealtime.StepResult{
		Broadcasts:     []xrealtime.Frame{{Op: "state", Payload: b}},
		BoundaryEvents: []xrealtime.BoundaryEvent{{Type: "incremented", Payload: b}},
	}, nil
}

func (e *counterEngine) OnTimeout(_ context.Context, _ xrealtime.TimerEvent) (xrealtime.StepResult, error) {
	return xrealtime.StepResult{}, nil
}

func (e *counterEngine) BuildSnapshot(viewerID string) (xrealtime.Frame, error) {
	b, _ := json.Marshal(map[string]any{"viewer": viewerID, "count": e.count})
	return xrealtime.Frame{Op: "snapshot", Payload: b}, nil
}

type memSink struct {
	mu     sync.Mutex
	events []xrealtime.BoundaryEvent
}

func (s *memSink) HandleBoundary(_ context.Context, ev xrealtime.BoundaryEvent) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func TestActorSerializationAndWebSocket(t *testing.T) {
	hub := xrealtime.NewHub(xrealtime.HubConfig{NodeID: "gw-1"})
	sink := &memSink{}
	engine := &counterEngine{}

	actor, err := xrealtime.NewActor(xrealtime.ActorConfig{
		ID:     "table-1",
		Engine: engine,
		Hub:    hub,
		Sink:   sink,
	})
	if err != nil {
		t.Fatalf("NewActor: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := actor.Start(ctx); err != nil {
		t.Fatalf("Actor.Start: %v", err)
	}
	defer func() { _ = actor.Stop(context.Background()) }()

	// Spin up real WebSocket server to verify WebSocketTransport end-to-end.
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, uErr := upgrader.Upgrade(w, r, nil)
		if uErr != nil {
			return
		}
		sess := xrealtime.NewSession("ws-1", xctx.Identity{SubjectID: "u1"}, 1, xrealtime.NewWebSocketTransport(conn), 16)
		_ = hub.Attach(ctx, sess)
		_ = actor.Join(ctx, sess)
		<-sess.Done()
		hub.Detach(ctx, sess)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer func() { _ = clientConn.Close() }()

	// Wait briefly for join, then send 5 concurrent commands into the actor mailbox.
	time.Sleep(30 * time.Millisecond)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = actor.Command(ctx, "u1", xrealtime.Frame{Op: "inc"})
		}()
	}
	wg.Wait()

	// Client must receive 5 monotonically sequenced frames 1..5 over WebSocket.
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for wantSeq := uint64(1); wantSeq <= 5; wantSeq++ {
		_, raw, err := clientConn.ReadMessage()
		if err != nil {
			t.Fatalf("ws read %d: %v", wantSeq, err)
		}
		var f xrealtime.Frame
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("unmarshal frame: %v", err)
		}
		if f.Seq != wantSeq {
			t.Fatalf("expected seq %d, got %d", wantSeq, f.Seq)
		}
	}

	sink.mu.Lock()
	evCount := len(sink.events)
	sink.mu.Unlock()
	if evCount != 5 {
		t.Fatalf("expected 5 boundary events, got %d", evCount)
	}
}
