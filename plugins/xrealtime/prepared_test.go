package xrealtime_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nathan77886/xkit/plugins/xrealtime"
	"github.com/nathan77886/xkit/xctx"
)

func TestRawAndPreparedFrameMetadata(t *testing.T) {
	wire := []byte(`{"op":"tick","seq":10,"price":12345}`)

	rawFrame := xrealtime.NewRawFrame("tick", 10, wire)
	if rawFrame.Op != "tick" || rawFrame.Seq != 10 {
		t.Fatalf("unexpected rawFrame metadata: %+v", rawFrame)
	}
	if string(rawFrame.RawWire) != string(wire) {
		t.Fatalf("unexpected RawWire: %q", string(rawFrame.RawWire))
	}
	if rawFrame.PreparedMessage() != nil {
		t.Fatalf("expected nil PreparedMessage on NewRawFrame")
	}

	// RawWire must be excluded from standard JSON marshaling.
	marshaled, err := json.Marshal(rawFrame)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	const wantJSON = `{"op":"tick","seq":10}`
	if string(marshaled) != wantJSON {
		t.Fatalf("json.Marshal(rawFrame) = %s, want %s", string(marshaled), wantJSON)
	}

	// Mutating the caller's slice must not affect the stored RawWire copy.
	wire[0] = 'X'
	if rawFrame.RawWire[0] != '{' {
		t.Fatalf("NewRawFrame aliased caller buffer")
	}
	wire[0] = '{'

	prepFrame, err := xrealtime.NewPreparedFrame("tick", 11, wire)
	if err != nil {
		t.Fatalf("NewPreparedFrame: %v", err)
	}
	if prepFrame.Op != "tick" || prepFrame.Seq != 11 {
		t.Fatalf("unexpected prepFrame metadata: %+v", prepFrame)
	}
	if string(prepFrame.RawWire) != string(wire) {
		t.Fatalf("unexpected RawWire on prepared frame: %q", string(prepFrame.RawWire))
	}
	if prepFrame.PreparedMessage() == nil {
		t.Fatalf("expected non-nil PreparedMessage on NewPreparedFrame")
	}
}

func TestWebSocketBroadcastRawAndPreparedFrames(t *testing.T) {
	hub := xrealtime.NewHub(xrealtime.HubConfig{NodeID: "gw-1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const numClients = 5
	var joined sync.WaitGroup
	joined.Add(numClients)

	var connSeq int
	var connMu sync.Mutex

	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		connMu.Lock()
		connSeq++
		id := fmt.Sprintf("ws-%d", connSeq)
		subj := fmt.Sprintf("sub-%d", connSeq)
		connMu.Unlock()

		sess := xrealtime.NewSession(id, xctx.Identity{SubjectID: subj}, 1, xrealtime.NewWebSocketTransport(conn), 32)
		if err := hub.Attach(ctx, sess); err != nil {
			_ = conn.Close()
			return
		}
		hub.JoinGroup("feed-1", sess)
		joined.Done()
		<-sess.Done()
		hub.Detach(ctx, sess)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	clients := make([]*websocket.Conn, 0, numClients)
	for i := 0; i < numClients; i++ {
		c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial client %d: %v", i, err)
		}
		defer func(conn *websocket.Conn) { _ = conn.Close() }(c)
		clients = append(clients, c)
	}
	joined.Wait()

	rawWire := []byte(`{"op":"tick","seq":1,"v":"raw"}`)
	prepWire := []byte(`{"op":"tick","seq":2,"v":"prepared"}`)

	rawFrame := xrealtime.NewRawFrame("tick", 1, rawWire)
	prepFrame, err := xrealtime.NewPreparedFrame("tick", 2, prepWire)
	if err != nil {
		t.Fatalf("NewPreparedFrame: %v", err)
	}
	// Clear RawWire on prepFrame to prove WriteFrame uses WritePreparedMessage
	// rather than falling back to RawWire or json.Marshal.
	prepFrame.RawWire = nil

	// Broadcast both frames concurrently with readers to exercise -race.
	hub.BroadcastGroup("feed-1", rawFrame)
	hub.BroadcastGroup("feed-1", prepFrame)

	var readWG sync.WaitGroup
	errCh := make(chan error, numClients)
	for idx, c := range clients {
		readWG.Add(1)
		go func(i int, conn *websocket.Conn) {
			defer readWG.Done()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

			msgType1, got1, err := conn.ReadMessage()
			if err != nil {
				errCh <- fmt.Errorf("client %d read 1: %w", i, err)
				return
			}
			if msgType1 != websocket.TextMessage || string(got1) != string(rawWire) {
				errCh <- fmt.Errorf("client %d msg1 = (%d, %q), want (%d, %q)", i, msgType1, string(got1), websocket.TextMessage, string(rawWire))
				return
			}

			msgType2, got2, err := conn.ReadMessage()
			if err != nil {
				errCh <- fmt.Errorf("client %d read 2: %w", i, err)
				return
			}
			if msgType2 != websocket.TextMessage || string(got2) != string(prepWire) {
				errCh <- fmt.Errorf("client %d msg2 = (%d, %q), want (%d, %q)", i, msgType2, string(got2), websocket.TextMessage, string(prepWire))
				return
			}
		}(idx, c)
	}
	readWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestReconnectBarrierWithRawAndPreparedFrames(t *testing.T) {
	hub := xrealtime.NewHub(xrealtime.HubConfig{NodeID: "gw-1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan *xrealtime.Session, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		sess := xrealtime.NewSession("ws-reconn", xctx.Identity{SubjectID: "u-reconn"}, 1, xrealtime.NewWebSocketTransport(conn), 32)
		_ = hub.Attach(ctx, sess)
		hub.SubscribePending("feed-reconn", sess)
		ready <- sess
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

	sess := <-ready

	staleRaw := xrealtime.NewRawFrame("tick", 5, []byte(`{"op":"tick","seq":5,"stale":true}`))
	freshRaw := xrealtime.NewRawFrame("tick", 6, []byte(`{"op":"tick","seq":6,"kind":"raw"}`))
	freshPrep, err := xrealtime.NewPreparedFrame("tick", 7, []byte(`{"op":"tick","seq":7,"kind":"prepared"}`))
	if err != nil {
		t.Fatalf("NewPreparedFrame: %v", err)
	}

	hub.BroadcastGroup("feed-reconn", staleRaw)
	hub.BroadcastGroup("feed-reconn", freshRaw)
	hub.BroadcastGroup("feed-reconn", freshPrep)

	snapWire := []byte(`{"op":"snapshot","seq":5}`)
	snapFrame, err := xrealtime.NewPreparedFrame("snapshot", 5, snapWire)
	if err != nil {
		t.Fatalf("NewPreparedFrame snapshot: %v", err)
	}
	if err := hub.Activate("feed-reconn", sess, snapFrame); err != nil {
		t.Fatalf("Activate: %v", err)
	}

	want := []string{
		string(snapWire),
		`{"op":"tick","seq":6,"kind":"raw"}`,
		`{"op":"tick","seq":7,"kind":"prepared"}`,
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i, w := range want {
		_, got, err := clientConn.ReadMessage()
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if string(got) != w {
			t.Fatalf("frame %d = %q, want %q", i, string(got), w)
		}
	}
}
