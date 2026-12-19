package xrealtime

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/gorilla/websocket"
	"github.com/nathan77886/xkit/xasync"
	"github.com/nathan77886/xkit/xctx"
)

var (
	ErrSessionClosed = errors.New("xrealtime: session closed")
	ErrSlowConsumer  = errors.New("xrealtime: slow consumer evicted")
)

// Transport abstracts the underlying bidirectional frame connection.
type Transport interface {
	ReadFrame() (Frame, error)
	WriteFrame(Frame) error
	Close(reason string) error
}

// WebSocketTransport adapts *websocket.Conn to Transport using JSON frames.
type WebSocketTransport struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

// NewWebSocketTransport wraps a gorilla/websocket connection.
func NewWebSocketTransport(conn *websocket.Conn) *WebSocketTransport {
	return &WebSocketTransport{conn: conn}
}

func (w *WebSocketTransport) ReadFrame() (Frame, error) {
	_, raw, err := w.conn.ReadMessage()
	if err != nil {
		return Frame{}, err
	}
	var f Frame
	if err := json.Unmarshal(raw, &f); err != nil {
		return Frame{}, err
	}
	return f, nil
}

func (w *WebSocketTransport) WriteFrame(f Frame) error {
	if f.prepared != nil {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.conn.WritePreparedMessage(f.prepared)
	}
	if len(f.RawWire) > 0 {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.conn.WriteMessage(websocket.TextMessage, f.RawWire)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.conn.WriteMessage(websocket.TextMessage, raw)
}

func (w *WebSocketTransport) Close(reason string) error {
	w.mu.Lock()
	_ = w.conn.WriteMessage(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, reason))
	w.mu.Unlock()
	return w.conn.Close()
}

// OnlineBinder tracks active subject->connection bindings across gateway nodes.
type OnlineBinder interface {
	Bind(ctx context.Context, subjectID, connID, nodeID string, epoch int64) (prevConnID, prevNode string, err error)
	Unbind(ctx context.Context, subjectID, connID string, epoch int64) error
}

// Kicker sends a cross-node kick signal to disconnect a superseded session.
type Kicker interface {
	Kick(ctx context.Context, targetNode, subjectID, connID, reason string) error
}

// Session represents one authenticated client connection with bounded outbound backpressure.
type Session struct {
	ID       string
	Identity xctx.Identity
	Epoch    int64

	transport Transport
	sendCh    chan Frame
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
	reason    atomic.Value
}

// NewSession creates a Session with bounded outbound queue capacity.
func NewSession(id string, identity xctx.Identity, epoch int64, transport Transport, sendQueueSize int) *Session {
	if sendQueueSize <= 0 {
		sendQueueSize = 32
	}
	return &Session{
		ID:        id,
		Identity:  identity.Clone(),
		Epoch:     epoch,
		transport: transport,
		sendCh:    make(chan Frame, sendQueueSize),
		closeCh:   make(chan struct{}),
	}
}

// Send enqueues a frame non-blockingly. If the outbound queue is full,
// the slow session is closed immediately to protect peer latency.
func (s *Session) Send(frame Frame) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	case s.sendCh <- frame:
		return nil
	default:
		_ = s.Close("slow_consumer")
		return ErrSlowConsumer
	}
}

// Close closes the session and underlying transport idempotently.
func (s *Session) Close(reason string) error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.reason.Store(reason)
		close(s.closeCh)
		if s.transport != nil {
			err = s.transport.Close(reason)
		}
	})
	return err
}

// CloseReason returns the reason passed to Close, if any.
func (s *Session) CloseReason() string {
	v, _ := s.reason.Load().(string)
	return v
}

// Done returns a channel closed when the session terminates.
func (s *Session) Done() <-chan struct{} { return s.closeCh }

type groupMember struct {
	sess    *Session
	pending bool
	buf     []Frame
}

// Hub manages connected sessions, cross-device epoch kicks, and 3-phase reconnect barriers.
type Hub struct {
	nodeID string
	binder OnlineBinder
	kicker Kicker
	runner *xasync.Runner

	mu       sync.RWMutex
	sessions map[string]*Session
	bySubj   map[string]*Session
	groups   map[string]map[string]*groupMember
}

// HubConfig configures a Hub.
type HubConfig struct {
	NodeID string
	Binder OnlineBinder
	Kicker Kicker
	Runner *xasync.Runner
}

// NewHub constructs a Hub.
func NewHub(cfg HubConfig) *Hub {
	runner := cfg.Runner
	if runner == nil {
		runner = xasync.New()
	}
	return &Hub{
		nodeID:   cfg.NodeID,
		binder:   cfg.Binder,
		kicker:   cfg.Kicker,
		runner:   runner,
		sessions: make(map[string]*Session),
		bySubj:   make(map[string]*Session),
		groups:   make(map[string]map[string]*groupMember),
	}
}

// Attach registers a session, enforces multi-device Epoch kick via OnlineBinder/Kicker,
// and starts its write pump on the Hub's xasync.Runner.
func (h *Hub) Attach(ctx context.Context, sess *Session) error {
	if sess == nil {
		return errors.New("xrealtime: nil session")
	}

	if h.binder != nil && sess.Identity.SubjectID != "" {
		prevConn, prevNode, err := h.binder.Bind(ctx, sess.Identity.SubjectID, sess.ID, h.nodeID, sess.Epoch)
		if err != nil {
			return err
		}
		if prevConn != "" && prevConn != sess.ID {
			if prevNode == "" || prevNode == h.nodeID {
				h.KickLocal(prevConn, "superseded_by_new_login")
			} else if h.kicker != nil {
				_ = h.kicker.Kick(ctx, prevNode, sess.Identity.SubjectID, prevConn, "superseded_by_new_login")
			}
		}
	}

	h.mu.Lock()
	if prev, ok := h.bySubj[sess.Identity.SubjectID]; ok && prev != nil && prev.ID != sess.ID && sess.Identity.SubjectID != "" {
		if sess.Epoch >= prev.Epoch {
			_ = prev.Close("superseded_by_new_login")
			delete(h.sessions, prev.ID)
		}
	}
	h.sessions[sess.ID] = sess
	if sess.Identity.SubjectID != "" {
		h.bySubj[sess.Identity.SubjectID] = sess
	}
	h.mu.Unlock()

	if sess.transport != nil {
		_ = h.runner.Go(ctx, func(context.Context) {
			for {
				select {
				case <-sess.closeCh:
					return
				case frame := <-sess.sendCh:
					if err := sess.transport.WriteFrame(frame); err != nil {
						_ = sess.Close("write_error")
						return
					}
				}
			}
		})
	}
	return nil
}

// Detach removes a session from the Hub and all groups, and unbinds online state.
func (h *Hub) Detach(ctx context.Context, sess *Session) {
	if sess == nil {
		return
	}
	h.mu.Lock()
	delete(h.sessions, sess.ID)
	if cur, ok := h.bySubj[sess.Identity.SubjectID]; ok && cur.ID == sess.ID {
		delete(h.bySubj, sess.Identity.SubjectID)
	}
	for gid, members := range h.groups {
		delete(members, sess.ID)
		if len(members) == 0 {
			delete(h.groups, gid)
		}
	}
	h.mu.Unlock()

	if h.binder != nil && sess.Identity.SubjectID != "" {
		_ = h.binder.Unbind(ctx, sess.Identity.SubjectID, sess.ID, sess.Epoch)
	}
}

// KickLocal closes a local session by connection ID.
func (h *Hub) KickLocal(connID, reason string) {
	h.mu.RLock()
	sess := h.sessions[connID]
	h.mu.RUnlock()
	if sess != nil {
		_ = sess.Close(reason)
	}
}

// JoinGroup adds a session immediately as an active member of groupID.
func (h *Hub) JoinGroup(groupID string, sess *Session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.groups[groupID] == nil {
		h.groups[groupID] = make(map[string]*groupMember)
	}
	h.groups[groupID][sess.ID] = &groupMember{sess: sess, pending: false}
}

// LeaveGroup removes a session from groupID.
func (h *Hub) LeaveGroup(groupID string, sessID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if members := h.groups[groupID]; members != nil {
		delete(members, sessID)
		if len(members) == 0 {
			delete(h.groups, groupID)
		}
	}
}

// SubscribePending starts Phase 1 of the 3-phase race-free reconnect barrier:
// broadcasts to groupID are buffered for sess while its snapshot is built.
func (h *Hub) SubscribePending(groupID string, sess *Session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.groups[groupID] == nil {
		h.groups[groupID] = make(map[string]*groupMember)
	}
	h.groups[groupID][sess.ID] = &groupMember{
		sess:    sess,
		pending: true,
	}
}

// Activate completes Phase 3 of the reconnect barrier:
// delivers snapshot first, replays only buffered frames with Seq > snapshot.Seq,
// and promotes the session to active group delivery.
func (h *Hub) Activate(groupID string, sess *Session, snapshot Frame) error {
	h.mu.Lock()
	members := h.groups[groupID]
	if members == nil {
		h.mu.Unlock()
		return errors.New("xrealtime: group not found for activate")
	}
	m, ok := members[sess.ID]
	if !ok {
		h.mu.Unlock()
		return errors.New("xrealtime: session not subscribed pending")
	}
	buffered := m.buf
	m.buf = nil
	m.pending = false
	h.mu.Unlock()

	if err := sess.Send(snapshot); err != nil {
		return err
	}
	for _, f := range buffered {
		if f.Seq > snapshot.Seq {
			if err := sess.Send(f); err != nil {
				return err
			}
		}
	}
	return nil
}

// BroadcastGroup sends frame to active group members and buffers it for pending reconnecting members.
func (h *Hub) BroadcastGroup(groupID string, frame Frame) {
	h.mu.Lock()
	members := h.groups[groupID]
	if len(members) == 0 {
		h.mu.Unlock()
		return
	}
	var active []*Session
	for _, m := range members {
		if m.pending {
			m.buf = append(m.buf, frame)
		} else {
			active = append(active, m.sess)
		}
	}
	h.mu.Unlock()

	for _, sess := range active {
		_ = sess.Send(frame)
	}
}

// SendToSubject sends a targeted frame to the currently attached session for subjectID.
func (h *Hub) SendToSubject(subjectID string, frame Frame) error {
	h.mu.RLock()
	sess := h.bySubj[subjectID]
	h.mu.RUnlock()
	if sess == nil {
		return ErrSessionClosed
	}
	return sess.Send(frame)
}
