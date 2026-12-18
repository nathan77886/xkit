package natsrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
)

var (
	ErrDuplicateID = errors.New("natsrpc: duplicate correlation id")
	ErrNilConn     = errors.New("natsrpc: nil nats connection")
)

// Pending is a zero-value usable correlation map for tracking in-flight async replies.
type Pending[T any] struct {
	mu    sync.Mutex
	items map[string]chan T
}

// Register creates a buffered reply channel for id. Returns ErrDuplicateID on collision.
func (p *Pending[T]) Register(id string) (<-chan T, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.items == nil {
		p.items = make(map[string]chan T)
	}
	if _, exists := p.items[id]; exists {
		return nil, fmt.Errorf("%w: %s", ErrDuplicateID, id)
	}
	ch := make(chan T, 1)
	p.items[id] = ch
	return ch, nil
}

// Resolve delivers val to the waiter for id and removes the entry.
func (p *Pending[T]) Resolve(id string, val T) bool {
	p.mu.Lock()
	ch, ok := p.items[id]
	if ok {
		delete(p.items, id)
	}
	p.mu.Unlock()
	if !ok {
		return false
	}
	ch <- val
	close(ch)
	return true
}

// Cancel removes id and closes its channel without delivering a value.
func (p *Pending[T]) Cancel(id string) {
	p.mu.Lock()
	ch, ok := p.items[id]
	if ok {
		delete(p.items, id)
	}
	p.mu.Unlock()
	if ok {
		close(ch)
	}
}

type rpcEnvelope struct {
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// Server registers explicit typed request-reply handlers on a NATS connection.
type Server struct {
	conn  *nats.Conn
	group string
	drain *DrainGroup
}

// NewServer constructs a Server.
func NewServer(conn *nats.Conn, queueGroup string) (*Server, error) {
	if conn == nil {
		return nil, ErrNilConn
	}
	return &Server{
		conn:  conn,
		group: queueGroup,
		drain: &DrainGroup{},
	}, nil
}

// Handle registers a strongly-typed JSON RPC handler on subject.
func Handle[Req any, Resp any](s *Server, subject string, fn func(ctx context.Context, req Req) (Resp, error)) error {
	cb := func(m *nats.Msg) {
		var req Req
		var env rpcEnvelope
		if len(m.Data) > 0 {
			if err := json.Unmarshal(m.Data, &req); err != nil {
				env.Error = "invalid request: " + err.Error()
				raw, _ := json.Marshal(env)
				_ = m.Respond(raw)
				return
			}
		}
		resp, err := fn(context.Background(), req)
		if err != nil {
			env.Error = err.Error()
		} else {
			payload, mErr := json.Marshal(resp)
			if mErr != nil {
				env.Error = mErr.Error()
			} else {
				env.Payload = payload
			}
		}
		raw, _ := json.Marshal(env)
		_ = m.Respond(raw)
	}

	var (
		sub *nats.Subscription
		err error
	)
	if s.group != "" {
		sub, err = s.conn.QueueSubscribe(subject, s.group, cb)
	} else {
		sub, err = s.conn.Subscribe(subject, cb)
	}
	if err != nil {
		return err
	}
	s.drain.Add(sub)
	return nil
}

// Drain drains all subscriptions registered on the server.
func (s *Server) Drain(ctx context.Context) error {
	return s.drain.Drain(ctx)
}

// ReplyClient sends typed JSON request-reply RPCs over NATS.
type ReplyClient[Req any, Resp any] struct {
	conn           *nats.Conn
	defaultTimeout time.Duration
}

// NewReplyClient creates a typed ReplyClient.
func NewReplyClient[Req any, Resp any](conn *nats.Conn, defaultTimeout time.Duration) (*ReplyClient[Req, Resp], error) {
	if conn == nil {
		return nil, ErrNilConn
	}
	if defaultTimeout <= 0 {
		defaultTimeout = 5 * time.Second
	}
	return &ReplyClient[Req, Resp]{
		conn:           conn,
		defaultTimeout: defaultTimeout,
	}, nil
}

// Call invokes subject with req and decodes Resp.
func (c *ReplyClient[Req, Resp]) Call(ctx context.Context, subject string, req Req) (Resp, error) {
	var zero Resp
	rawReq, err := json.Marshal(req)
	if err != nil {
		return zero, err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.defaultTimeout)
		defer cancel()
	}
	msg, err := c.conn.RequestWithContext(ctx, subject, rawReq)
	if err != nil {
		return zero, err
	}
	var env rpcEnvelope
	if err := json.Unmarshal(msg.Data, &env); err != nil {
		return zero, err
	}
	if env.Error != "" {
		return zero, errors.New(env.Error)
	}
	var resp Resp
	if len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, &resp); err != nil {
			return zero, err
		}
	}
	return resp, nil
}

// Drainable represents a NATS subscription or resource that can be drained.
type Drainable interface {
	Drain() error
}

// DrainGroup coordinates graceful draining of multiple NATS subscriptions.
type DrainGroup struct {
	mu    sync.Mutex
	items []Drainable
}

// Add registers a Drainable resource.
func (g *DrainGroup) Add(d Drainable) {
	if d == nil {
		return
	}
	g.mu.Lock()
	g.items = append(g.items, d)
	g.mu.Unlock()
}

// Drain drains all registered resources in reverse order.
func (g *DrainGroup) Drain(ctx context.Context) error {
	g.mu.Lock()
	items := append([]Drainable(nil), g.items...)
	g.items = nil
	g.mu.Unlock()

	var errs []error
	for i := len(items) - 1; i >= 0; i-- {
		if ctx != nil && ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if err := items[i].Drain(); err != nil && !errors.Is(err, nats.ErrConnectionClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
