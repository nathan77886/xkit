package xrealtime

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

var (
	ErrUnknownOp    = errors.New("xrealtime: unknown op")
	ErrRouterSealed = errors.New("xrealtime: router is sealed")
)

type rawHandler func(ctx context.Context, sess *Session, frame Frame) (*Frame, error)

// Router provides explicit, zero-reflection generic op dispatch.
// Call Register[Req, Resp] during startup and Seal() before serving traffic.
type Router struct {
	codec Codec

	mu       sync.RWMutex
	sealed   bool
	handlers map[string]rawHandler
}

// NewRouter creates a Router with the given Codec (defaults to JSONCodec).
func NewRouter(codec Codec) *Router {
	if codec == nil {
		codec = JSONCodec{}
	}
	return &Router{
		codec:    codec,
		handlers: make(map[string]rawHandler),
	}
}

// Register binds a strongly-typed handler to op.
// Panics on empty op, duplicate op, nil handler, or registration after Seal().
func Register[Req any, Resp any](r *Router, op string, fn func(ctx context.Context, sess *Session, req Req) (Resp, error)) {
	if r == nil {
		panic("xrealtime: nil router")
	}
	if op == "" {
		panic("xrealtime: empty op")
	}
	if fn == nil {
		panic("xrealtime: nil handler for op " + op)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sealed {
		panic("xrealtime: cannot register op " + op + " after Seal()")
	}
	if _, dup := r.handlers[op]; dup {
		panic("xrealtime: duplicate op " + op)
	}

	codec := r.codec
	r.handlers[op] = func(ctx context.Context, sess *Session, frame Frame) (*Frame, error) {
		var req Req
		if len(frame.Payload) > 0 {
			if err := codec.Unmarshal(frame.Payload, &req); err != nil {
				return nil, fmt.Errorf("xrealtime: decode %s: %w", op, err)
			}
		}
		resp, err := fn(ctx, sess, req)
		if err != nil {
			return nil, err
		}
		payload, err := codec.Marshal(resp)
		if err != nil {
			return nil, fmt.Errorf("xrealtime: encode %s: %w", op, err)
		}
		return &Frame{
			Op:        op + ".resp",
			RequestID: frame.RequestID,
			Payload:   payload,
		}, nil
	}
}

// Seal freezes the router so subsequent Register calls panic.
func (r *Router) Seal() {
	r.mu.Lock()
	r.sealed = true
	r.mu.Unlock()
}

// Dispatch invokes the registered handler for frame.Op.
func (r *Router) Dispatch(ctx context.Context, sess *Session, frame Frame) (*Frame, error) {
	r.mu.RLock()
	h, ok := r.handlers[frame.Op]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownOp, frame.Op)
	}
	return h(ctx, sess, frame)
}
