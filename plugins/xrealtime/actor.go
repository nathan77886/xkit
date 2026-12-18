package xrealtime

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/nathan77886/xkit/xasync"
)

var (
	ErrActorClosed  = errors.New("xrealtime: actor closed")
	ErrMailboxFull  = errors.New("xrealtime: actor mailbox full")
	ErrActorExists  = errors.New("xrealtime: actor already exists")
	ErrActorMissing = errors.New("xrealtime: actor not found")
)

// BoundaryEvent is emitted by StateEngine for side-effects persisted outside
// pure state transitions (e.g. admission, settlement, room close).
type BoundaryEvent struct {
	Type    string
	ActorID string
	Seq     uint64
	Payload []byte
}

// BoundarySink handles BoundaryEvents outside the pure StateEngine transition.
type BoundarySink interface {
	HandleBoundary(ctx context.Context, ev BoundaryEvent) error
}

// LeaseAcquirer provides single-active ownership without etcd/Consul.
type LeaseAcquirer interface {
	WithLease(ctx context.Context, key string, ttl time.Duration, fn func(leaseCtx context.Context) error) error
}

// StepResult is the pure data output of a StateEngine transition.
type StepResult struct {
	Broadcasts     []Frame
	Targeted       map[string][]Frame
	NextTimers     []TimerSpec
	BumpGeneration bool
	BoundaryEvents []BoundaryEvent
}

// StateEngine is a pure synchronous in-memory state machine with zero I/O.
type StateEngine interface {
	HandleCommand(ctx context.Context, subjectID string, cmd Frame) (StepResult, error)
	OnTimeout(ctx context.Context, ev TimerEvent) (StepResult, error)
	BuildSnapshot(viewerID string) (Frame, error)
}

type actorMsgKind int

const (
	msgJoin actorMsgKind = iota
	msgLeave
	msgCommand
	msgTimeout
	msgReconnect
)

type actorEnvelope struct {
	kind      actorMsgKind
	ctx       context.Context
	sess      *Session
	subjectID string
	frame     Frame
	timerEv   TimerEvent
	errCh     chan error
}

// Actor serializes all Join, Leave, Command, Timeout, and Reconnect events
// for a single entity on a single-active mailbox loop driven by xasync.Runner.
type Actor struct {
	id       string
	groupID  string
	engine   StateEngine
	hub      *Hub
	sink     BoundarySink
	lease    LeaseAcquirer
	leaseTTL time.Duration
	runner   *xasync.Runner
	timers   *GenerationTimer
	mailbox  chan actorEnvelope

	mu     sync.Mutex
	seq    uint64
	cancel context.CancelFunc
	closed bool
}

// ActorConfig configures an Actor.
type ActorConfig struct {
	ID          string
	GroupID     string
	Engine      StateEngine
	Hub         *Hub
	Sink        BoundarySink
	Lease       LeaseAcquirer
	LeaseTTL    time.Duration
	MailboxSize int
	Runner      *xasync.Runner
}

// NewActor constructs an Actor.
func NewActor(cfg ActorConfig) (*Actor, error) {
	if cfg.ID == "" || cfg.Engine == nil || cfg.Hub == nil {
		return nil, errors.New("xrealtime: Actor requires ID, Engine, and Hub")
	}
	if cfg.GroupID == "" {
		cfg.GroupID = "actor:" + cfg.ID
	}
	if cfg.MailboxSize <= 0 {
		cfg.MailboxSize = 128
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = 10 * time.Second
	}
	runner := cfg.Runner
	if runner == nil {
		runner = xasync.New(xasync.WithConcurrency(1))
	}
	a := &Actor{
		id:       cfg.ID,
		groupID:  cfg.GroupID,
		engine:   cfg.Engine,
		hub:      cfg.Hub,
		sink:     cfg.Sink,
		lease:    cfg.Lease,
		leaseTTL: cfg.LeaseTTL,
		runner:   runner,
		mailbox:  make(chan actorEnvelope, cfg.MailboxSize),
	}
	a.timers = NewGenerationTimer(func(ev TimerEvent) {
		_ = a.enqueue(actorEnvelope{kind: msgTimeout, ctx: context.Background(), timerEv: ev})
	})
	return a, nil
}

// Start launches the single-active actor mailbox loop.
func (a *Actor) Start(ctx context.Context) error {
	a.mu.Lock()
	if a.cancel != nil {
		a.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.mu.Unlock()

	return a.runner.Go(runCtx, func(loopCtx context.Context) {
		if a.lease != nil {
			_ = a.lease.WithLease(loopCtx, "actor_owner:"+a.id, a.leaseTTL, func(leaseCtx context.Context) error {
				a.loop(leaseCtx)
				return nil
			})
			return
		}
		a.loop(loopCtx)
	})
}

// Stop stops the actor loop and timers cleanly.
func (a *Actor) Stop(ctx context.Context) error {
	a.mu.Lock()
	a.closed = true
	cancel := a.cancel
	a.cancel = nil
	a.mu.Unlock()

	a.timers.Close()
	if cancel != nil {
		cancel()
	}
	return a.runner.Close(ctx)
}

// Join adds sess to the actor's group.
func (a *Actor) Join(ctx context.Context, sess *Session) error {
	return a.call(actorEnvelope{kind: msgJoin, ctx: ctx, sess: sess})
}

// Leave removes sess from the actor's group.
func (a *Actor) Leave(ctx context.Context, sess *Session) error {
	return a.call(actorEnvelope{kind: msgLeave, ctx: ctx, sess: sess})
}

// Command submits a client command to the serialized mailbox.
func (a *Actor) Command(ctx context.Context, subjectID string, cmd Frame) error {
	return a.call(actorEnvelope{kind: msgCommand, ctx: ctx, subjectID: subjectID, frame: cmd})
}

// Reconnect executes the 3-phase race-free reconnect barrier:
// 1. SubscribePending (buffer live broadcasts)
// 2. BuildSnapshot (inside serialized actor loop at current Seq)
// 3. Activate (deliver snapshot first, replay only buffered frames with Seq > snapshot.Seq)
func (a *Actor) Reconnect(ctx context.Context, sess *Session) error {
	a.hub.SubscribePending(a.groupID, sess)
	return a.call(actorEnvelope{kind: msgReconnect, ctx: ctx, sess: sess})
}

func (a *Actor) enqueue(env actorEnvelope) error {
	a.mu.Lock()
	closed := a.closed
	a.mu.Unlock()
	if closed {
		return ErrActorClosed
	}
	select {
	case a.mailbox <- env:
		return nil
	default:
		return ErrMailboxFull
	}
}

func (a *Actor) call(env actorEnvelope) error {
	env.errCh = make(chan error, 1)
	if err := a.enqueue(env); err != nil {
		return err
	}
	select {
	case err := <-env.errCh:
		return err
	case <-env.ctx.Done():
		return env.ctx.Err()
	}
}

func (a *Actor) loop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case env := <-a.mailbox:
			err := a.handleEnvelope(ctx, env)
			if env.errCh != nil {
				env.errCh <- err
			}
		}
	}
}

func (a *Actor) handleEnvelope(ctx context.Context, env actorEnvelope) error {
	switch env.kind {
	case msgJoin:
		a.hub.JoinGroup(a.groupID, env.sess)
		return nil
	case msgLeave:
		a.hub.LeaveGroup(a.groupID, env.sess.ID)
		return nil
	case msgReconnect:
		snap, err := a.engine.BuildSnapshot(env.sess.Identity.SubjectID)
		if err != nil {
			a.hub.LeaveGroup(a.groupID, env.sess.ID)
			return err
		}
		snap.Seq = a.seq
		return a.hub.Activate(a.groupID, env.sess, snap)
	case msgCommand:
		res, err := a.engine.HandleCommand(ctx, env.subjectID, env.frame)
		if err != nil {
			return err
		}
		return a.applyResult(ctx, res)
	case msgTimeout:
		if env.timerEv.Generation != a.timers.Generation() {
			return nil
		}
		res, err := a.engine.OnTimeout(ctx, env.timerEv)
		if err != nil {
			return err
		}
		return a.applyResult(ctx, res)
	default:
		return nil
	}
}

func (a *Actor) applyResult(ctx context.Context, res StepResult) error {
	if res.BumpGeneration {
		a.timers.BumpGeneration()
	}
	for _, f := range res.Broadcasts {
		a.seq++
		f.Seq = a.seq
		a.hub.BroadcastGroup(a.groupID, f)
	}
	for subj, frames := range res.Targeted {
		for _, f := range frames {
			a.seq++
			f.Seq = a.seq
			_ = a.hub.SendToSubject(subj, f)
		}
	}
	for _, spec := range res.NextTimers {
		a.timers.Schedule(spec)
	}
	if a.sink != nil {
		for _, ev := range res.BoundaryEvents {
			ev.ActorID = a.id
			ev.Seq = a.seq
			if err := a.sink.HandleBoundary(ctx, ev); err != nil {
				return err
			}
		}
	}
	return nil
}

// ActorHub manages a registry of active Actors by ID.
type ActorHub struct {
	mu     sync.RWMutex
	actors map[string]*Actor
}

// NewActorHub creates an ActorHub.
func NewActorHub() *ActorHub {
	return &ActorHub{actors: make(map[string]*Actor)}
}

// Register adds an Actor to the hub.
func (h *ActorHub) Register(a *Actor) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.actors[a.id]; exists {
		return ErrActorExists
	}
	h.actors[a.id] = a
	return nil
}

// Get looks up an Actor by ID.
func (h *ActorHub) Get(id string) (*Actor, error) {
	h.mu.RLock()
	a, ok := h.actors[id]
	h.mu.RUnlock()
	if !ok {
		return nil, ErrActorMissing
	}
	return a, nil
}

// StopAll stops all registered Actors.
func (h *ActorHub) StopAll(ctx context.Context) error {
	h.mu.Lock()
	list := make([]*Actor, 0, len(h.actors))
	for _, a := range h.actors {
		list = append(list, a)
	}
	h.actors = make(map[string]*Actor)
	h.mu.Unlock()

	var errs []error
	for _, a := range list {
		if err := a.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
