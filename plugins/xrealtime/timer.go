package xrealtime

import (
	"sync"
	"time"
)

// TimerSpec defines a logical timer requested by a StateEngine.
// If a timer with the same ID and Signature is already active, its deadline is preserved.
type TimerSpec struct {
	ID        string
	Signature string
	Delay     time.Duration
	Payload   []byte
}

// TimerEvent is delivered when a valid generation timer expires.
type TimerEvent struct {
	ID         string
	Signature  string
	Generation uint64
	Payload    []byte
}

type activeTimer struct {
	signature string
	gen       uint64
	timer     *time.Timer
}

// GenerationTimer centralizes actor timers. Calling BumpGeneration invalidates
// all pending callbacks from earlier rounds/generations.
type GenerationTimer struct {
	onFire func(TimerEvent)

	mu     sync.Mutex
	gen    uint64
	closed bool
	timers map[string]*activeTimer
}

// NewGenerationTimer creates a GenerationTimer that invokes onFire for valid expirations.
func NewGenerationTimer(onFire func(TimerEvent)) *GenerationTimer {
	return &GenerationTimer{
		onFire: onFire,
		timers: make(map[string]*activeTimer),
	}
}

// Generation returns the current active generation number.
func (g *GenerationTimer) Generation() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// BumpGeneration increments the generation and stops all pending timers from earlier generations.
func (g *GenerationTimer) BumpGeneration() uint64 {
	g.mu.Lock()
	g.gen++
	next := g.gen
	for id, at := range g.timers {
		at.timer.Stop()
		delete(g.timers, id)
	}
	g.mu.Unlock()
	return next
}

// Schedule registers or replaces a timer. If an active timer with the same ID and
// non-empty Signature already exists in the current generation, its deadline is kept.
func (g *GenerationTimer) Schedule(spec TimerSpec) {
	if spec.ID == "" || spec.Delay < 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	if cur, ok := g.timers[spec.ID]; ok {
		if cur.gen == g.gen && spec.Signature != "" && cur.signature == spec.Signature {
			return
		}
		cur.timer.Stop()
	}

	gen := g.gen
	payload := append([]byte(nil), spec.Payload...)
	t := time.AfterFunc(spec.Delay, func() {
		g.mu.Lock()
		if g.closed || g.gen != gen {
			g.mu.Unlock()
			return
		}
		cur, ok := g.timers[spec.ID]
		if !ok || cur.gen != gen || cur.signature != spec.Signature {
			g.mu.Unlock()
			return
		}
		delete(g.timers, spec.ID)
		onFire := g.onFire
		g.mu.Unlock()

		if onFire != nil {
			onFire(TimerEvent{
				ID:         spec.ID,
				Signature:  spec.Signature,
				Generation: gen,
				Payload:    payload,
			})
		}
	})
	g.timers[spec.ID] = &activeTimer{
		signature: spec.Signature,
		gen:       gen,
		timer:     t,
	}
}

// Cancel stops and removes a single timer by ID.
func (g *GenerationTimer) Cancel(id string) {
	g.mu.Lock()
	if cur, ok := g.timers[id]; ok {
		cur.timer.Stop()
		delete(g.timers, id)
	}
	g.mu.Unlock()
}

// Close stops all pending timers and prevents future scheduling.
func (g *GenerationTimer) Close() {
	g.mu.Lock()
	g.closed = true
	for id, at := range g.timers {
		at.timer.Stop()
		delete(g.timers, id)
	}
	g.mu.Unlock()
}
