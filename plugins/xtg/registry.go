package xtg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nathan77886/xkit/xcrypto"
)

var (
	ErrUnknownRoute = errors.New("xtg: route not registered")
	ErrBotNotFound  = errors.New("xtg: bot not found")
)

// PendingState tracks multi-step conversational user input in KV.
type PendingState struct {
	Action  string
	Payload []byte
}

// PendingStore persists per-user pending interactive flows in KV.
type PendingStore interface {
	Get(ctx context.Context, botID string, userID int64) (PendingState, bool, error)
	Set(ctx context.Context, botID string, userID int64, state PendingState, ttl time.Duration) error
	Delete(ctx context.Context, botID string, userID int64) error
}

// Update is a normalized bot update envelope passed to handlers.
type Update struct {
	BotID        string
	ChatID       int64
	ChatType     string // "private", "group", "supergroup", "channel"
	UserID       int64
	MessageID    int64
	Command      string
	Text         string
	CallbackData string
	EventType    string
}

// HandlerFunc handles a normalized bot update.
type HandlerFunc func(ctx context.Context, u Update) error

// Module explicitly registers its commands, callbacks, pending actions, and events.
type Module interface {
	Name() string
	Register(r *Registry) error
}

// CallbackSpec declares a callback route and its worst-case sample payload for test-time validation.
type CallbackSpec struct {
	Route           string
	MaxSampleParams []string
}

// Registry provides explicit table-driven routing with test-time callback budget
// and route completeness verification.
type Registry struct {
	codec CallbackCodec

	mu        sync.RWMutex
	modules   map[string]struct{}
	commands  map[string]HandlerFunc
	callbacks map[string]HandlerFunc
	pending   map[string]HandlerFunc
	events    map[string]HandlerFunc
	specs     []CallbackSpec
}

// NewRegistry creates a new bot route Registry.
func NewRegistry(codec CallbackCodec) *Registry {
	return &Registry{
		codec:     codec,
		modules:   make(map[string]struct{}),
		commands:  make(map[string]HandlerFunc),
		callbacks: make(map[string]HandlerFunc),
		pending:   make(map[string]HandlerFunc),
		events:    make(map[string]HandlerFunc),
	}
}

// RegisterModule registers a Module explicitly, rejecting duplicate module names.
func (r *Registry) RegisterModule(m Module) error {
	if m == nil || strings.TrimSpace(m.Name()) == "" {
		return errors.New("xtg: invalid module")
	}
	r.mu.Lock()
	if _, dup := r.modules[m.Name()]; dup {
		r.mu.Unlock()
		return fmt.Errorf("xtg: duplicate module %q", m.Name())
	}
	r.modules[m.Name()] = struct{}{}
	r.mu.Unlock()
	return m.Register(r)
}

func (r *Registry) HandleCommand(cmd string, fn HandlerFunc) error {
	return registerMap(&r.mu, r.commands, "command", strings.TrimPrefix(strings.TrimSpace(cmd), "/"), fn)
}

func (r *Registry) HandleCallback(route string, fn HandlerFunc, maxSampleParams ...string) error {
	if err := registerMap(&r.mu, r.callbacks, "callback", strings.TrimSpace(route), fn); err != nil {
		return err
	}
	r.mu.Lock()
	r.specs = append(r.specs, CallbackSpec{Route: strings.TrimSpace(route), MaxSampleParams: maxSampleParams})
	r.mu.Unlock()
	return nil
}

func (r *Registry) HandlePending(action string, fn HandlerFunc) error {
	return registerMap(&r.mu, r.pending, "pending", strings.TrimSpace(action), fn)
}

func (r *Registry) HandleEvent(eventType string, fn HandlerFunc) error {
	return registerMap(&r.mu, r.events, "event", strings.TrimSpace(eventType), fn)
}

// DeclareCallbackSpec registers an additional callback route expectation (e.g. from UI buttons)
// to verify handler registration completeness and 64-byte budget in ValidateRoutes().
func (r *Registry) DeclareCallbackSpec(spec CallbackSpec) {
	r.mu.Lock()
	r.specs = append(r.specs, spec)
	r.mu.Unlock()
}

// ValidateRoutes enforces that every declared callback route has a registered handler
// and fits within Telegram's 64-byte callback_data budget.
func (r *Registry) ValidateRoutes() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, spec := range r.specs {
		if _, ok := r.callbacks[spec.Route]; !ok {
			return fmt.Errorf("%w: callback route %q has no handler", ErrUnknownRoute, spec.Route)
		}
		if _, err := r.codec.Encode(spec.Route, spec.MaxSampleParams...); err != nil {
			return fmt.Errorf("xtg: callback route %q budget check failed: %w", spec.Route, err)
		}
	}
	return nil
}

func (r *Registry) DispatchCommand(ctx context.Context, u Update) error {
	return dispatchMap(&r.mu, r.commands, strings.TrimPrefix(u.Command, "/"), ctx, u)
}

func (r *Registry) DispatchCallback(ctx context.Context, u Update) error {
	route, _, err := r.codec.Decode(u.CallbackData)
	if err != nil {
		return err
	}
	return dispatchMap(&r.mu, r.callbacks, route, ctx, u)
}

func (r *Registry) DispatchPending(ctx context.Context, action string, u Update) error {
	return dispatchMap(&r.mu, r.pending, action, ctx, u)
}

func (r *Registry) DispatchEvent(ctx context.Context, u Update) error {
	return dispatchMap(&r.mu, r.events, u.EventType, ctx, u)
}

func registerMap(mu *sync.RWMutex, m map[string]HandlerFunc, kind, key string, fn HandlerFunc) error {
	if key == "" || fn == nil {
		return fmt.Errorf("xtg: invalid %s registration", kind)
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := m[key]; dup {
		return fmt.Errorf("xtg: duplicate %s %q", kind, key)
	}
	m[key] = fn
	return nil
}

func dispatchMap(mu *sync.RWMutex, m map[string]HandlerFunc, key string, ctx context.Context, u Update) error {
	mu.RLock()
	fn, ok := m[key]
	mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownRoute, key)
	}
	return fn(ctx, u)
}

// EditTarget describes an in-place message update request.
type EditTarget struct {
	ChatID       int64
	MessageID    int64
	HasMedia     bool
	WantMediaURL string
	Text         string
	Buttons      [][]Button
}

// MessageEditor abstracts Telegram edit APIs for EditInPlace.
type MessageEditor interface {
	EditText(ctx context.Context, chatID, messageID int64, text string, buttons [][]Button) error
	EditCaption(ctx context.Context, chatID, messageID int64, caption string, buttons [][]Button) error
	EditMedia(ctx context.Context, chatID, messageID int64, mediaURL, caption string, buttons [][]Button) error
	DeleteAndSend(ctx context.Context, chatID, oldMessageID int64, mediaURL, text string, buttons [][]Button) error
}

// EditInPlace updates a Telegram message in place, handling text/caption/media transitions
// and treating "message is not modified" as idempotent success.
func EditInPlace(ctx context.Context, editor MessageEditor, target EditTarget) error {
	if editor == nil {
		return errors.New("xtg: nil message editor")
	}
	var err error
	switch {
	case target.HasMedia && target.WantMediaURL != "":
		err = editor.EditMedia(ctx, target.ChatID, target.MessageID, target.WantMediaURL, target.Text, target.Buttons)
	case target.HasMedia && target.WantMediaURL == "":
		err = editor.EditCaption(ctx, target.ChatID, target.MessageID, target.Text, target.Buttons)
	case !target.HasMedia && target.WantMediaURL != "":
		err = editor.DeleteAndSend(ctx, target.ChatID, target.MessageID, target.WantMediaURL, target.Text, target.Buttons)
	default:
		err = editor.EditText(ctx, target.ChatID, target.MessageID, target.Text, target.Buttons)
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "message is not modified") {
		return nil
	}
	return err
}

// BotConfig describes one bot entry for BotPool hot-reloading.
type BotConfig struct {
	ID             string
	EncryptedToken string
	PlainToken     string
	WebhookSecret  string
}

// BotClient represents a resolved bot credential/client entry in BotPool.
type BotClient struct {
	ID            string
	Token         string
	WebhookSecret string
}

// BotPool manages hot-reloadable multi-bot clients with optional KeyRing token decryption.
type BotPool struct {
	keyring *xcrypto.KeyRing

	mu   sync.RWMutex
	bots map[string]*BotClient
}

// NewBotPool creates a BotPool (keyring may be nil when PlainToken is used).
func NewBotPool(keyring *xcrypto.KeyRing) *BotPool {
	return &BotPool{
		keyring: keyring,
		bots:    make(map[string]*BotClient),
	}
}

// Reload atomically replaces the active bot map from configs.
func (p *BotPool) Reload(configs []BotConfig) error {
	next := make(map[string]*BotClient, len(configs))
	for _, cfg := range configs {
		if strings.TrimSpace(cfg.ID) == "" {
			return errors.New("xtg: bot config missing ID")
		}
		tok := cfg.PlainToken
		if cfg.EncryptedToken != "" {
			if p.keyring == nil {
				return fmt.Errorf("xtg: bot %q requires keyring to decrypt token", cfg.ID)
			}
			pt, err := p.keyring.Decrypt(cfg.EncryptedToken)
			if err != nil {
				return fmt.Errorf("xtg: decrypt bot %q token: %w", cfg.ID, err)
			}
			tok = string(pt)
		}
		if tok == "" {
			return fmt.Errorf("xtg: bot %q missing token", cfg.ID)
		}
		next[cfg.ID] = &BotClient{
			ID:            cfg.ID,
			Token:         tok,
			WebhookSecret: cfg.WebhookSecret,
		}
	}

	p.mu.Lock()
	p.bots = next
	p.mu.Unlock()
	return nil
}

// Get returns a bot client by ID.
func (p *BotPool) Get(botID string) (*BotClient, error) {
	p.mu.RLock()
	b, ok := p.bots[botID]
	p.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrBotNotFound, botID)
	}
	return b, nil
}
