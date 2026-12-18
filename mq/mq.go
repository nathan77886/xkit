package mq

import (
	"context"
	"time"
)

// Message is the provider-neutral envelope exchanged over Broadcast or Queue.
type Message struct {
	ID       string
	Subject  string
	Data     []byte
	Headers  map[string]string
	Attempt  int
	SentAt   time.Time
	ReplyTo  string
}

// HandlerFunc processes a received message. Returning a non-nil error signals
// delivery failure (e.g. NAK / retry on Queue).
type HandlerFunc func(ctx context.Context, msg *Message) error

// PublishOptions holds provider-neutral publish settings.
type PublishOptions struct {
	MsgID   string
	Headers map[string]string
}

// PublishOption mutates PublishOptions.
type PublishOption func(*PublishOptions)

// WithMsgID attaches an idempotency / deduplication message ID.
func WithMsgID(id string) PublishOption {
	return func(o *PublishOptions) {
		o.MsgID = id
	}
}

// WithHeaders attaches key-value headers to the published message.
func WithHeaders(headers map[string]string) PublishOption {
	return func(o *PublishOptions) {
		if len(headers) == 0 {
			return
		}
		if o.Headers == nil {
			o.Headers = make(map[string]string, len(headers))
		}
		for k, v := range headers {
			o.Headers[k] = v
		}
	}
}

// ApplyPublishOptions evaluates PublishOption functions into PublishOptions.
func ApplyPublishOptions(opts ...PublishOption) PublishOptions {
	var out PublishOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&out)
		}
	}
	return out
}

// SubscribeOptions configures a subscription.
// Queue implementations require MaxDeliver > 0 for bounded redelivery.
type SubscribeOptions struct {
	Durable     string
	QueueGroup  string
	MaxDeliver  int
	AckWait     time.Duration
	Concurrency int
}

// SubscribeOption mutates SubscribeOptions.
type SubscribeOption func(*SubscribeOptions)

// WithDurable sets a durable consumer name.
func WithDurable(name string) SubscribeOption {
	return func(o *SubscribeOptions) {
		o.Durable = name
	}
}

// WithQueueGroup sets the load-balancing queue group name.
func WithQueueGroup(group string) SubscribeOption {
	return func(o *SubscribeOptions) {
		o.QueueGroup = group
	}
}

// WithMaxDeliver sets the bounded maximum redelivery attempts (must be > 0 for Queue).
func WithMaxDeliver(n int) SubscribeOption {
	return func(o *SubscribeOptions) {
		o.MaxDeliver = n
	}
}

// WithAckWait sets the acknowledgment timeout before redelivery.
func WithAckWait(d time.Duration) SubscribeOption {
	return func(o *SubscribeOptions) {
		o.AckWait = d
	}
}

// WithConcurrency sets the per-subscription handler concurrency.
func WithConcurrency(n int) SubscribeOption {
	return func(o *SubscribeOptions) {
		o.Concurrency = n
	}
}

// ApplySubscribeOptions evaluates SubscribeOption functions into SubscribeOptions.
func ApplySubscribeOptions(opts ...SubscribeOption) SubscribeOptions {
	out := SubscribeOptions{
		AckWait:     30 * time.Second,
		Concurrency: 1,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&out)
		}
	}
	return out
}

// Subscription represents an active subscription that can be drained/closed.
type Subscription interface {
	Unsubscribe() error
}

// Broadcast provides ephemeral fan-out pub/sub semantics.
type Broadcast interface {
	Publish(ctx context.Context, subject string, data []byte, opts ...PublishOption) error
	Subscribe(ctx context.Context, subject string, handler HandlerFunc, opts ...SubscribeOption) (Subscription, error)
}

// Queue provides durable, acknowledged, bounded-redelivery work queue semantics.
type Queue interface {
	Enqueue(ctx context.Context, subject string, data []byte, opts ...PublishOption) error
	Consume(ctx context.Context, subject string, handler HandlerFunc, opts ...SubscribeOption) (Subscription, error)
}
