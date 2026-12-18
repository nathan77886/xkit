package xnats

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"time"

	"github.com/nathan77886/xkit/mq"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

var (
	ErrNilConn         = errors.New("xnats: nil nats connection")
	ErrInvalidSubject  = errors.New("xnats: subject must be non-empty")
	ErrInvalidMaxDeliv = errors.New("xnats: MaxDeliver must be > 0 for JetStream Queue")
)

// SubjectForKey deterministically partitions key across [0..shards-1] using FNV-1a.
func SubjectForKey(prefix string, shards int, key string) string {
	p := strings.TrimRight(strings.TrimSpace(prefix), ".")
	if shards <= 1 {
		return p + ".0"
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	idx := h.Sum64() % uint64(shards)
	return p + "." + strconv.FormatUint(idx, 10)
}

// Broadcast implements mq.Broadcast over Core NATS.
type Broadcast struct {
	conn *nats.Conn
}

// NewBroadcast creates a Core NATS Broadcast adapter.
func NewBroadcast(conn *nats.Conn) (*Broadcast, error) {
	if conn == nil {
		return nil, ErrNilConn
	}
	return &Broadcast{conn: conn}, nil
}

// Publish sends a Core NATS message.
func (b *Broadcast) Publish(_ context.Context, subject string, data []byte, opts ...mq.PublishOption) error {
	if strings.TrimSpace(subject) == "" {
		return ErrInvalidSubject
	}
	po := mq.ApplyPublishOptions(opts...)
	msg := nats.NewMsg(subject)
	msg.Data = data
	if po.MsgID != "" {
		msg.Header.Set("Nats-Msg-Id", po.MsgID)
	}
	for k, v := range po.Headers {
		msg.Header.Set(k, v)
	}
	return b.conn.PublishMsg(msg)
}

// Subscribe registers a Core NATS subscription (queue-group if configured).
func (b *Broadcast) Subscribe(ctx context.Context, subject string, handler mq.HandlerFunc, opts ...mq.SubscribeOption) (mq.Subscription, error) {
	if strings.TrimSpace(subject) == "" {
		return nil, ErrInvalidSubject
	}
	so := mq.ApplySubscribeOptions(opts...)
	cb := func(m *nats.Msg) {
		headers := make(map[string]string, len(m.Header))
		for k := range m.Header {
			headers[k] = m.Header.Get(k)
		}
		_ = handler(ctx, &mq.Message{
			ID:      m.Header.Get("Nats-Msg-Id"),
			Subject: m.Subject,
			Data:    m.Data,
			Headers: headers,
			Attempt: 1,
			SentAt:  time.Now().UTC(),
			ReplyTo: m.Reply,
		})
	}
	var (
		sub *nats.Subscription
		err error
	)
	if so.QueueGroup != "" {
		sub, err = b.conn.QueueSubscribe(subject, so.QueueGroup, cb)
	} else {
		sub, err = b.conn.Subscribe(subject, cb)
	}
	if err != nil {
		return nil, err
	}
	return coreSub{sub: sub}, nil
}

type coreSub struct {
	sub *nats.Subscription
}

func (c coreSub) Unsubscribe() error {
	return c.sub.Unsubscribe()
}

// Queue implements mq.Queue over NATS JetStream with mandatory bounded MaxDeliver.
type Queue struct {
	js     jetstream.JetStream
	stream string
}

// NewQueue creates a JetStream Queue bound to streamName.
func NewQueue(conn *nats.Conn, streamName string) (*Queue, error) {
	if conn == nil {
		return nil, ErrNilConn
	}
	if strings.TrimSpace(streamName) == "" {
		return nil, errors.New("xnats: stream name required")
	}
	js, err := jetstream.New(conn)
	if err != nil {
		return nil, fmt.Errorf("xnats: jetstream: %w", err)
	}
	return &Queue{js: js, stream: streamName}, nil
}

// EnsureStream creates or updates the backing JetStream stream for the given subjects.
func (q *Queue) EnsureStream(ctx context.Context, subjects []string, storage jetstream.StorageType) (jetstream.Stream, error) {
	return q.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     q.stream,
		Subjects: subjects,
		Storage:  storage,
	})
}

// Enqueue publishes a durable message to JetStream.
func (q *Queue) Enqueue(ctx context.Context, subject string, data []byte, opts ...mq.PublishOption) error {
	if strings.TrimSpace(subject) == "" {
		return ErrInvalidSubject
	}
	po := mq.ApplyPublishOptions(opts...)
	msg := nats.NewMsg(subject)
	msg.Data = data
	for k, v := range po.Headers {
		msg.Header.Set(k, v)
	}
	var pubOpts []jetstream.PublishOpt
	if po.MsgID != "" {
		pubOpts = append(pubOpts, jetstream.WithMsgID(po.MsgID))
	}
	_, err := q.js.PublishMsg(ctx, msg, pubOpts...)
	return err
}

// Consume creates a JetStream consumer with explicit ACK/NAK and mandatory MaxDeliver > 0.
func (q *Queue) Consume(ctx context.Context, subject string, handler mq.HandlerFunc, opts ...mq.SubscribeOption) (mq.Subscription, error) {
	if strings.TrimSpace(subject) == "" {
		return nil, ErrInvalidSubject
	}
	so := mq.ApplySubscribeOptions(opts...)
	if so.MaxDeliver <= 0 {
		return nil, ErrInvalidMaxDeliv
	}

	consCfg := jetstream.ConsumerConfig{
		FilterSubject: subject,
		AckPolicy:     jetstream.AckExplicitPolicy,
		MaxDeliver:    so.MaxDeliver,
		AckWait:       so.AckWait,
	}
	if so.Durable != "" {
		consCfg.Durable = so.Durable
	}

	cons, err := q.js.CreateOrUpdateConsumer(ctx, q.stream, consCfg)
	if err != nil {
		return nil, fmt.Errorf("xnats: consumer: %w", err)
	}

	cc, err := cons.Consume(func(msg jetstream.Msg) {
		attempt := 1
		if meta, mErr := msg.Metadata(); mErr == nil && meta != nil {
			attempt = int(meta.NumDelivered)
		}
		headers := make(map[string]string, len(msg.Headers()))
		for k := range msg.Headers() {
			headers[k] = msg.Headers().Get(k)
		}
		err := handler(ctx, &mq.Message{
			ID:      msg.Headers().Get("Nats-Msg-Id"),
			Subject: msg.Subject(),
			Data:    msg.Data(),
			Headers: headers,
			Attempt: attempt,
			SentAt:  time.Now().UTC(),
		})
		if err != nil {
			_ = msg.Nak()
			return
		}
		_ = msg.Ack()
	})
	if err != nil {
		return nil, fmt.Errorf("xnats: consume: %w", err)
	}
	return jsSub{cc: cc}, nil
}

type jsSub struct {
	cc jetstream.ConsumeContext
}

func (j jsSub) Unsubscribe() error {
	j.cc.Stop()
	return nil
}
