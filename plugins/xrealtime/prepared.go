package xrealtime

import (
	"bytes"

	"github.com/gorilla/websocket"
)

// NewRawFrame constructs a Frame carrying an immutable copy of pre-encoded
// complete wire bytes.
//
// WebSocketTransport.WriteFrame writes RawWire directly without running
// json.Marshal per subscriber (marshal-free). Seq is still retained on the
// Frame in memory so Hub.SubscribePending -> Activate sequence filtering
// (f.Seq > snapshot.Seq) works seamlessly. Ideal for Hub.BroadcastGroup feeds
// or StateEngine outputs that manage their own wire payload; note that
// Actor.applyResult updates Frame.Seq in memory without rewriting opaque
// RawWire bytes.
func NewRawFrame(op string, seq uint64, rawWire []byte) Frame {
	return Frame{
		Op:      op,
		Seq:     seq,
		RawWire: bytes.Clone(rawWire),
	}
}

// NewPreparedFrame pre-builds a gorilla/websocket PreparedMessage once from
// an immutable copy of rawWire and attaches both RawWire and the cached
// PreparedMessage to the returned Frame.
//
// When broadcast via Hub.BroadcastGroup to many WebSocket subscribers,
// WebSocketTransport.WriteFrame uses WritePreparedMessage for zero-copy
// fan-out (no per-connection json.Marshal or frame buffer allocation), while
// still participating in Hub.SubscribePending -> Activate sequence filtering.
// Like NewRawFrame, Actor.applyResult does not rewrite the pre-built wire
// payload.
func NewPreparedFrame(op string, seq uint64, rawWire []byte) (Frame, error) {
	cloned := bytes.Clone(rawWire)
	pm, err := websocket.NewPreparedMessage(websocket.TextMessage, cloned)
	if err != nil {
		return Frame{}, err
	}
	return Frame{
		Op:       op,
		Seq:      seq,
		RawWire:  cloned,
		prepared: pm,
	}, nil
}

// PreparedMessage returns the cached WebSocket PreparedMessage attached to f,
// or nil if f was not created with NewPreparedFrame.
func (f Frame) PreparedMessage() *websocket.PreparedMessage {
	return f.prepared
}
