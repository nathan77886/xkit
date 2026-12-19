package xrealtime

import (
	"encoding/json"

	"github.com/gorilla/websocket"
)

// Frame is the wire-level realtime message envelope.
//
// For high-frequency fan-out (e.g., Hub.BroadcastGroup feeds or StateEngine
// outputs that manage their own wire payload), callers can attach RawWire via
// NewRawFrame or a pre-built WebSocket frame via NewPreparedFrame to avoid
// per-subscriber JSON marshaling while preserving Seq for Hub.SubscribePending
// -> Activate sequence filtering.
type Frame struct {
	Op        string `json:"op"`
	Seq       uint64 `json:"seq,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Payload   []byte `json:"payload,omitempty"`
	Error     string `json:"error,omitempty"`

	// RawWire holds optional pre-encoded complete wire message bytes ready to
	// send as-is over the transport. Excluded from default JSON marshaling.
	RawWire []byte `json:"-"`

	// prepared holds an optional cached WebSocket PreparedMessage for zero-copy
	// multicast in WebSocketTransport.WriteFrame.
	prepared *websocket.PreparedMessage
}

// Codec encodes and decodes typed request/response payloads.
type Codec interface {
	Marshal(v any) ([]byte, error)
	Unmarshal(data []byte, v any) error
}

// JSONCodec is the default JSON payload codec.
type JSONCodec struct{}

func (JSONCodec) Marshal(v any) ([]byte, error)      { return json.Marshal(v) }
func (JSONCodec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
