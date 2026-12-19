package xrealtime

import "github.com/gorilla/websocket"

// NewRawFrame constructs a Frame carrying pre-encoded complete wire bytes.
//
// WebSocketTransport.WriteFrame writes RawWire directly without running
// json.Marshal per subscriber. Seq is still retained on the Frame in memory so
// Hub.SubscribePending -> Activate sequence filtering (f.Seq > snapshot.Seq)
// works seamlessly. Ideal for Hub.BroadcastGroup feeds or StateEngine outputs
// that manage their own wire payload.
func NewRawFrame(op string, seq uint64, rawWire []byte) Frame {
	return Frame{
		Op:      op,
		Seq:     seq,
		RawWire: rawWire,
	}
}

// NewPreparedFrame pre-builds a gorilla/websocket PreparedMessage once from
// rawWire and attaches both RawWire and the cached PreparedMessage to the
// returned Frame.
//
// When broadcast via Hub.BroadcastGroup to many WebSocket subscribers,
// WebSocketTransport.WriteFrame uses WritePreparedMessage for zero-copy
// fan-out (no per-connection json.Marshal or frame buffer allocation), while
// still participating in Hub.SubscribePending -> Activate sequence filtering.
func NewPreparedFrame(op string, seq uint64, rawWire []byte) (Frame, error) {
	pm, err := websocket.NewPreparedMessage(websocket.TextMessage, rawWire)
	if err != nil {
		return Frame{}, err
	}
	return Frame{
		Op:       op,
		Seq:      seq,
		RawWire:  rawWire,
		prepared: pm,
	}, nil
}

// PreparedMessage returns the cached WebSocket PreparedMessage attached to f,
// or nil if f was not created with NewPreparedFrame.
func (f Frame) PreparedMessage() *websocket.PreparedMessage {
	return f.prepared
}
