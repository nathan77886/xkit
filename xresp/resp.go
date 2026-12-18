package xresp

import (
	"encoding/json"
	"net/http"

	"github.com/nathan77886/xkit/xctx"
	"github.com/nathan77886/xkit/xerr"
)

// Envelope is the unified JSON response wrapper.
// Code is always emitted explicitly; code=0 denotes success.
type Envelope[T any] struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	Data      T      `json:"data,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// OK builds a success envelope with code=0.
func OK[T any](data T, requestID string) Envelope[T] {
	return Envelope[T]{
		Code:      0,
		Message:   "ok",
		Data:      data,
		RequestID: requestID,
	}
}

// WriteJSON writes a success Envelope[T] (code=0) with HTTP 200.
func WriteJSON[T any](w http.ResponseWriter, r *http.Request, data T) {
	reqID := ""
	if r != nil {
		reqID = xctx.RequestID(r.Context())
	}
	writeRaw(w, http.StatusOK, OK(data, reqID))
}

// WriteError converts err via xerr.From and writes a structured error envelope.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	xe := xerr.From(err)
	if xe == nil {
		WriteJSON[any](w, r, nil)
		return
	}
	reqID := ""
	if r != nil {
		reqID = xctx.RequestID(r.Context())
	}
	status := xe.HTTPStatus
	if status == 0 {
		status = http.StatusInternalServerError
	}
	writeRaw(w, status, Envelope[any]{
		Code:      xe.Code,
		Message:   xe.Message,
		RequestID: reqID,
	})
}

func writeRaw(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
