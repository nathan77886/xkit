package xoutbox

import (
	"errors"
	"net/http"
)

// ErrDeadLetterUnsupported is returned by Relay.RequeueDead when the configured
// Store does not implement DeadLetterStore.
var ErrDeadLetterUnsupported = errors.New("xoutbox: store does not implement DeadLetterStore")

// PermanentError wraps a non-retryable error so Relay dead-letters the outbox
// record immediately on first failure without backoff retries.
type PermanentError struct {
	Err error
}

// Error returns the wrapped error message.
func (e *PermanentError) Error() string {
	if e == nil || e.Err == nil {
		return "xoutbox: permanent error"
	}
	return e.Err.Error()
}

// Unwrap returns the underlying error for errors.Is and errors.As compatibility.
func (e *PermanentError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Permanent marks err as non-retryable. Returns nil if err is nil.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent reports whether err (or any wrapped error in its chain) is a *PermanentError.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// ErrorClassifier reports whether a dispatch error is permanent (non-retryable).
type ErrorClassifier func(err error) bool

// IsPermanentHTTPStatus reports whether an HTTP status code represents a
// non-retryable client error (4xx except 408 Request Timeout and 429 Too Many Requests).
func IsPermanentHTTPStatus(statusCode int) bool {
	if statusCode < 400 || statusCode >= 500 {
		return false
	}
	return statusCode != http.StatusRequestTimeout && statusCode != http.StatusTooManyRequests
}
