package xerr

import (
	"errors"
	"fmt"
	"net/http"
)

// Standard numeric error codes (0 is reserved for success).
const (
	CodeInvalidArgument  = 40001
	CodeUnauthenticated  = 40101
	CodePermissionDenied = 40301
	CodeNotFound         = 40401
	CodeConflict         = 40901
	CodeTooManyRequests  = 42901
	CodeInternal         = 50001
	CodeUnavailable      = 50301
)

// Error is a structured application error with stable numeric Code, machine Key,
// human Message, HTTPStatus, and optional Cause.
type Error struct {
	Code       int
	Key        string
	Message    string
	HTTPStatus int
	Cause      error
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("[%d %s] %s: %v", e.Code, e.Key, e.Message, e.Cause)
	}
	return fmt.Sprintf("[%d %s] %s", e.Code, e.Key, e.Message)
}

// Unwrap returns the underlying cause for errors.Is / errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is matches two *Error values when their Code and Key match.
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	var other *Error
	if !errors.As(target, &other) {
		return false
	}
	if other.Code != 0 && e.Code != other.Code {
		return false
	}
	if other.Key != "" && e.Key != other.Key {
		return false
	}
	return other.Code != 0 || other.Key != ""
}

// WithCause clones the Error with an attached underlying cause.
func (e *Error) WithCause(cause error) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Cause = cause
	return &cp
}

// WithMessage clones the Error with an overridden message.
func (e *Error) WithMessage(msg string) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Message = msg
	return &cp
}

// New constructs a new structured Error.
func New(code int, key, message string, httpStatus int) *Error {
	if httpStatus == 0 {
		httpStatus = http.StatusInternalServerError
	}
	return &Error{
		Code:       code,
		Key:        key,
		Message:    message,
		HTTPStatus: httpStatus,
	}
}

// From extracts an *Error from err, wrapping unknown errors as Internal.
func From(err error) *Error {
	if err == nil {
		return nil
	}
	var xe *Error
	if errors.As(err, &xe) {
		return xe
	}
	return Internal("internal error").WithCause(err)
}

// Common sentinel constructors.
func InvalidArgument(msg string) *Error {
	return New(CodeInvalidArgument, "INVALID_ARGUMENT", msg, http.StatusBadRequest)
}

func Unauthenticated(msg string) *Error {
	return New(CodeUnauthenticated, "UNAUTHENTICATED", msg, http.StatusUnauthorized)
}

func PermissionDenied(msg string) *Error {
	return New(CodePermissionDenied, "PERMISSION_DENIED", msg, http.StatusForbidden)
}

func NotFound(msg string) *Error {
	return New(CodeNotFound, "NOT_FOUND", msg, http.StatusNotFound)
}

func Conflict(msg string) *Error {
	return New(CodeConflict, "CONFLICT", msg, http.StatusConflict)
}

func TooManyRequests(msg string) *Error {
	return New(CodeTooManyRequests, "TOO_MANY_REQUESTS", msg, http.StatusTooManyRequests)
}

func Internal(msg string) *Error {
	return New(CodeInternal, "INTERNAL", msg, http.StatusInternalServerError)
}

func Unavailable(msg string) *Error {
	return New(CodeUnavailable, "UNAVAILABLE", msg, http.StatusServiceUnavailable)
}
