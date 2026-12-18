package xerr

import (
	"errors"
	"net/http"
	"testing"
)

func TestErrorIsAndAs(t *testing.T) {
	base := errors.New("db row missing")
	err := NotFound("item missing").WithCause(base)

	if !errors.Is(err, base) {
		t.Fatalf("expected errors.Is to match cause")
	}
	if !errors.Is(err, NotFound("")) {
		t.Fatalf("expected errors.Is to match NotFound sentinel")
	}
	var target *Error
	if !errors.As(err, &target) || target.HTTPStatus != http.StatusNotFound || target.Code != CodeNotFound {
		t.Fatalf("unexpected target: %+v", target)
	}

	wrapped := From(errors.New("raw boom"))
	if wrapped.Code != CodeInternal || wrapped.HTTPStatus != http.StatusInternalServerError {
		t.Fatalf("unexpected wrapped error: %+v", wrapped)
	}
}
