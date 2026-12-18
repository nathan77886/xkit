package xctx

import (
	"context"
	"testing"
)

func TestContextHelpers(t *testing.T) {
	ctx := context.Background()
	ctx = WithRequestID(ctx, "req-1")
	ctx = WithTraceID(ctx, "trace-9")
	ctx = WithIdentity(ctx, Identity{
		SubjectID: "u-42",
		TenantID:  "t-1",
		Roles:     []string{"admin"},
		Claims:    map[string]string{"scope": "write"},
	})

	if got := RequestID(ctx); got != "req-1" {
		t.Fatalf("RequestID=%q", got)
	}
	if got := TraceID(ctx); got != "trace-9" {
		t.Fatalf("TraceID=%q", got)
	}
	id, ok := IdentityFrom(ctx)
	if !ok || id.SubjectID != "u-42" || id.TenantID != "t-1" || !id.HasRole("admin") || id.Claims["scope"] != "write" {
		t.Fatalf("unexpected identity: %+v", id)
	}

	// Verify defensive copy
	id.Claims["scope"] = "mutated"
	id2, _ := IdentityFrom(ctx)
	if id2.Claims["scope"] != "write" {
		t.Fatalf("expected defensive copy, got %q", id2.Claims["scope"])
	}
}
