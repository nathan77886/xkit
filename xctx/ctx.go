package xctx

import (
	"context"
	"maps"
	"slices"
)

type keyRequestID struct{}
type keyTraceID struct{}
type keyIdentity struct{}

// Identity represents an authenticated caller injected at the ingress boundary.
type Identity struct {
	SubjectID string
	TenantID  string
	Roles     []string
	Claims    map[string]string
}

// HasRole reports whether the identity carries the given role.
func (id Identity) HasRole(role string) bool {
	return slices.Contains(id.Roles, role)
}

// Clone returns a defensive copy of the identity.
func (id Identity) Clone() Identity {
	cp := Identity{
		SubjectID: id.SubjectID,
		TenantID:  id.TenantID,
	}
	if len(id.Roles) > 0 {
		cp.Roles = append([]string(nil), id.Roles...)
	}
	if len(id.Claims) > 0 {
		cp.Claims = make(map[string]string, len(id.Claims))
		maps.Copy(cp.Claims, id.Claims)
	}
	return cp
}

// WithRequestID attaches a request ID to ctx.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, keyRequestID{}, requestID)
}

// RequestID extracts the request ID from ctx.
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(keyRequestID{}).(string)
	return v
}

// WithTraceID attaches a trace ID to ctx.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, keyTraceID{}, traceID)
}

// TraceID extracts the trace ID from ctx.
func TraceID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(keyTraceID{}).(string)
	return v
}

// WithIdentity attaches an authenticated Identity to ctx.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, keyIdentity{}, id.Clone())
}

// IdentityFrom extracts the authenticated Identity from ctx.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	if ctx == nil {
		return Identity{}, false
	}
	v, ok := ctx.Value(keyIdentity{}).(Identity)
	if !ok {
		return Identity{}, false
	}
	return v.Clone(), true
}
