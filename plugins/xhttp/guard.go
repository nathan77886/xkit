package xhttp

import (
	"net/http"
	"strings"

	"github.com/nathan77886/xkit/xctx"
	"github.com/nathan77886/xkit/xerr"
	"github.com/nathan77886/xkit/xresp"
)

// Guard authenticates or authorizes an incoming HTTP request and returns a verified Identity.
type Guard func(r *http.Request) (xctx.Identity, error)

// GuardChain enforces fail-closed edge admission:
// - If no guard is configured, every request is rejected with 403 Forbidden.
// - Untrusted inbound identity headers are stripped before guard execution.
// - Verified Identity is attached to r.Context() and optionally forwarded on allowlisted headers.
type GuardChain struct {
	guards         []Guard
	stripHeaders   []string
	forwardHeaders bool
}

// NewGuardChain constructs a GuardChain with default untrusted identity header stripping.
func NewGuardChain(guards ...Guard) *GuardChain {
	return &GuardChain{
		guards: guards,
		stripHeaders: []string{
			"X-Subject-ID",
			"X-Tenant-ID",
			"X-Roles",
			"X-Verified-Subject",
			"X-Verified-Tenant",
		},
		forwardHeaders: true,
	}
}

// Middleware returns an http.Handler middleware enforcing the fail-closed GuardChain.
func (g *GuardChain) Middleware() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, h := range g.stripHeaders {
				r.Header.Del(h)
			}

			if len(g.guards) == 0 {
				xresp.WriteError(w, r, xerr.PermissionDenied("access denied: no guard configured"))
				return
			}

			var verified xctx.Identity
			for _, guard := range g.guards {
				if guard == nil {
					xresp.WriteError(w, r, xerr.PermissionDenied("access denied: nil guard"))
					return
				}
				id, err := guard(r)
				if err != nil {
					xresp.WriteError(w, r, err)
					return
				}
				verified = id
			}

			if g.forwardHeaders {
				if verified.SubjectID != "" {
					r.Header.Set("X-Verified-Subject", verified.SubjectID)
				}
				if verified.TenantID != "" {
					r.Header.Set("X-Verified-Tenant", verified.TenantID)
				}
				if len(verified.Roles) > 0 {
					r.Header.Set("X-Roles", strings.Join(verified.Roles, ","))
				}
			}

			ctx := xctx.WithIdentity(r.Context(), verified)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
