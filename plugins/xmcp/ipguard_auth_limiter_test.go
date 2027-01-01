package xmcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIPResolver_DirectAndTrustedProxy(t *testing.T) {
	t.Run("no trusted proxies ignores forwarding headers", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "198.51.100.10:54321"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("CF-Connecting-IP", "203.0.113.8")

		addr, err := res.Resolve(req)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if addr.String() != "198.51.100.10" {
			t.Fatalf("got %s, want 198.51.100.10", addr)
		}
	})

	t.Run("untrusted peer spoofing headers is ignored", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{
			TrustedProxyCIDRs:   []string{"10.0.0.0/8"},
			TrustedSingleHeader: "CF-Connecting-IP",
		})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "198.51.100.20:1234"
		req.Header.Set("CF-Connecting-IP", "203.0.113.1")
		req.Header.Set("X-Forwarded-For", "203.0.113.2")

		addr, err := res.Resolve(req)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if addr.String() != "198.51.100.20" {
			t.Fatalf("got %s, want 198.51.100.20", addr)
		}
	})

	t.Run("trusted proxy single header valid and malformed fail-closed", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{
			TrustedProxyCIDRs:   []string{"10.0.0.0/8"},
			TrustedSingleHeader: "CF-Connecting-IP",
		})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "[::ffff:10.1.2.3]:443"
		req.Header.Set("CF-Connecting-IP", "::ffff:203.0.113.42")
		addr, err := res.Resolve(req)
		if err != nil {
			t.Fatalf("Resolve valid single header: %v", err)
		}
		if addr.String() != "203.0.113.42" {
			t.Fatalf("got %s, want 203.0.113.42", addr)
		}

		badValues := []string{
			"203.0.113.1, 203.0.113.2",
			"203.0.113.1 203.0.113.2",
			"fe80::1%eth0",
			strings.Repeat("1", 129),
			"",
		}
		for _, bad := range badValues {
			badReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			badReq.RemoteAddr = "10.1.2.3:443"
			badReq.Header.Add("CF-Connecting-IP", bad)
			if _, err := res.Resolve(badReq); !errors.Is(err, ErrInvalidForwarded) {
				t.Fatalf("expected ErrInvalidForwarded for %q, got %v", bad, err)
			}
		}
	})

	t.Run("trusted proxy right-to-left XFF and fail-closed on malformed hop", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{
			TrustedProxyCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12"},
		})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "10.0.0.5:8080"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.77, 172.16.1.2")
		addr, err := res.Resolve(req)
		if err != nil {
			t.Fatalf("Resolve XFF: %v", err)
		}
		if addr.String() != "203.0.113.77" {
			t.Fatalf("got %s, want 203.0.113.77", addr)
		}

		badReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		badReq.RemoteAddr = "10.0.0.5:8080"
		badReq.Header.Set("X-Forwarded-For", "not-an-ip, 203.0.113.77")
		if _, err := res.Resolve(badReq); !errors.Is(err, ErrInvalidForwarded) {
			t.Fatalf("expected ErrInvalidForwarded for malformed hop, got %v", err)
		}

		tooMany := make([]string, maxXFFHops+1)
		for i := range tooMany {
			tooMany[i] = "203.0.113.1"
		}
		hopReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		hopReq.RemoteAddr = "10.0.0.5:8080"
		hopReq.Header.Set("X-Forwarded-For", strings.Join(tooMany, ","))
		if _, err := res.Resolve(hopReq); !errors.Is(err, ErrInvalidForwarded) {
			t.Fatalf("expected ErrInvalidForwarded for >64 hops, got %v", err)
		}
	})
}

func TestIPAllowlist_ValidationAndMatching(t *testing.T) {
	if _, err := NewIPAllowlist([]string{"0.0.0.0/0"}); !errors.Is(err, ErrWildcardCIDR) {
		t.Fatalf("expected ErrWildcardCIDR for /0, got %v", err)
	}
	if _, err := NewIPAllowlist([]string{"::/0"}); !errors.Is(err, ErrWildcardCIDR) {
		t.Fatalf("expected ErrWildcardCIDR for ::/0, got %v", err)
	}

	al, err := NewIPAllowlist([]string{"203.0.113.5", "198.51.100.0/24"})
	if err != nil {
		t.Fatalf("NewIPAllowlist: %v", err)
	}
	if !al.Allows(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("expected single IP match")
	}
	if !al.Allows(netip.MustParseAddr("::ffff:198.51.100.99")) {
		t.Fatal("expected mapped IPv6 CIDR match")
	}
	if al.Allows(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("expected non-matching IP to be denied")
	}
	var nilList *IPAllowlist
	if nilList.Allows(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("nil allowlist must fail closed")
	}
}

func TestAuth_TokensAndStaticAuthenticator(t *testing.T) {
	plain, displayPrefix, digest, err := GenerateAPIToken("xmcp")
	if err != nil {
		t.Fatalf("GenerateAPIToken: %v", err)
	}
	if !strings.HasPrefix(plain, "xmcp_") || !strings.HasPrefix(displayPrefix, "xmcp_") {
		t.Fatalf("unexpected token/prefix: %q / %q", plain, displayPrefix)
	}
	if !VerifyTokenHash(plain, digest) {
		t.Fatal("expected VerifyTokenHash to succeed")
	}
	if VerifyTokenHash(plain+"x", digest) {
		t.Fatal("expected VerifyTokenHash to reject tampered token")
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	revokedPlain, _, revokedDigest, _ := GenerateAPIToken("xmcp")
	disabledPlain, _, disabledDigest, _ := GenerateAPIToken("xmcp")
	expiredPlain, _, expiredDigest, _ := GenerateAPIToken("xmcp")

	auth, err := newStaticTokenAuthenticator([]StaticTokenEntry{
		{
			SHA256Hex: digest,
			Principal: Principal{
				TokenID:      "tok-1",
				TokenPrefix:  displayPrefix,
				SubjectID:    "ops-bot",
				TenantID:     "acme",
				AllowedTools: []string{"sql_query_readonly"},
				ExpiresAt:    now.Add(time.Hour),
			},
		},
		{
			SHA256Hex: revokedDigest,
			Principal: Principal{TokenID: "tok-rev", Revoked: true},
		},
		{
			SHA256Hex: disabledDigest,
			Principal: Principal{TokenID: "tok-dis", Disabled: true},
		},
		{
			SHA256Hex: expiredDigest,
			Principal: Principal{TokenID: "tok-exp", ExpiresAt: now.Add(-time.Second)},
		},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("newStaticTokenAuthenticator: %v", err)
	}

	p, err := auth.Authenticate(context.Background(), plain)
	if err != nil {
		t.Fatalf("Authenticate valid: %v", err)
	}
	if p.TokenID != "tok-1" || !p.AllowsTool("sql_query_readonly") || p.AllowsTool("sql_list_tables") {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if _, err := auth.Authenticate(context.Background(), revokedPlain); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked, got %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), disabledPlain); !errors.Is(err, ErrTokenDisabled) {
		t.Fatalf("expected ErrTokenDisabled, got %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), expiredPlain); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), "bad-token"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken, got %v", err)
	}

	// ExtractToken tests
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+plain)
	got, err := ExtractToken(req, "")
	if err != nil || got != plain {
		t.Fatalf("ExtractToken Bearer: got %q, err %v", got, err)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req2.Header.Set(DefaultTokenHeader, plain)
	got2, err := ExtractToken(req2, "")
	if err != nil || got2 != plain {
		t.Fatalf("ExtractToken X-MCP-Token: got %q, err %v", got2, err)
	}
}

func TestMemoryLimiter_LeaseOwnershipAndRateLimit(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	lim := NewMemoryLimiter(LimitConfig{
		RequestsPerWindow: 3,
		Window:            time.Minute,
		MaxConcurrent:     1,
		SlotLeaseTTL:      5 * time.Second,
		Now:               func() time.Time { return now },
	})

	// Request A acquires the only concurrency slot.
	relA, err := lim.Acquire(context.Background(), "tok-1")
	if err != nil {
		t.Fatalf("Acquire A: %v", err)
	}

	// While A holds the slot, B is rejected by concurrency limit.
	if _, err := lim.Acquire(context.Background(), "tok-1"); !errors.Is(err, ErrConcurrencyLimitExceeded) {
		t.Fatalf("expected ErrConcurrencyLimitExceeded, got %v", err)
	}

	// Advance past A's lease TTL so A's slot expires; B acquires a new slotID.
	now = now.Add(6 * time.Second)
	relB, err := lim.Acquire(context.Background(), "tok-1")
	if err != nil {
		t.Fatalf("Acquire B after A lease expired: %v", err)
	}

	// Late release from A must NOT release B's slot!
	relA()
	relA() // idempotent

	if _, err := lim.Acquire(context.Background(), "tok-1"); !errors.Is(err, ErrConcurrencyLimitExceeded) {
		t.Fatalf("late release from A must not free B's slot, got err=%v", err)
	}

	// Once B releases, C succeeds (3rd request in window).
	relB()
	relC, err := lim.Acquire(context.Background(), "tok-1")
	if err != nil {
		t.Fatalf("Acquire C: %v", err)
	}
	relC()

	// 4th request within window hits rate limit.
	if _, err := lim.Acquire(context.Background(), "tok-1"); !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("expected ErrRateLimitExceeded, got %v", err)
	}
}

type memAuditSink struct {
	mu     sync.Mutex
	events []AuditEvent
	block  chan struct{}
}

func (m *memAuditSink) Record(_ context.Context, ev AuditEvent) error {
	if m.block != nil {
		<-m.block
	}
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
	return nil
}

func (m *memAuditSink) snapshot() []AuditEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuditEvent, len(m.events))
	copy(out, m.events)
	return out
}

func TestAsyncAuditSink_DrainAndOverflowFallback(t *testing.T) {
	gate := make(chan struct{})
	downstream := &memAuditSink{block: gate}

	sink, err := NewAsyncAuditSink(downstream, AsyncAuditConfig{QueueSize: 1})
	if err != nil {
		t.Fatalf("NewAsyncAuditSink: %v", err)
	}

	// First event gets picked up by worker (blocked on gate), second fills queue,
	// third overflows and increments Dropped().
	for i := 0; i < 4; i++ {
		_ = sink.Record(context.Background(), AuditEvent{
			RequestID: "req",
			Outcome:   OutcomeAllow,
		})
		time.Sleep(5 * time.Millisecond)
	}

	close(gate)
	if err := sink.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if sink.Dropped() == 0 {
		t.Fatal("expected dropped count > 0 on queue overflow")
	}
	if len(downstream.snapshot()) == 0 {
		t.Fatal("expected at least one event delivered to downstream")
	}
}
