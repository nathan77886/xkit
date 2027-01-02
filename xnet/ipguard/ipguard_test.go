package ipguard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestIPResolver_DirectAndProxyHandling(t *testing.T) {
	t.Run("empty trusted proxies ignores all forwarding headers", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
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
		req := httptest.NewRequest(http.MethodGet, "/api", nil)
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

	t.Run("trusted proxy right-to-left XFF stripping", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{
			TrustedProxyCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12"},
		})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api", nil)
		req.RemoteAddr = "10.0.0.5:8080"
		req.Header.Add("X-Forwarded-For", "198.51.100.1, ::ffff:203.0.113.77")
		req.Header.Add("X-Forwarded-For", "172.16.1.2")

		addr, err := res.Resolve(req)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if addr.String() != "203.0.113.77" {
			t.Fatalf("got %s, want 203.0.113.77", addr)
		}

		// All hops trusted -> return leftmost hop.
		allTrusted := httptest.NewRequest(http.MethodGet, "/api", nil)
		allTrusted.RemoteAddr = "10.0.0.5:8080"
		allTrusted.Header.Set("X-Forwarded-For", "10.0.0.1, 172.16.0.2")
		addr, err = res.Resolve(allTrusted)
		if err != nil {
			t.Fatalf("Resolve all trusted: %v", err)
		}
		if addr.String() != "10.0.0.1" {
			t.Fatalf("got %s, want 10.0.0.1", addr)
		}
	})

	t.Run("trusted proxy single header validation and fail-closed", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{
			TrustedProxyCIDRs:   []string{"10.0.0.0/8"},
			TrustedSingleHeader: "CF-Connecting-IP",
		})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api", nil)
		req.RemoteAddr = "[::ffff:10.1.2.3]:443"
		req.Header.Set("CF-Connecting-IP", "::ffff:203.0.113.42")
		addr, err := res.Resolve(req)
		if err != nil {
			t.Fatalf("Resolve valid: %v", err)
		}
		if addr.String() != "203.0.113.42" {
			t.Fatalf("got %s, want 203.0.113.42", addr)
		}

		// Missing single header fails closed.
		missing := httptest.NewRequest(http.MethodGet, "/api", nil)
		missing.RemoteAddr = "10.1.2.3:443"
		if _, err := res.Resolve(missing); !errors.Is(err, ErrUntrustedHeader) {
			t.Fatalf("expected ErrUntrustedHeader for missing header, got %v", err)
		}

		// Multiple header lines fail closed.
		multi := httptest.NewRequest(http.MethodGet, "/api", nil)
		multi.RemoteAddr = "10.1.2.3:443"
		multi.Header.Add("CF-Connecting-IP", "203.0.113.1")
		multi.Header.Add("CF-Connecting-IP", "203.0.113.2")
		if _, err := res.Resolve(multi); !errors.Is(err, ErrUntrustedHeader) {
			t.Fatalf("expected ErrUntrustedHeader for multi header, got %v", err)
		}

		badValues := []string{
			"203.0.113.1, 203.0.113.2",
			"203.0.113.1 203.0.113.2",
			"fe80::1%eth0",
			strings.Repeat("1", maxSingleHeaderLen+1),
			"",
		}
		for _, bad := range badValues {
			badReq := httptest.NewRequest(http.MethodGet, "/api", nil)
			badReq.RemoteAddr = "10.1.2.3:443"
			badReq.Header.Add("CF-Connecting-IP", bad)
			if _, err := res.Resolve(badReq); !errors.Is(err, ErrUntrustedHeader) {
				t.Fatalf("expected ErrUntrustedHeader for %q, got %v", bad, err)
			}
		}
	})

	t.Run("malformed or oversized XFF fails closed", func(t *testing.T) {
		res, err := NewIPResolver(IPResolverConfig{
			TrustedProxyCIDRs: []string{"10.0.0.0/8"},
		})
		if err != nil {
			t.Fatalf("NewIPResolver: %v", err)
		}

		// Malformed hop.
		req := httptest.NewRequest(http.MethodGet, "/api", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("X-Forwarded-For", "spoofed, 203.0.113.1")
		if _, err := res.Resolve(req); !errors.Is(err, ErrUntrustedHeader) {
			t.Fatalf("expected ErrUntrustedHeader for malformed hop, got %v", err)
		}

		// Zone in XFF hop.
		zoneReq := httptest.NewRequest(http.MethodGet, "/api", nil)
		zoneReq.RemoteAddr = "10.0.0.1:443"
		zoneReq.Header.Set("X-Forwarded-For", "fe80::1%eth0")
		if _, err := res.Resolve(zoneReq); !errors.Is(err, ErrUntrustedHeader) {
			t.Fatalf("expected ErrUntrustedHeader for zone hop, got %v", err)
		}

		// Too many hops.
		hops := make([]string, maxXFFHops+1)
		for i := range hops {
			hops[i] = "203.0.113.1"
		}
		hopReq := httptest.NewRequest(http.MethodGet, "/api", nil)
		hopReq.RemoteAddr = "10.0.0.1:443"
		hopReq.Header.Set("X-Forwarded-For", strings.Join(hops, ","))
		if _, err := res.Resolve(hopReq); !errors.Is(err, ErrUntrustedHeader) {
			t.Fatalf("expected ErrUntrustedHeader for >64 hops, got %v", err)
		}

		// Exceeds 8192 bytes.
		bigReq := httptest.NewRequest(http.MethodGet, "/api", nil)
		bigReq.RemoteAddr = "10.0.0.1:443"
		bigReq.Header.Set("X-Forwarded-For", strings.Repeat("203.0.113.1,", 800))
		if _, err := res.Resolve(bigReq); !errors.Is(err, ErrUntrustedHeader) {
			t.Fatalf("expected ErrUntrustedHeader for >8192 bytes, got %v", err)
		}
	})
}

func TestIPAllowlist_FailClosedAndUnmap(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"} {
		if _, err := NewIPAllowlist([]string{bad}); !errors.Is(err, ErrWildcardCIDR) {
			t.Fatalf("expected ErrWildcardCIDR for %q, got %v", bad, err)
		}
	}
	for _, invalid := range []string{"", "not-an-ip", "fe80::1%eth0"} {
		if _, err := NewIPAllowlist([]string{invalid}); !errors.Is(err, ErrInvalidCIDR) {
			t.Fatalf("expected ErrInvalidCIDR for %q, got %v", invalid, err)
		}
	}

	empty, err := NewIPAllowlist(nil)
	if err != nil {
		t.Fatalf("NewIPAllowlist(nil): %v", err)
	}
	if empty.Len() != 0 || !empty.IsEmpty() {
		t.Fatalf("expected empty allowlist, len=%d", empty.Len())
	}
	if empty.Allows(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("empty allowlist must fail closed")
	}

	var nilList *IPAllowlist
	if nilList.Len() != 0 || nilList.Allows(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("nil allowlist must fail closed")
	}

	al, err := NewIPAllowlist([]string{"203.0.113.5", "198.51.100.0/24", "::ffff:192.0.2.0/120"})
	if err != nil {
		t.Fatalf("NewIPAllowlist: %v", err)
	}
	if al.Len() != 3 {
		t.Fatalf("got Len=%d, want 3", al.Len())
	}
	if !al.Allows(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("expected single IP match")
	}
	if !al.Allows(netip.MustParseAddr("::ffff:198.51.100.99")) {
		t.Fatal("expected IPv4-mapped IPv6 match")
	}
	if !al.Allows(netip.MustParseAddr("192.0.2.42")) {
		t.Fatal("expected unmapped v4-in-v6 CIDR match")
	}
	if al.Allows(netip.MustParseAddr("198.51.101.1")) {
		t.Fatal("expected non-matching IP to be denied")
	}
}

func TestGuard_StrictEmptyFailClosedAndWrap(t *testing.T) {
	if _, err := NewStrictGuard(GuardConfig{}); !errors.Is(err, ErrEmptyAllowlist) {
		t.Fatalf("expected ErrEmptyAllowlist for empty strict guard, got %v", err)
	}

	emptyGuard, err := NewGuard(GuardConfig{})
	if err != nil {
		t.Fatalf("NewGuard(empty): %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/internal", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	if _, err := emptyGuard.CheckRequest(req); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("empty guard must fail closed with ErrIPDenied, got %v", err)
	}

	guard, err := NewStrictGuard(GuardConfig{
		Resolver: IPResolverConfig{
			TrustedProxyCIDRs: []string{"10.0.0.0/8"},
		},
		Allowlist: []string{"203.0.113.0/24"},
	})
	if err != nil {
		t.Fatalf("NewStrictGuard: %v", err)
	}

	called := false
	handler := guard.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}), nil)

	// Allowed via trusted proxy XFF.
	okReq := httptest.NewRequest(http.MethodGet, "/internal", nil)
	okReq.RemoteAddr = "10.0.0.1:8080"
	okReq.Header.Set("X-Forwarded-For", "203.0.113.42")
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !called {
		t.Fatalf("expected 200 OK, got status=%d called=%v", okRec.Code, called)
	}

	// Denied IP returns 403 and does not leak allowlist.
	called = false
	denyReq := httptest.NewRequest(http.MethodGet, "/internal", nil)
	denyReq.RemoteAddr = "10.0.0.1:8080"
	denyReq.Header.Set("X-Forwarded-For", "198.51.100.7")
	denyRec := httptest.NewRecorder()
	handler.ServeHTTP(denyRec, denyReq)
	if denyRec.Code != http.StatusForbidden || called {
		t.Fatalf("expected 403 Forbidden, got status=%d called=%v", denyRec.Code, called)
	}
	if strings.Contains(denyRec.Body.String(), "203.0.113") {
		t.Fatalf("403 response leaked allowlist: %s", denyRec.Body.String())
	}

	// Custom onDeny receives ErrUntrustedHeader for malformed forwarded header.
	var gotErr error
	customHandler := guard.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), func(w http.ResponseWriter, _ *http.Request, err error) {
		gotErr = err
		w.WriteHeader(http.StatusBadRequest)
	})
	badReq := httptest.NewRequest(http.MethodGet, "/internal", nil)
	badReq.RemoteAddr = "10.0.0.1:8080"
	badReq.Header.Set("X-Forwarded-For", "bad-ip")
	badRec := httptest.NewRecorder()
	customHandler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest || !errors.Is(gotErr, ErrUntrustedHeader) {
		t.Fatalf("expected 400 + ErrUntrustedHeader, got status=%d err=%v", badRec.Code, gotErr)
	}
}
