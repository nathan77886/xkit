package ipguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const (
	maxSingleHeaderLen = 128
	maxXFFHeaderBytes  = 8192
	maxXFFHops         = 64
)

// IP resolution, allowlist, and guard errors.
var (
	ErrInvalidCIDR     = errors.New("ipguard: invalid IP or CIDR")
	ErrWildcardCIDR    = errors.New("ipguard: /0 wildcard CIDR is forbidden")
	ErrInvalidClientIP = errors.New("ipguard: invalid client IP")
	ErrUntrustedHeader = errors.New("ipguard: malformed or untrusted forwarded IP header")
	ErrIPDenied        = errors.New("ipguard: client IP not allowed")
	ErrEmptyAllowlist  = errors.New("ipguard: IP allowlist must not be empty")
)

// IPResolverConfig configures trusted proxy real-IP resolution.
type IPResolverConfig struct {
	// TrustedProxyCIDRs lists direct TCP peer IPs/CIDRs allowed to supply
	// forwarding headers. When empty, forwarding headers are never trusted.
	TrustedProxyCIDRs []string

	// TrustedSingleHeader is an optional single-value client IP header
	// (for example "CF-Connecting-IP") trusted only when RemoteAddr matches
	// TrustedProxyCIDRs.
	TrustedSingleHeader string
}

// IPResolver extracts the real client IP from an HTTP request using strict
// fail-closed rules.
type IPResolver struct {
	trustedProxies      []netip.Prefix
	trustedSingleHeader string
}

// NewIPResolver parses and validates IPResolverConfig.
func NewIPResolver(cfg IPResolverConfig) (*IPResolver, error) {
	prefixes, err := parsePrefixList(cfg.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	return &IPResolver{
		trustedProxies:      prefixes,
		trustedSingleHeader: strings.TrimSpace(cfg.TrustedSingleHeader),
	}, nil
}

// Resolve returns the normalized client IP for r.
func (res *IPResolver) Resolve(r *http.Request) (netip.Addr, error) {
	if r == nil {
		return netip.Addr{}, ErrInvalidClientIP
	}
	peer, err := parseRemoteAddr(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	if res == nil || len(res.trustedProxies) == 0 {
		return peer, nil
	}
	if !prefixListContains(res.trustedProxies, peer) {
		return peer, nil
	}

	if res.trustedSingleHeader != "" {
		vals := r.Header.Values(res.trustedSingleHeader)
		if len(vals) == 0 {
			return netip.Addr{}, fmt.Errorf("%w: missing required single-value header %s", ErrUntrustedHeader, res.trustedSingleHeader)
		}
		return parseSingleHeaderIP(vals)
	}

	xffVals := r.Header.Values("X-Forwarded-For")
	if len(xffVals) == 0 {
		return peer, nil
	}
	return res.resolveXFF(xffVals)
}

func (res *IPResolver) resolveXFF(vals []string) (netip.Addr, error) {
	totalBytes := 0
	for i, v := range vals {
		if i > 0 {
			totalBytes++
		}
		totalBytes += len(v)
		if totalBytes > maxXFFHeaderBytes {
			return netip.Addr{}, fmt.Errorf("%w: X-Forwarded-For exceeds %d bytes", ErrUntrustedHeader, maxXFFHeaderBytes)
		}
	}

	joined := strings.Join(vals, ",")
	parts := strings.Split(joined, ",")
	if len(parts) > maxXFFHops {
		return netip.Addr{}, fmt.Errorf("%w: X-Forwarded-For exceeds %d hops", ErrUntrustedHeader, maxXFFHops)
	}

	addrs := make([]netip.Addr, len(parts))
	for i := len(parts) - 1; i >= 0; i-- {
		addr, err := parseStrictIP(strings.TrimSpace(parts[i]))
		if err != nil {
			return netip.Addr{}, fmt.Errorf("%w: hop %d", ErrUntrustedHeader, i)
		}
		addrs[i] = addr
	}

	for i := len(addrs) - 1; i >= 0; i-- {
		if !prefixListContains(res.trustedProxies, addrs[i]) {
			return addrs[i], nil
		}
	}
	return addrs[0], nil
}

func parseSingleHeaderIP(vals []string) (netip.Addr, error) {
	if len(vals) != 1 {
		return netip.Addr{}, fmt.Errorf("%w: multiple values in single-value header", ErrUntrustedHeader)
	}
	raw := vals[0]
	if len(raw) == 0 || len(raw) > maxSingleHeaderLen {
		return netip.Addr{}, fmt.Errorf("%w: invalid single-value header length", ErrUntrustedHeader)
	}
	if strings.ContainsAny(raw, ", \t\r\n%") {
		return netip.Addr{}, fmt.Errorf("%w: unexpected characters in single-value header", ErrUntrustedHeader)
	}
	addr, err := parseStrictIP(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %v", ErrUntrustedHeader, err)
	}
	return addr, nil
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, error) {
	host := strings.TrimSpace(remoteAddr)
	if host == "" {
		return netip.Addr{}, ErrInvalidClientIP
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	addr, err := parseStrictIP(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %v", ErrInvalidClientIP, err)
	}
	return addr, nil
}

func parseStrictIP(s string) (netip.Addr, error) {
	if s == "" || strings.ContainsAny(s, " \t\r\n,%") {
		return netip.Addr{}, ErrInvalidClientIP
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, ErrInvalidClientIP
	}
	return addr.Unmap(), nil
}

// IPAllowlist matches normalized client IPs against a set of IPs and CIDRs.
type IPAllowlist struct {
	prefixes []netip.Prefix
}

// NewIPAllowlist compiles an IP/CIDR allowlist. Single IPs and CIDRs are both
// accepted; /0 wildcard prefixes are rejected.
func NewIPAllowlist(entries []string) (*IPAllowlist, error) {
	prefixes, err := parsePrefixList(entries)
	if err != nil {
		return nil, err
	}
	return &IPAllowlist{prefixes: prefixes}, nil
}

// Len returns the number of compiled entries in the allowlist.
func (a *IPAllowlist) Len() int {
	if a == nil {
		return 0
	}
	return len(a.prefixes)
}

// IsEmpty reports whether the allowlist contains zero entries.
func (a *IPAllowlist) IsEmpty() bool {
	return a.Len() == 0
}

// Allows reports whether addr matches any entry in the allowlist.
// A nil or empty allowlist fails closed and returns false.
func (a *IPAllowlist) Allows(addr netip.Addr) bool {
	if a == nil || len(a.prefixes) == 0 || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	return prefixListContains(a.prefixes, addr.Unmap())
}

// GuardConfig configures an HTTP request IP Guard.
type GuardConfig struct {
	Resolver                 IPResolverConfig
	Allowlist                []string
	RequireNonEmptyAllowlist bool
}

// Guard resolves real client IPs and enforces an IP/CIDR allowlist on HTTP requests.
type Guard struct {
	resolver  *IPResolver
	allowlist *IPAllowlist
}

// NewGuard constructs a fail-closed Guard from cfg.
func NewGuard(cfg GuardConfig) (*Guard, error) {
	if cfg.RequireNonEmptyAllowlist && len(cfg.Allowlist) == 0 {
		return nil, ErrEmptyAllowlist
	}
	resolver, err := NewIPResolver(cfg.Resolver)
	if err != nil {
		return nil, err
	}
	allowlist, err := NewIPAllowlist(cfg.Allowlist)
	if err != nil {
		return nil, err
	}
	return &Guard{
		resolver:  resolver,
		allowlist: allowlist,
	}, nil
}

// NewStrictGuard constructs a Guard that requires at least one allowlist entry.
func NewStrictGuard(cfg GuardConfig) (*Guard, error) {
	cfg.RequireNonEmptyAllowlist = true
	return NewGuard(cfg)
}

// Resolver returns the underlying IPResolver.
func (g *Guard) Resolver() *IPResolver {
	if g == nil {
		return nil
	}
	return g.resolver
}

// Allowlist returns the underlying IPAllowlist.
func (g *Guard) Allowlist() *IPAllowlist {
	if g == nil {
		return nil
	}
	return g.allowlist
}

// CheckRequest resolves the real client IP of r and checks it against the allowlist.
func (g *Guard) CheckRequest(r *http.Request) (netip.Addr, error) {
	if g == nil {
		return netip.Addr{}, ErrIPDenied
	}
	addr, err := g.resolver.Resolve(r)
	if err != nil {
		return netip.Addr{}, err
	}
	if !g.allowlist.Allows(addr) {
		return addr, ErrIPDenied
	}
	return addr, nil
}

// Wrap returns an http.Handler that enforces g before calling next.
// When onDeny is nil, denied requests receive a plain 403 Forbidden response
// without exposing allowlist configuration details.
func (g *Guard) Wrap(next http.Handler, onDeny func(http.ResponseWriter, *http.Request, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := g.CheckRequest(r); err != nil {
			if onDeny != nil {
				onDeny(w, r, err)
				return
			}
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}

func parsePrefixList(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("%w: empty entry", ErrInvalidCIDR)
		}
		p, err := parsePrefixOrAddr(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if strings.Contains(s, "%") {
		return netip.Prefix{}, fmt.Errorf("%w: zone not allowed in %q", ErrInvalidCIDR, s)
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.IsValid() {
			return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidCIDR, s)
		}
		if p.Bits() <= 0 {
			return netip.Prefix{}, fmt.Errorf("%w: %q", ErrWildcardCIDR, s)
		}
		if p.Addr().Is4In6() {
			v4Bits := p.Bits() - 96
			if v4Bits <= 0 {
				return netip.Prefix{}, fmt.Errorf("%w: %q", ErrWildcardCIDR, s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), v4Bits)
		}
		return p.Masked(), nil
	}

	addr, err := parseStrictIP(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidCIDR, s)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func prefixListContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	unmapped := addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(unmapped) {
			return true
		}
	}
	return false
}
