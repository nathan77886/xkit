package xmcp

import "github.com/nathan77886/xkit/xnet/ipguard"

const maxXFFHops = 64

// IP resolution and allowlist errors (re-exported from xnet/ipguard for
// backwards compatibility with v0.3.0 callers).
var (
	ErrInvalidCIDR      = ipguard.ErrInvalidCIDR
	ErrWildcardCIDR     = ipguard.ErrWildcardCIDR
	ErrInvalidClientIP  = ipguard.ErrInvalidClientIP
	ErrInvalidForwarded = ipguard.ErrUntrustedHeader
	ErrIPNotAllowed     = ipguard.ErrIPDenied
)

// IPResolverConfig configures trusted proxy real-IP resolution.
type IPResolverConfig = ipguard.IPResolverConfig

// IPResolver extracts the real client IP from an HTTP request using strict
// fail-closed rules.
type IPResolver = ipguard.IPResolver

// IPAllowlist matches normalized client IPs against a set of IPs and CIDRs.
type IPAllowlist = ipguard.IPAllowlist

// NewIPResolver parses and validates IPResolverConfig.
func NewIPResolver(cfg IPResolverConfig) (*IPResolver, error) {
	return ipguard.NewIPResolver(cfg)
}

// NewIPAllowlist compiles an IP/CIDR allowlist. Single IPs and CIDRs are both
// accepted; /0 wildcard prefixes are rejected.
func NewIPAllowlist(entries []string) (*IPAllowlist, error) {
	return ipguard.NewIPAllowlist(entries)
}
