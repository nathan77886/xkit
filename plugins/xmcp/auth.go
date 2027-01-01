package xmcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultTokenHeader is the fallback header accepted in addition to
	// Authorization: Bearer <token>.
	DefaultTokenHeader = "X-MCP-Token"

	apiTokenRandomBytes = 32
)

// Authentication and authorization errors (never include raw tokens).
var (
	ErrMissingToken   = errors.New("xmcp: missing API token")
	ErrInvalidToken   = errors.New("xmcp: invalid API token")
	ErrTokenDisabled  = errors.New("xmcp: API token disabled")
	ErrTokenRevoked   = errors.New("xmcp: API token revoked")
	ErrTokenExpired   = errors.New("xmcp: API token expired")
	ErrToolNotAllowed = errors.New("xmcp: tool access denied")
)

type ctxKeyPrincipal struct{}

// Principal describes an authenticated MCP caller and its access boundaries.
type Principal struct {
	TokenID      string
	TokenPrefix  string
	SubjectID    string
	TenantID     string
	Roles        []string
	AllowedTools []string
	AllowedIPs   *IPAllowlist
	ExpiresAt    time.Time
	Revoked      bool
	Disabled     bool
	Claims       map[string]string
}

// AllowsTool reports whether the principal may invoke toolName.
// An empty AllowedTools slice allows all registered tools; a non-empty slice
// restricts access to listed tool names or "*".
func (p Principal) AllowsTool(toolName string) bool {
	if len(p.AllowedTools) == 0 {
		return true
	}
	for _, allowed := range p.AllowedTools {
		if allowed == "*" || allowed == toolName {
			return true
		}
	}
	return false
}

// Clone returns a defensive copy of the Principal.
func (p Principal) Clone() Principal {
	cp := p
	if len(p.Roles) > 0 {
		cp.Roles = slices.Clone(p.Roles)
	}
	if len(p.AllowedTools) > 0 {
		cp.AllowedTools = slices.Clone(p.AllowedTools)
	}
	if len(p.Claims) > 0 {
		cp.Claims = make(map[string]string, len(p.Claims))
		maps.Copy(cp.Claims, p.Claims)
	}
	return cp
}

// WithPrincipal attaches an authenticated Principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKeyPrincipal{}, p.Clone())
}

// PrincipalFrom extracts the authenticated Principal from ctx.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(ctxKeyPrincipal{}).(Principal)
	if !ok {
		return Principal{}, false
	}
	return p.Clone(), true
}

// GenerateAPIToken creates a cryptographically random 32-byte API token and
// returns the plaintext token (to show once), a safe display prefix, and its
// lowercase SHA-256 hex digest for storage.
func GenerateAPIToken(prefix string) (plain, displayPrefix, sha256Hex string, err error) {
	buf := make([]byte, apiTokenRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("xmcp: generate random token: %w", err)
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	cleanPrefix := strings.TrimRight(strings.TrimSpace(prefix), "_")
	if cleanPrefix != "" {
		plain = cleanPrefix + "_" + secret
		displayPrefix = cleanPrefix + "_" + secret[:6]
	} else {
		plain = secret
		displayPrefix = secret[:8]
	}
	return plain, displayPrefix, HashAPIToken(plain), nil
}

// HashAPIToken returns the lowercase hex SHA-256 digest of plain.
func HashAPIToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// VerifyTokenHash compares plain against expectedHex in constant time.
func VerifyTokenHash(plain, expectedHex string) bool {
	if plain == "" {
		return false
	}
	expectedBytes, err := decodeSHA256Hex(expectedHex)
	if err != nil {
		return false
	}
	actual := sha256.Sum256([]byte(plain))
	return subtle.ConstantTimeCompare(actual[:], expectedBytes[:]) == 1
}

func decodeSHA256Hex(h string) ([32]byte, error) {
	var out [32]byte
	trimmed := strings.TrimSpace(h)
	if len(trimmed) != 64 {
		return out, ErrInvalidToken
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != 32 {
		return out, ErrInvalidToken
	}
	copy(out[:], raw)
	return out, nil
}

// TokenAuthenticator validates a raw bearer/header API token and returns its
// associated Principal.
type TokenAuthenticator interface {
	Authenticate(ctx context.Context, rawToken string) (Principal, error)
}

// StaticTokenEntry binds a stored SHA-256 token hash to a Principal.
type StaticTokenEntry struct {
	SHA256Hex string
	Principal Principal
}

type compiledTokenEntry struct {
	digest    [32]byte
	principal Principal
}

// StaticTokenAuthenticator is a thread-safe, immutable, zero-write-amplification
// TokenAuthenticator backed by pre-hashed token entries.
type StaticTokenAuthenticator struct {
	byDigest map[[32]byte]compiledTokenEntry
	now      func() time.Time
}

// NewStaticTokenAuthenticator builds an immutable StaticTokenAuthenticator.
// Duplicate or malformed SHA-256 hashes fail immediately.
func NewStaticTokenAuthenticator(entries []StaticTokenEntry) (*StaticTokenAuthenticator, error) {
	return newStaticTokenAuthenticator(entries, time.Now)
}

func newStaticTokenAuthenticator(entries []StaticTokenEntry, nowFn func() time.Time) (*StaticTokenAuthenticator, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	byDigest := make(map[[32]byte]compiledTokenEntry, len(entries))
	for i, entry := range entries {
		digest, err := decodeSHA256Hex(entry.SHA256Hex)
		if err != nil {
			return nil, fmt.Errorf("xmcp: static token entry %d has invalid sha256 hex", i)
		}
		if _, exists := byDigest[digest]; exists {
			return nil, fmt.Errorf("xmcp: duplicate static token digest at index %d", i)
		}
		byDigest[digest] = compiledTokenEntry{
			digest:    digest,
			principal: entry.Principal.Clone(),
		}
	}
	return &StaticTokenAuthenticator{
		byDigest: byDigest,
		now:      nowFn,
	}, nil
}

// Authenticate validates rawToken in constant time and checks disabled, revoked,
// and expiration status.
func (a *StaticTokenAuthenticator) Authenticate(_ context.Context, rawToken string) (Principal, error) {
	if a == nil || rawToken == "" {
		return Principal{}, ErrInvalidToken
	}
	digest := sha256.Sum256([]byte(rawToken))
	entry, ok := a.byDigest[digest]
	if !ok {
		return Principal{}, ErrInvalidToken
	}
	if subtle.ConstantTimeCompare(digest[:], entry.digest[:]) != 1 {
		return Principal{}, ErrInvalidToken
	}
	if entry.principal.Disabled {
		return entry.principal.Clone(), ErrTokenDisabled
	}
	if entry.principal.Revoked {
		return entry.principal.Clone(), ErrTokenRevoked
	}
	if !entry.principal.ExpiresAt.IsZero() && !a.now().Before(entry.principal.ExpiresAt) {
		return entry.principal.Clone(), ErrTokenExpired
	}
	return entry.principal.Clone(), nil
}

// ExtractToken retrieves an API token from Authorization: Bearer <token> or
// fallbackHeader (defaulting to DefaultTokenHeader when empty).
func ExtractToken(r *http.Request, fallbackHeader string) (string, error) {
	if r == nil {
		return "", ErrMissingToken
	}
	if authVals := r.Header.Values("Authorization"); len(authVals) > 0 {
		if len(authVals) > 1 {
			return "", ErrInvalidToken
		}
		raw := strings.TrimSpace(authVals[0])
		scheme, rest, ok := strings.Cut(raw, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return "", ErrInvalidToken
		}
		tok := strings.TrimSpace(rest)
		if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
			return "", ErrInvalidToken
		}
		return tok, nil
	}

	hdr := strings.TrimSpace(fallbackHeader)
	if hdr == "" {
		hdr = DefaultTokenHeader
	}
	vals := r.Header.Values(hdr)
	if len(vals) == 0 {
		return "", ErrMissingToken
	}
	if len(vals) > 1 {
		return "", ErrInvalidToken
	}
	tok := strings.TrimSpace(vals[0])
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", ErrInvalidToken
	}
	return tok, nil
}
