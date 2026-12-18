package xadmin

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nathan77886/xkit/xasync"
	"github.com/nathan77886/xkit/xctx"
	"github.com/nathan77886/xkit/xerr"
	"github.com/nathan77886/xkit/xresp"
)

var (
	ErrInvalidToken = errors.New("xadmin: invalid jwt")
	ErrTokenExpired = errors.New("xadmin: token expired")
	ErrUserInactive = errors.New("xadmin: user inactive")
)

// Claims represents standard HS256 JWT claims.
type Claims struct {
	SubjectID string   `json:"sub"`
	TenantID  string   `json:"tid,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
}

// ActiveUserChecker verifies that the authenticated subject is still active.
type ActiveUserChecker func(ctx context.Context, subjectID string) (bool, error)

// JWTManager issues and verifies HS256 JWTs with zero external dependencies.
type JWTManager struct {
	secret      []byte
	activeCheck ActiveUserChecker
	nowFn       func() time.Time
}

// NewJWTManager constructs a JWTManager.
func NewJWTManager(secret []byte, activeCheck ActiveUserChecker) (*JWTManager, error) {
	if len(secret) < 16 {
		return nil, errors.New("xadmin: jwt secret must be at least 16 bytes")
	}
	return &JWTManager{
		secret:      append([]byte(nil), secret...),
		activeCheck: activeCheck,
		nowFn:       time.Now,
	}, nil
}

// Issue signs Claims using HS256.
func (m *JWTManager) Issue(c Claims) (string, error) {
	if c.IssuedAt == 0 {
		c.IssuedAt = m.nowFn().UTC().Unix()
	}
	headerRaw := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payloadRaw := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := headerRaw + "." + payloadRaw
	sig := m.sign([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify validates HS256 signature, expiration, and optional active-user hook.
func (m *JWTManager) Verify(ctx context.Context, token string) (Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return Claims{}, ErrInvalidToken
	}
	signingInput := parts[0] + "." + parts[1]
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	expectedSig := m.sign([]byte(signingInput))
	if subtle.ConstantTimeCompare(gotSig, expectedSig) != 1 {
		return Claims{}, ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var c Claims
	if err := json.Unmarshal(payloadBytes, &c); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if c.ExpiresAt > 0 && m.nowFn().UTC().Unix() >= c.ExpiresAt {
		return Claims{}, ErrTokenExpired
	}
	if m.activeCheck != nil {
		active, err := m.activeCheck(ctx, c.SubjectID)
		if err != nil {
			return Claims{}, err
		}
		if !active {
			return Claims{}, ErrUserInactive
		}
	}
	return c, nil
}

func (m *JWTManager) sign(data []byte) []byte {
	mac := hmac.New(sha256.New, m.secret)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// RequirePermission enforces table-driven RBAC permission codes on HTTP routes.
func RequirePermission(code string, resolvePerms func(ctx context.Context, id xctx.Identity) ([]string, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, ok := xctx.IdentityFrom(r.Context())
			if !ok || id.SubjectID == "" {
				xresp.WriteError(w, r, xerr.Unauthenticated("authentication required"))
				return
			}
			if resolvePerms == nil {
				xresp.WriteError(w, r, xerr.PermissionDenied("rbac resolver not configured"))
				return
			}
			perms, err := resolvePerms(r.Context(), id)
			if err != nil {
				xresp.WriteError(w, r, xerr.Internal("permission check failed").WithCause(err))
				return
			}
			if !slices.Contains(perms, code) && !slices.Contains(perms, "*") {
				xresp.WriteError(w, r, xerr.PermissionDenied("missing permission: "+code))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// GenerateTOTP computes a 6-digit RFC 6238 TOTP code for the given base32 secret and time.
func GenerateTOTP(secretBase32 string, at time.Time) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(cleaned, "="))
	if err != nil {
		return "", fmt.Errorf("xadmin: invalid totp secret: %w", err)
	}
	counter := uint64(at.UTC().Unix() / 30)
	return hotp(key, counter), nil
}

// VerifyTOTP validates a 6-digit RFC 6238 TOTP code across [-1, 0, +1] 30-second steps
// using constant-time comparison.
func VerifyTOTP(secretBase32, code string, at time.Time) (bool, error) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false, nil
	}
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(cleaned, "="))
	if err != nil {
		return false, fmt.Errorf("xadmin: invalid totp secret: %w", err)
	}
	baseStep := at.UTC().Unix() / 30
	matched := 0
	for delta := int64(-1); delta <= 1; delta++ {
		step := baseStep + delta
		if step < 0 {
			continue
		}
		cand := hotp(key, uint64(step))
		matched |= subtle.ConstantTimeCompare([]byte(cand), []byte(code))
	}
	return matched == 1, nil
}

func hotp(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", binCode%1000000)
}

// AuditEntry represents an admin audit event.
type AuditEntry struct {
	SubjectID string
	Action    string
	Resource  string
	Status    int
	Detail    string
	At        time.Time
}

// AuditSink persists a batch of AuditEntry records.
type AuditSink func(ctx context.Context, batch []AuditEntry) error

// AuditWriter buffers audit entries and flushes them in batches on an xasync.Runner.
type AuditWriter struct {
	sink          AuditSink
	batchSize     int
	flushInterval time.Duration
	ch            chan AuditEntry
	runner        *xasync.Runner

	mu     sync.Mutex
	cancel context.CancelFunc
}

// NewAuditWriter constructs an AuditWriter.
func NewAuditWriter(sink AuditSink, bufferSize, batchSize int, flushInterval time.Duration) *AuditWriter {
	if bufferSize <= 0 {
		bufferSize = 256
	}
	if batchSize <= 0 {
		batchSize = 32
	}
	if flushInterval <= 0 {
		flushInterval = time.Second
	}
	return &AuditWriter{
		sink:          sink,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		ch:            make(chan AuditEntry, bufferSize),
		runner:        xasync.New(xasync.WithConcurrency(1)),
	}
}

// Record enqueues an audit entry non-blockingly.
func (w *AuditWriter) Record(entry AuditEntry) bool {
	if entry.At.IsZero() {
		entry.At = time.Now().UTC()
	}
	select {
	case w.ch <- entry:
		return true
	default:
		return false
	}
}

// Start starts the background batch flush loop.
func (w *AuditWriter) Start(ctx context.Context) error {
	w.mu.Lock()
	if w.cancel != nil {
		w.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	w.mu.Unlock()

	return w.runner.Go(runCtx, func(loopCtx context.Context) {
		ticker := time.NewTicker(w.flushInterval)
		defer ticker.Stop()

		batch := make([]AuditEntry, 0, w.batchSize)
		flush := func() {
			if len(batch) == 0 || w.sink == nil {
				return
			}
			out := append([]AuditEntry(nil), batch...)
			batch = batch[:0]
			_ = w.sink(context.Background(), out)
		}

		for {
			select {
			case <-loopCtx.Done():
				for {
					select {
					case e := <-w.ch:
						batch = append(batch, e)
						if len(batch) >= w.batchSize {
							flush()
						}
					default:
						flush()
						return
					}
				}
			case e := <-w.ch:
				batch = append(batch, e)
				if len(batch) >= w.batchSize {
					flush()
				}
			case <-ticker.C:
				flush()
			}
		}
	})
}

// Stop flushes remaining buffered entries and stops the worker.
func (w *AuditWriter) Stop(ctx context.Context) error {
	w.mu.Lock()
	cancel := w.cancel
	w.cancel = nil
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return w.runner.Close(ctx)
}
