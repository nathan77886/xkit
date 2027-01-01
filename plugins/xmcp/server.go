package xmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/nathan77886/xkit/xctx"
)

const (
	defaultMaxBodyBytes   int64 = 64 * 1024
	defaultMaxOutputBytes int   = 2 << 20
	defaultServerName           = "xmcp"
	defaultServerVersion        = "0.1.0"
)

// Validator may be implemented by typed tool input structs to enforce
// domain-level input validation before the handler executes.
type Validator interface {
	Validate() error
}

// ToolSpec describes a registered MCP tool.
type ToolSpec struct {
	Name        string
	Description string
	InputSchema map[string]any
}

// ToolFunc is a strongly-typed MCP tool handler.
type ToolFunc[In, Out any] func(ctx context.Context, in In) (Out, error)

type registeredTool struct {
	def     ToolDefinition
	handler func(ctx context.Context, rawArgs json.RawMessage) (any, error)
}

// ServerConfig configures an MCP Streamable HTTP Server.
type ServerConfig struct {
	// Enabled is a fail-closed master switch. When false, all requests are
	// rejected with HTTP 503 and audited as deny_disabled.
	Enabled bool

	ServerName    string
	ServerVersion string

	IPResolver        *IPResolver
	GlobalIPAllowlist *IPAllowlist
	Authenticator     TokenAuthenticator
	TokenHeader       string
	Limiter           Limiter
	Redactor          *Redactor
	AuditSink         AuditSink

	MaxBodyBytes   int64
	MaxOutputBytes int
	Now            func() time.Time
}

// Server implements a stateless MCP Streamable HTTP JSON-RPC 2.0 handler with
// layered security controls and mandatory structured auditing.
type Server struct {
	enabled       bool
	serverName    string
	serverVersion string

	ipResolver        *IPResolver
	globalIPAllowlist *IPAllowlist
	authenticator     TokenAuthenticator
	tokenHeader       string
	limiter           Limiter
	redactor          *Redactor
	auditSink         AuditSink

	maxBodyBytes   int64
	maxOutputBytes int
	now            func() time.Time

	mu    sync.RWMutex
	tools map[string]registeredTool
}

// NewServer constructs a new MCP Server with safe fail-closed defaults.
func NewServer(cfg ServerConfig) *Server {
	name := strings.TrimSpace(cfg.ServerName)
	if name == "" {
		name = defaultServerName
	}
	ver := strings.TrimSpace(cfg.ServerVersion)
	if ver == "" {
		ver = defaultServerVersion
	}
	ipRes := cfg.IPResolver
	if ipRes == nil {
		ipRes, _ = NewIPResolver(IPResolverConfig{})
	}
	lim := cfg.Limiter
	if lim == nil {
		lim = NewMemoryLimiter(LimitConfig{})
	}
	red := cfg.Redactor
	if red == nil {
		red = NewRedactor(RedactConfig{})
	}
	sink := cfg.AuditSink
	if sink == nil {
		sink = NewSlogAuditSink(nil)
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	maxOut := cfg.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultMaxOutputBytes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Server{
		enabled:           cfg.Enabled,
		serverName:        name,
		serverVersion:     ver,
		ipResolver:        ipRes,
		globalIPAllowlist: cfg.GlobalIPAllowlist,
		authenticator:     cfg.Authenticator,
		tokenHeader:       cfg.TokenHeader,
		limiter:           lim,
		redactor:          red,
		auditSink:         sink,
		maxBodyBytes:      maxBody,
		maxOutputBytes:    maxOut,
		now:               nowFn,
		tools:             make(map[string]registeredTool),
	}
}

// RegisterTool registers a typed semantic tool on srv. Duplicate tool names
// fail immediately.
func RegisterTool[In, Out any](srv *Server, spec ToolSpec, handler ToolFunc[In, Out]) error {
	if srv == nil {
		return errors.New("xmcp: nil server")
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return errors.New("xmcp: tool name is required")
	}
	if handler == nil {
		return errors.New("xmcp: tool handler is required")
	}

	schema := spec.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object", "properties": map[string]any{}}
	}

	def := ToolDefinition{
		Name:        name,
		Description: spec.Description,
		InputSchema: schema,
		Annotations: ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			OpenWorldHint:   false,
		},
	}

	wrapped := func(ctx context.Context, rawArgs json.RawMessage) (any, error) {
		var in In
		payload := bytes.TrimSpace(rawArgs)
		if len(payload) > 0 && string(payload) != "null" {
			dec := json.NewDecoder(bytes.NewReader(payload))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&in); err != nil {
				return nil, newToolError(OutcomeErrorProtocol, "invalid_arguments", "invalid tool arguments")
			}
			if err := dec.Decode(&struct{}{}); err != io.EOF {
				return nil, newToolError(OutcomeErrorProtocol, "invalid_arguments", "trailing data in tool arguments")
			}
		}
		if v, ok := any(in).(Validator); ok {
			if err := v.Validate(); err != nil {
				return nil, newToolError(OutcomeErrorProtocol, "invalid_arguments", err.Error())
			}
		}
		return handler(ctx, in)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if _, exists := srv.tools[name]; exists {
		return fmt.Errorf("xmcp: duplicate tool registration %q", name)
	}
	srv.tools[name] = registeredTool{def: def, handler: wrapped}
	return nil
}

// ServeHTTP handles MCP Streamable HTTP JSON-RPC 2.0 requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	reqID := resolveRequestID(r)
	ev := AuditEvent{
		Timestamp: start.UTC(),
		RequestID: reqID,
		Outcome:   OutcomeErrorProtocol,
	}
	collector := &auditCollector{}
	defer func() {
		ev.DurationMs = s.now().Sub(start).Milliseconds()
		mergeAuditCollector(&ev, collector)
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
		defer cancel()
		_ = s.auditSink.Record(auditCtx, ev)
	}()

	if !s.enabled {
		ev.Outcome = OutcomeDenyDisabled
		ev.ErrorCode = "mcp_disabled"
		writeHTTPError(w, http.StatusServiceUnavailable, "mcp endpoint disabled")
		return
	}

	clientIP, err := s.ipResolver.Resolve(r)
	if err != nil {
		ev.Outcome = OutcomeDenyIP
		ev.ErrorCode = "invalid_client_ip"
		writeHTTPError(w, http.StatusForbidden, "client IP rejected")
		return
	}
	ev.ClientIP = clientIP.String()

	if s.globalIPAllowlist != nil && !s.globalIPAllowlist.Allows(clientIP) {
		ev.Outcome = OutcomeDenyIP
		ev.ErrorCode = "ip_not_allowed"
		writeHTTPError(w, http.StatusForbidden, "client IP not allowed")
		return
	}

	principal, ok := s.authenticateRequest(w, r, clientIP, &ev)
	if !ok {
		return
	}

	limitKey := principalLimitKey(principal)
	release, err := s.limiter.Acquire(r.Context(), limitKey)
	if err != nil {
		ev.Outcome = OutcomeDenyRate
		if errors.Is(err, ErrConcurrencyLimitExceeded) {
			ev.ErrorCode = "concurrency_limit"
		} else {
			ev.ErrorCode = "rate_limit"
		}
		writeHTTPError(w, http.StatusTooManyRequests, "rate or concurrency limit exceeded")
		return
	}
	defer release()

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "method_not_allowed"
		writeHTTPError(w, http.StatusMethodNotAllowed, "only POST is supported")
		return
	}

	if !isJSONContentType(r.Header.Get("Content-Type")) {
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "unsupported_media_type"
		writeHTTPError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	body, ok := s.readRequestBody(w, r, &ev)
	if !ok {
		return
	}

	trimmedBody := bytes.TrimSpace(body)
	if len(trimmedBody) > 0 && trimmedBody[0] == '[' {
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "invalid_request"
		writeJSONRPCError(w, nil, jsonRPCInvalidRequest, "JSON-RPC batch requests are not supported")
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(trimmedBody, &req); err != nil {
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "parse_error"
		writeJSONRPCError(w, nil, jsonRPCParseError, "invalid JSON payload")
		return
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" || !isValidJSONRPCID(req.ID) {
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "invalid_request"
		writeJSONRPCError(w, nil, jsonRPCInvalidRequest, "invalid JSON-RPC 2.0 request")
		return
	}
	ev.MCPMethod = req.Method

	if req.isNotification() {
		if !strings.HasPrefix(req.Method, "notifications/") {
			ev.Outcome = OutcomeErrorProtocol
			ev.ErrorCode = "invalid_request"
			writeJSONRPCError(w, nil, jsonRPCInvalidRequest, "missing request id for non-notification method")
			return
		}
		ev.Outcome = OutcomeAllow
		w.WriteHeader(http.StatusAccepted)
		return
	}

	ctx := xctx.WithRequestID(r.Context(), reqID)
	ctx = WithPrincipal(ctx, principal)
	ctx = withAuditCollector(ctx, collector)
	s.dispatchRPC(ctx, w, req, principal, &ev)
}

func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request, clientIP netip.Addr, ev *AuditEvent) (Principal, bool) {
	if s.authenticator == nil {
		ev.Outcome = OutcomeDenyAuth
		ev.ErrorCode = "auth_unconfigured"
		writeHTTPError(w, http.StatusUnauthorized, "unauthorized")
		return Principal{}, false
	}
	rawToken, err := ExtractToken(r, s.tokenHeader)
	if err != nil {
		ev.Outcome = OutcomeDenyAuth
		ev.ErrorCode = "missing_or_malformed_token"
		writeHTTPError(w, http.StatusUnauthorized, "unauthorized")
		return Principal{}, false
	}
	principal, err := s.authenticator.Authenticate(r.Context(), rawToken)
	ev.TokenID = principal.TokenID
	ev.TokenPrefix = principal.TokenPrefix
	ev.SubjectID = principal.SubjectID
	ev.TenantID = principal.TenantID
	if err != nil {
		ev.Outcome = OutcomeDenyAuth
		ev.ErrorCode = classifyAuthError(err)
		writeHTTPError(w, http.StatusUnauthorized, "unauthorized")
		return Principal{}, false
	}
	if principal.AllowedIPs != nil && !principal.AllowedIPs.Allows(clientIP) {
		ev.Outcome = OutcomeDenyIP
		ev.ErrorCode = "principal_ip_not_allowed"
		writeHTTPError(w, http.StatusForbidden, "client IP not allowed for token")
		return Principal{}, false
	}
	return principal, true
}

func (s *Server) readRequestBody(w http.ResponseWriter, r *http.Request, ev *AuditEvent) ([]byte, bool) {
	limited := http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		ev.Outcome = OutcomeErrorProtocol
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			ev.ErrorCode = "body_too_large"
			writeHTTPError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return nil, false
		}
		ev.ErrorCode = "body_read_error"
		writeHTTPError(w, http.StatusBadRequest, "failed to read request body")
		return nil, false
	}
	return body, true
}
