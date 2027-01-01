package xmcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/nathan77886/xkit/xctx"
)

// Supported MCP Streamable HTTP protocol versions.
const (
	ProtocolVersion20250326 = "2025-03-26"
	ProtocolVersion20241105 = "2024-11-05"
)

// JSON-RPC 2.0 standard and MCP-specific error codes.
const (
	jsonRPCParseError     = -32700
	jsonRPCInvalidRequest = -32600
	jsonRPCMethodNotFound = -32601
	jsonRPCInvalidParams  = -32602
	jsonRPCInternalError  = -32603
	jsonRPCToolForbidden  = -32003
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (r jsonRPCRequest) isNotification() bool {
	return len(r.ID) == 0
}

func isValidJSONRPCID(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return true
	}
	if trimmed == "null" {
		return true
	}
	if trimmed[0] == '"' {
		var s string
		return json.Unmarshal([]byte(trimmed), &s) == nil
	}
	if trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9') {
		var n json.Number
		return json.Unmarshal([]byte(trimmed), &n) == nil
	}
	return false
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type initializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

type initializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    serverCapabilities `json:"capabilities"`
	ServerInfo      serverInfo         `json:"serverInfo"`
}

type serverCapabilities struct {
	Tools toolsCapability `json:"tools"`
}

type toolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ToolAnnotations communicates safety hints to MCP clients.
type ToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

// ToolDefinition is a single entry returned by tools/list.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations ToolAnnotations `json:"annotations"`
}

type listToolsResult struct {
	Tools []ToolDefinition `json:"tools"`
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ContentBlock represents an MCP tool result content item.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// CallToolResult is the standard MCP tools/call response payload.
type CallToolResult struct {
	Content           []ContentBlock `json:"content"`
	StructuredContent any            `json:"structuredContent,omitempty"`
	IsError           bool           `json:"isError,omitempty"`
}

// ToolError is a client-safe business/policy error returned by a tool handler
// and rendered as CallToolResult{IsError: true}.
type ToolError struct {
	Outcome AuditOutcome
	Code    string
	Message string
}

// NewToolError constructs a safe ToolError for semantic tool handlers.
func NewToolError(code, message string) *ToolError {
	return &ToolError{
		Outcome: OutcomeErrorExec,
		Code:    code,
		Message: message,
	}
}

func newToolError(outcome AuditOutcome, code, message string) *ToolError {
	return &ToolError{
		Outcome: outcome,
		Code:    code,
		Message: message,
	}
}

// Error implements the error interface.
func (e *ToolError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func asToolError(err error) (*ToolError, bool) {
	var te *ToolError
	if errors.As(err, &te) && te != nil {
		return te, true
	}
	return nil, false
}

func negotiateProtocolVersion(requested string) string {
	switch requested {
	case ProtocolVersion20250326, ProtocolVersion20241105:
		return requested
	default:
		return ProtocolVersion20250326
	}
}

func (s *Server) dispatchRPC(ctx context.Context, w http.ResponseWriter, req jsonRPCRequest, principal Principal, ev *AuditEvent) {
	switch req.Method {
	case "initialize":
		var params initializeParams
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		res := initializeResult{
			ProtocolVersion: negotiateProtocolVersion(params.ProtocolVersion),
			Capabilities:    serverCapabilities{Tools: toolsCapability{ListChanged: false}},
			ServerInfo:      serverInfo{Name: s.serverName, Version: s.serverVersion},
		}
		ev.Outcome = OutcomeAllow
		writeJSONRPCResult(w, req.ID, res)

	case "ping":
		ev.Outcome = OutcomeAllow
		writeJSONRPCResult(w, req.ID, map[string]any{})

	case "tools/list":
		ev.Outcome = OutcomeAllow
		writeJSONRPCResult(w, req.ID, listToolsResult{Tools: s.listToolsFor(principal)})

	case "tools/call":
		s.handleToolCall(ctx, w, req, principal, ev)

	default:
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "method_not_found"
		writeJSONRPCError(w, req.ID, jsonRPCMethodNotFound, "method not found")
	}
}

func (s *Server) handleToolCall(ctx context.Context, w http.ResponseWriter, req jsonRPCRequest, principal Principal, ev *AuditEvent) {
	var params callToolParams
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "invalid_params"
		writeJSONRPCError(w, req.ID, jsonRPCInvalidParams, "invalid tools/call parameters")
		return
	}
	ev.ToolName = params.Name
	ev.ArgumentsSummary = s.redactor.summarizeArguments(params.Name, params.Arguments)

	s.mu.RLock()
	tool, exists := s.tools[params.Name]
	s.mu.RUnlock()
	if !exists {
		ev.Outcome = OutcomeErrorProtocol
		ev.ErrorCode = "tool_not_found"
		writeJSONRPCError(w, req.ID, jsonRPCInvalidParams, "unknown tool")
		return
	}
	if !principal.AllowsTool(params.Name) {
		ev.Outcome = OutcomeDenyToolACL
		ev.ErrorCode = "tool_not_allowed"
		writeJSONRPCError(w, req.ID, jsonRPCToolForbidden, "tool access denied")
		return
	}

	out, err := tool.handler(ctx, params.Arguments)
	if err != nil {
		s.writeToolError(w, req.ID, err, ev)
		return
	}

	redacted, redactedCols := s.redactor.RedactValue(out)
	encoded, err := json.Marshal(redacted)
	if err != nil {
		ev.Outcome = OutcomeErrorExec
		ev.ErrorCode = "marshal_error"
		writeJSONRPCError(w, req.ID, jsonRPCInternalError, "failed to encode tool output")
		return
	}
	if len(encoded) > s.maxOutputBytes {
		ev.Outcome = OutcomeErrorExec
		ev.ErrorCode = "output_too_large"
		ev.Truncated = true
		res := CallToolResult{
			IsError: true,
			Content: []ContentBlock{{Type: "text", Text: "tool output exceeded maximum allowed size"}},
		}
		writeJSONRPCResult(w, req.ID, res)
		return
	}

	ev.Outcome = OutcomeAllow
	ev.BytesOut = len(encoded)
	if len(redactedCols) > 0 {
		ev.RedactedColumns = mergeSortedUnique(ev.RedactedColumns, redactedCols)
	}

	res := CallToolResult{
		Content:           []ContentBlock{{Type: "text", Text: string(encoded)}},
		StructuredContent: redacted,
		IsError:           false,
	}
	writeJSONRPCResult(w, req.ID, res)
}

func (s *Server) writeToolError(w http.ResponseWriter, id json.RawMessage, err error, ev *AuditEvent) {
	if te, ok := asToolError(err); ok {
		if te.Outcome != "" {
			ev.Outcome = te.Outcome
		} else {
			ev.Outcome = OutcomeErrorExec
		}
		ev.ErrorCode = te.Code
		res := CallToolResult{
			IsError: true,
			Content: []ContentBlock{{Type: "text", Text: te.Message}},
		}
		writeJSONRPCResult(w, id, res)
		return
	}
	if errors.Is(err, context.DeadlineExceeded) {
		ev.Outcome = OutcomeErrorTimeout
		ev.ErrorCode = "timeout"
		res := CallToolResult{
			IsError: true,
			Content: []ContentBlock{{Type: "text", Text: "tool execution timed out"}},
		}
		writeJSONRPCResult(w, id, res)
		return
	}
	ev.Outcome = OutcomeErrorExec
	ev.ErrorCode = "tool_exec_error"
	res := CallToolResult{
		IsError: true,
		Content: []ContentBlock{{Type: "text", Text: "tool execution failed"}},
	}
	writeJSONRPCResult(w, id, res)
}

func (s *Server) listToolsFor(p Principal) []ToolDefinition {
	s.mu.RLock()
	defs := make([]ToolDefinition, 0, len(s.tools))
	for _, t := range s.tools {
		if p.AllowsTool(t.def.Name) {
			defs = append(defs, t.def)
		}
	}
	s.mu.RUnlock()
	slices.SortFunc(defs, func(a, b ToolDefinition) int {
		return strings.Compare(a.Name, b.Name)
	})
	return defs
}

func writeJSONRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeJSONRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: msg},
	})
}

func writeHTTPError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	media, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(media), "application/json")
}

func resolveRequestID(r *http.Request) string {
	if id := xctx.RequestID(r.Context()); id != "" {
		return id
	}
	if id := strings.TrimSpace(r.Header.Get("X-Request-ID")); id != "" && len(id) <= 128 {
		return id
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func principalLimitKey(p Principal) string {
	if p.TokenID != "" {
		return "tok:" + p.TokenID
	}
	if p.SubjectID != "" {
		return "sub:" + p.SubjectID
	}
	return "pfx:" + p.TokenPrefix
}

func classifyAuthError(err error) string {
	switch {
	case errors.Is(err, ErrTokenDisabled):
		return "token_disabled"
	case errors.Is(err, ErrTokenRevoked):
		return "token_revoked"
	case errors.Is(err, ErrTokenExpired):
		return "token_expired"
	default:
		return "invalid_token"
	}
}

func mergeAuditCollector(ev *AuditEvent, c *auditCollector) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.statementSummary != "" {
		ev.StatementSummary = c.statementSummary
	}
	if c.statementSHA256 != "" {
		ev.StatementSHA256 = c.statementSHA256
	}
	if len(c.referencedTables) > 0 {
		ev.ReferencedTables = append([]string(nil), c.referencedTables...)
	}
	if len(c.redactedColumns) > 0 {
		ev.RedactedColumns = mergeSortedUnique(ev.RedactedColumns, c.redactedColumns)
	}
	if c.rowCount > 0 {
		ev.RowCount = c.rowCount
	}
	if c.bytesOut > 0 && ev.BytesOut == 0 {
		ev.BytesOut = c.bytesOut
	}
	if c.truncated {
		ev.Truncated = true
	}
}

func mergeSortedUnique(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		set[s] = struct{}{}
	}
	for _, s := range b {
		set[s] = struct{}{}
	}
	return sortedKeys(set)
}
