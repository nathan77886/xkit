package xmcp

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func postMCP(t *testing.T, handler http.Handler, remoteAddr, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	switch b := body.(type) {
	case string:
		raw = []byte(b)
	default:
		var err error
		raw, err = json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestServer_ProtocolHandshakeAuthAndRBAC(t *testing.T) {
	adminToken, adminPrefix, adminHash, _ := GenerateAPIToken("adm")
	limitedToken, limitedPrefix, limitedHash, _ := GenerateAPIToken("ro")
	principalIPs, _ := NewIPAllowlist([]string{"203.0.113.10"})

	auth, err := NewStaticTokenAuthenticator([]StaticTokenEntry{
		{
			SHA256Hex: adminHash,
			Principal: Principal{
				TokenID:     "tok-admin",
				TokenPrefix: adminPrefix,
				SubjectID:   "ops-admin",
				TenantID:    "acme",
			},
		},
		{
			SHA256Hex: limitedHash,
			Principal: Principal{
				TokenID:      "tok-ro",
				TokenPrefix:  limitedPrefix,
				SubjectID:    "ops-reader",
				AllowedTools: []string{"echo_profile"},
				AllowedIPs:   principalIPs,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewStaticTokenAuthenticator: %v", err)
	}

	globalIPs, _ := NewIPAllowlist([]string{"203.0.113.0/24"})
	audit := &memAuditSink{}
	srv := NewServer(ServerConfig{
		Enabled:           true,
		ServerName:        "acme-mcp",
		ServerVersion:     "1.0.0",
		GlobalIPAllowlist: globalIPs,
		Authenticator:     auth,
		AuditSink:         audit,
		MaxBodyBytes:      2048,
	})

	type profileIn struct {
		AccountID string `json:"account_id"`
	}
	type profileOut struct {
		AccountID    string `json:"account_id"`
		PasswordHash string `json:"password_hash"`
		TokenSymbol  string `json:"token_symbol"`
	}
	if err := RegisterTool(srv, ToolSpec{Name: "echo_profile", Description: "Fetch profile"}, func(_ context.Context, in profileIn) (profileOut, error) {
		return profileOut{
			AccountID:    in.AccountID,
			PasswordHash: "hashed-secret-value",
			TokenSymbol:  "ACME",
		}, nil
	}); err != nil {
		t.Fatalf("RegisterTool: %v", err)
	}
	if err := RegisterTool(srv, ToolSpec{Name: "echo_profile"}, func(_ context.Context, in profileIn) (profileOut, error) {
		return profileOut{}, nil
	}); err == nil {
		t.Fatal("expected duplicate tool registration to fail")
	}
	if err := RegisterTool(srv, ToolSpec{Name: "admin_stats"}, func(_ context.Context, _ struct{}) (map[string]any, error) {
		return map[string]any{"ok": true}, nil
	}); err != nil {
		t.Fatalf("RegisterTool admin_stats: %v", err)
	}

	// 1. Initialize (2025-03-26)
	rec := postMCP(t, srv, "203.0.113.5:1234", adminToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2024-11-05"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"2024-11-05"`) {
		t.Fatalf("initialize failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Notification returns 202 Accepted
	rec = postMCP(t, srv, "203.0.113.5:1234", adminToken, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("notification status=%d, want 202", rec.Code)
	}

	// 3. Ping
	rec = postMCP(t, srv, "203.0.113.5:1234", adminToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "ping",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("ping status=%d", rec.Code)
	}

	// 4. GET returns 405 with Allow: POST
	getReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getReq.RemoteAddr = "203.0.113.5:1234"
	getReq.Header.Set("Authorization", "Bearer "+adminToken)
	getRec := httptest.NewRecorder()
	srv.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed || getRec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET status=%d allow=%q", getRec.Code, getRec.Header().Get("Allow"))
	}

	// 5. Oversized body returns 413
	bigRec := postMCP(t, srv, "203.0.113.5:1234", adminToken, strings.Repeat("a", 4096))
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d, want 413", bigRec.Code)
	}

	// 6. tools/list sorted and filtered by principal RBAC
	rec = postMCP(t, srv, "203.0.113.10:1234", limitedToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/list",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "echo_profile") || strings.Contains(rec.Body.String(), "admin_stats") {
		t.Fatalf("unexpected tools/list for limited principal: %s", rec.Body.String())
	}

	// 7. tools/call redacts sensitive output fields automatically
	rec = postMCP(t, srv, "203.0.113.10:1234", limitedToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params":  map[string]any{"name": "echo_profile", "arguments": map[string]any{"account_id": "acc-1"}},
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "hashed-secret-value") || !strings.Contains(rec.Body.String(), RedactedPlaceholder) || !strings.Contains(rec.Body.String(), "ACME") {
		t.Fatalf("unexpected echo_profile output: %s", rec.Body.String())
	}

	// 8. Tool RBAC denies disallowed tool
	rec = postMCP(t, srv, "203.0.113.10:1234", limitedToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": "admin_stats"},
	})
	if !strings.Contains(rec.Body.String(), "-32003") {
		t.Fatalf("expected tool RBAC -32003, got: %s", rec.Body.String())
	}

	// 9. Principal AllowedIPs rejects other IP in global allowlist
	rec = postMCP(t, srv, "203.0.113.99:1234", limitedToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "ping",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for principal IP mismatch, got %d", rec.Code)
	}

	// 10. Invalid token rejected without echoing raw token
	rec = postMCP(t, srv, "203.0.113.5:1234", "raw-secret-token-should-never-echo", map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "ping",
	})
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "raw-secret-token-should-never-echo") {
		t.Fatalf("unexpected invalid token response: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 11. Disabled server fails closed with 503 + deny_disabled audit
	disabledAudit := &memAuditSink{}
	disabledSrv := NewServer(ServerConfig{Enabled: false, AuditSink: disabledAudit})
	rec = postMCP(t, disabledSrv, "203.0.113.5:1234", adminToken, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled server status=%d, want 503", rec.Code)
	}
	if evs := disabledAudit.snapshot(); len(evs) != 1 || evs[0].Outcome != OutcomeDenyDisabled {
		t.Fatalf("expected deny_disabled audit event, got %+v", evs)
	}
}

func TestSQLTools_FencingRedactionTruncationErrorsAndMetadata(t *testing.T) {
	if err := RegisterSQLTools(NewServer(ServerConfig{Enabled: true}), SQLToolConfig{}); err == nil {
		t.Fatal("expected RegisterSQLTools with nil DB to fail closed")
	}

	tok, pfx, hash, _ := GenerateAPIToken("sql")
	auth, _ := NewStaticTokenAuthenticator([]StaticTokenEntry{
		{SHA256Hex: hash, Principal: Principal{TokenID: "t1", TokenPrefix: pfx, SubjectID: "analyst"}},
	})

	state := &fakeDBState{
		columns: []string{"id", "token_symbol", "password_hash", "totp_cipher", "session_cipher", "lease_token"},
		rows: [][]driver.Value{
			{int64(1), "ACME", "pw1", "totp1", "sess1", "lease1"},
			{int64(2), "ACME", "pw2", "totp2", "sess2", "lease2"},
			{int64(3), "ACME", "pw3", "totp3", "sess3", "lease3"},
		},
		tablesMeta: [][]driver.Value{
			{"public", "orders", "BASE TABLE"},
			{"public", "vault_keys", "BASE TABLE"},
			{"vault", "secrets", "BASE TABLE"},
		},
		columnsMeta: [][]driver.Value{
			{"public", "id", "bigint", "NO"},
			{"public", "password_hash", "text", "NO"},
			{"public", "hidden_col", "text", "YES"},
		},
	}
	db := newFakeSQLDB(state)
	defer func() { _ = db.Close() }()

	audit := &memAuditSink{}
	srv := NewServer(ServerConfig{
		Enabled:       true,
		Authenticator: auth,
		AuditSink:     audit,
	})
	err := RegisterSQLTools(srv, SQLToolConfig{
		DB:                  db,
		Dialect:             DialectPostgres,
		MaxRows:             2,
		MaxBytes:            1 << 20,
		EnableMetadataTools: true,
		Policy: SQLPolicy{
			DefaultSchema:  "public",
			BlockedSchemas: []string{"vault"},
			BlockedTables:  []string{"vault_keys"},
			BlockedColumns: map[string][]string{"orders": {"hidden_col"}},
		},
	})
	if err != nil {
		t.Fatalf("RegisterSQLTools: %v", err)
	}

	// 1. Execute read-only query with literal, verify redaction + row truncation + session fencing + sanitized audit.
	rec := postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sql_query_readonly",
			"arguments": map[string]any{"sql": "SELECT * FROM orders WHERE email = 'alice@example.com' AND amount = 500"},
		},
	})
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "pw1") || strings.Contains(body, "totp1") || strings.Contains(body, "sess1") || strings.Contains(body, "lease1") {
		t.Fatalf("sensitive columns leaked in SQL response: %s", body)
	}
	if !strings.Contains(body, "ACME") || !strings.Contains(body, `"truncated":true`) || !strings.Contains(body, `"row_count":2`) {
		t.Fatalf("expected ACME preserved and row truncation, got: %s", body)
	}
	execLog := strings.Join(state.snapshotExecLog(), " | ")
	if !strings.Contains(execLog, "SET TRANSACTION READ ONLY") || !strings.Contains(execLog, "SHOW transaction_read_only") {
		t.Fatalf("missing Postgres session fencing: %s", execLog)
	}
	evs := audit.snapshot()
	last := evs[len(evs)-1]
	if last.Outcome != OutcomeAllow || strings.Contains(last.StatementSummary, "alice@example.com") || strings.Contains(last.StatementSummary, "500") {
		t.Fatalf("audit leaked SQL literals or wrong outcome: %+v", last)
	}
	if last.RowCount != 2 || !last.Truncated || len(last.RedactedColumns) < 4 {
		t.Fatalf("unexpected audit stats: %+v", last)
	}

	// 2. Dirty driver error with DSN/IP must be sanitized!
	state.queryErr = errors.New("dial tcp 10.20.30.40:5432: postgres://admin:superpass@10.20.30.40/prod connection refused")
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sql_query_readonly",
			"arguments": map[string]any{"sql": "SELECT id FROM orders"},
		},
	})
	if strings.Contains(rec.Body.String(), "10.20.30.40") || strings.Contains(rec.Body.String(), "superpass") {
		t.Fatalf("dirty driver error leaked to client: %s", rec.Body.String())
	}
	state.queryErr = nil

	// 3. Read-only verification failure must fail closed.
	state.readOnlyResp = "off"
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sql_query_readonly",
			"arguments": map[string]any{"sql": "SELECT id FROM orders"},
		},
	})
	if !strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("expected read-only verification failure to error, got: %s", rec.Body.String())
	}
	state.readOnlyResp = "on"

	// 4. Timeout maps to OutcomeErrorTimeout.
	state.queryDelay = 200 * time.Millisecond
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      13,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sql_query_readonly",
			"arguments": map[string]any{"sql": "SELECT id FROM orders", "timeout_ms": 20},
		},
	})
	evs = audit.snapshot()
	if evs[len(evs)-1].Outcome != OutcomeErrorTimeout {
		t.Fatalf("expected OutcomeErrorTimeout, got %+v (body=%s)", evs[len(evs)-1], rec.Body.String())
	}
	state.queryDelay = 0

	// 5. Metadata tools filter blocked schemas/tables and hide blocked columns.
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      14,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_list_tables", "arguments": map[string]any{}},
	})
	if !strings.Contains(rec.Body.String(), "orders") || strings.Contains(rec.Body.String(), "vault_keys") || strings.Contains(rec.Body.String(), "secrets") {
		t.Fatalf("sql_list_tables leaked blocked tables: %s", rec.Body.String())
	}

	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      15,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_describe_table", "arguments": map[string]any{"table": "orders"}},
	})
	if strings.Contains(rec.Body.String(), "hidden_col") || !strings.Contains(rec.Body.String(), `"sensitive":true`) {
		t.Fatalf("sql_describe_table unexpected output: %s", rec.Body.String())
	}

	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      16,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_describe_table", "arguments": map[string]any{"table": "vault_keys"}},
	})
	if !strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("sql_describe_table should reject blocked table, got: %s", rec.Body.String())
	}
}

func TestSQLTools_MySQLFencingByteLimitAndScopeGuard(t *testing.T) {
	tok, pfx, hash, _ := GenerateAPIToken("my")
	auth, _ := NewStaticTokenAuthenticator([]StaticTokenEntry{
		{SHA256Hex: hash, Principal: Principal{TokenID: "t-my", TokenPrefix: pfx, SubjectID: "analyst", TenantID: "acme"}},
	})

	state := &fakeDBState{
		columns: []string{"id", "payload"},
		rows: [][]driver.Value{
			{int64(1), strings.Repeat("x", 120)},
			{int64(2), strings.Repeat("y", 120)},
		},
	}
	db := newFakeSQLDB(state)
	defer func() { _ = db.Close() }()

	audit := &memAuditSink{}
	srv := NewServer(ServerConfig{
		Enabled:       true,
		Authenticator: auth,
		AuditSink:     audit,
	})
	if err := RegisterSQLTools(srv, SQLToolConfig{
		DB:       db,
		Dialect:  DialectMySQL,
		MaxRows:  100,
		MaxBytes: 180,
		ScopeGuard: func(_ context.Context, _ Principal, insp SQLInspection) error {
			for _, tbl := range insp.ReferencedTables {
				if tbl == "restricted_items" {
					return errors.New("tenant boundary violated")
				}
			}
			return nil
		},
	}); err != nil {
		t.Fatalf("RegisterSQLTools: %v", err)
	}

	// Byte limit truncates before 2nd row, MySQL read-only verify runs.
	rec := postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sql_query_readonly",
			"arguments": map[string]any{"sql": "SELECT id, payload FROM items"},
		},
	})
	if !strings.Contains(rec.Body.String(), `"truncated":true`) || !strings.Contains(rec.Body.String(), `"row_count":1`) {
		t.Fatalf("expected byte-limit truncation to 1 row, got: %s", rec.Body.String())
	}
	execLog := strings.Join(state.snapshotExecLog(), " | ")
	if !strings.Contains(execLog, "SELECT @@transaction_read_only") {
		t.Fatalf("missing MySQL read-only verify query: %s", execLog)
	}

	// ScopeGuard rejection maps to OutcomeDenySQLGuard.
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sql_query_readonly",
			"arguments": map[string]any{"sql": "SELECT id FROM restricted_items"},
		},
	})
	evs := audit.snapshot()
	if !strings.Contains(rec.Body.String(), `"isError":true`) || evs[len(evs)-1].Outcome != OutcomeDenySQLGuard {
		t.Fatalf("expected ScopeGuard deny_sql_guard, got body=%s ev=%+v", rec.Body.String(), evs[len(evs)-1])
	}
}
