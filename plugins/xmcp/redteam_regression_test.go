package xmcp

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestRedTeam_P0_SQLGuardBypasses covers P0-1, P0-2, P0-3, P0-4, P1-2, and P1-3.
func TestRedTeam_P0_SQLGuardBypasses(t *testing.T) {
	pgPolicy := SQLPolicy{
		Dialect:        DialectPostgres,
		DefaultSchema:  "public",
		BlockedSchemas: []string{"vault"},
		BlockedTables:  []string{"public.admin_users", "vault_keys"},
	}

	p0Cases := []struct {
		name    string
		policy  SQLPolicy
		sql     string
		wantErr error
	}{
		// P0-1: Parenthesized joins, ONLY(...), comma after JOIN/alias/TABLESAMPLE/index hint, 3-part ref
		{
			name:    "P0-1 parenthesized join in FROM",
			policy:  pgPolicy,
			sql:     "SELECT * FROM (admin_users JOIN orders ON admin_users.id = orders.user_id)",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 parenthesized join in JOIN RHS",
			policy:  pgPolicy,
			sql:     "SELECT * FROM orders JOIN (admin_users JOIN orders o2 ON true) ON true",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 ONLY parenthesized blocked table",
			policy:  pgPolicy,
			sql:     "SELECT * FROM ONLY (admin_users)",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 ONLY parenthesized pg_shadow",
			policy:  pgPolicy,
			sql:     "SELECT * FROM ONLY (pg_shadow)",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 comma table after JOIN ON",
			policy:  pgPolicy,
			sql:     "SELECT * FROM orders JOIN items ON orders.id = items.order_id, admin_users",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 comma table after column alias list",
			policy:  pgPolicy,
			sql:     "SELECT * FROM orders AS o(id), admin_users",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 comma table after TABLESAMPLE",
			policy:  pgPolicy,
			sql:     "SELECT * FROM orders TABLESAMPLE SYSTEM (10), admin_users",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 comma table after MySQL USE INDEX hint",
			policy:  SQLPolicy{Dialect: DialectMySQL, BlockedTables: []string{"admin_users"}},
			sql:     "SELECT * FROM orders USE INDEX (idx_created), admin_users",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-1 3-part catalog.schema.table rejected",
			policy:  pgPolicy,
			sql:     "SELECT * FROM otherdb.public.orders",
			wantErr: ErrSQLTableDenied,
		},

		// P0-2: Scoped CTEs cannot shadow outer real tables or built-in blocked tables
		{
			name: "P0-2 subquery CTE cannot shadow outer allowlist bypass",
			policy: SQLPolicy{
				Dialect:       DialectPostgres,
				DefaultSchema: "public",
				AllowedTables: []string{"orders"},
			},
			sql:     "SELECT * FROM admin_users WHERE EXISTS (WITH admin_users AS (SELECT 1) SELECT 1)",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-2 subquery CTE cannot shadow pg_shadow",
			policy:  pgPolicy,
			sql:     "SELECT * FROM pg_shadow WHERE EXISTS (WITH pg_shadow AS (SELECT 1) SELECT 1)",
			wantErr: ErrSQLTableDenied,
		},

		// P0-3: PostgreSQL Unicode escape identifiers/strings and UESCAPE
		{
			name:    "P0-3 unicode escaped table identifier",
			policy:  pgPolicy,
			sql:     `SELECT * FROM U&"admin_users"`,
			wantErr: ErrSQLUnicodeEscape,
		},
		{
			name:    "P0-3 unicode escaped function name",
			policy:  pgPolicy,
			sql:     `SELECT U&"\0070g_sleep"(5)`,
			wantErr: ErrSQLUnicodeEscape,
		},
		{
			name:    "P0-3 UESCAPE keyword rejected",
			policy:  pgPolicy,
			sql:     `SELECT 'abc' UESCAPE '!' FROM orders`,
			wantErr: ErrSQLForbiddenKeyword,
		},

		// P0-4: MySQL dialect lexer differentials
		{
			name:    "P0-4 MySQL hash line comment exposes UNION SELECT blocked table",
			policy:  SQLPolicy{Dialect: DialectMySQL, BlockedTables: []string{"admin_users"}},
			sql:     "SELECT * FROM orders WHERE id = 1 # '\nUNION SELECT * FROM admin_users -- '",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P0-4 conditional comment /*! rejected in all dialects",
			policy:  SQLPolicy{Dialect: DialectMySQL},
			sql:     "SELECT 1 /*! UNION SELECT * FROM admin_users */",
			wantErr: ErrSQLConditionalComment,
		},
		{
			name:    "P0-4 nested block comment rejected in MySQL dialect",
			policy:  SQLPolicy{Dialect: DialectMySQL},
			sql:     "SELECT 1 /* /* */ UNION SELECT * FROM admin_users -- */",
			wantErr: ErrSQLAmbiguousComment,
		},
		{
			name:    "P0-4 backslash-escaped double quote rejected in MySQL dialect",
			policy:  SQLPolicy{Dialect: DialectMySQL},
			sql:     `SELECT "a\" , " UNION SELECT * FROM admin_users`,
			wantErr: ErrSQLAmbiguousQuote,
		},

		// P1-2: DefaultSchema normalization for BlockedTables and builtin mysql.user
		{
			name:    "P1-2 DefaultSchema public matches public.admin_users",
			policy:  pgPolicy,
			sql:     "SELECT * FROM admin_users",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P1-2 DefaultSchema mysql matches builtin mysql.user",
			policy:  SQLPolicy{Dialect: DialectMySQL, DefaultSchema: "mysql"},
			sql:     "SELECT * FROM user",
			wantErr: ErrSQLTableDenied,
		},

		// P1-3: Expanded blocked functions and system tables
		{
			name:    "P1-3 schema_to_xml blocked",
			policy:  pgPolicy,
			sql:     "SELECT schema_to_xml('public', true, false, '')",
			wantErr: ErrSQLForbiddenFunc,
		},
		{
			name:    "P1-3 MySQL load_file blocked",
			policy:  SQLPolicy{Dialect: DialectMySQL},
			sql:     "SELECT load_file('/etc/passwd')",
			wantErr: ErrSQLForbiddenFunc,
		},
		{
			name:    "P1-3 current_setting blocked",
			policy:  pgPolicy,
			sql:     "SELECT current_setting('log_statement')",
			wantErr: ErrSQLForbiddenFunc,
		},
		{
			name:    "P1-3 pg_stat_activity blocked",
			policy:  pgPolicy,
			sql:     "SELECT * FROM pg_stat_activity",
			wantErr: ErrSQLTableDenied,
		},
		{
			name:    "P1-3 pg_hba_file_rules blocked",
			policy:  pgPolicy,
			sql:     "SELECT * FROM pg_hba_file_rules",
			wantErr: ErrSQLTableDenied,
		},
	}

	for _, tc := range p0Cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := InspectReadOnlySQL(tc.sql, tc.policy)
			if err == nil {
				t.Fatalf("expected error %v for %q, got nil", tc.wantErr, tc.sql)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestRedTeam_P0_5_DeepContainerRedaction verifies nested structs, typed maps,
// typed slices, and json.RawMessage inside map[string]any / []any are redacted.
func TestRedTeam_P0_5_DeepContainerRedaction(t *testing.T) {
	type nestedUser struct {
		Name         string `json:"name"`
		PasswordHash string `json:"password_hash"`
		APIKey       string `json:"api_key"`
	}
	red := NewRedactor(RedactConfig{})

	input := map[string]any{
		"user":    nestedUser{Name: "alice", PasswordHash: "pw-secret", APIKey: "sk-123"},
		"headers": map[string]string{"authorization_token": "tok-secret", "accept": "application/json"},
		"raw":     json.RawMessage(`{"secret_key":"top-secret","ok":"yes"}`),
		"list":    []any{nestedUser{Name: "bob", PasswordHash: "bob-pw"}},
		"bad":     make(chan int), // unmarshalable must fail-closed to [REDACTED]
	}

	out, cols := red.RedactMap(input)
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal redacted map: %v", err)
	}
	s := string(encoded)
	for _, leaked := range []string{"pw-secret", "sk-123", "tok-secret", "top-secret", "bob-pw"} {
		if strings.Contains(s, leaked) {
			t.Fatalf("deep redaction leaked %q in %s", leaked, s)
		}
	}
	if !strings.Contains(s, `"alice"`) || !strings.Contains(s, `"application/json"`) || len(cols) < 4 {
		t.Fatalf("unexpected redacted output=%s cols=%v", s, cols)
	}
}

// TestRedTeam_P1_1_AuditArgumentsAndFallbackSanitizer verifies sql_query_readonly
// arguments_summary masks SQL literals and fallbackSanitizeSQL never leaks secrets.
func TestRedTeam_P1_1_AuditArgumentsAndFallbackSanitizer(t *testing.T) {
	red := NewRedactor(RedactConfig{})
	args := json.RawMessage(`{"sql":"SELECT * FROM accounts WHERE api_key = 'sk_live_99999' AND pin = 4321","max_rows":10}`)
	summary := red.summarizeArguments("sql_query_readonly", args)
	if strings.Contains(summary, "sk_live_99999") || strings.Contains(summary, "4321") {
		t.Fatalf("ArgumentsSummary leaked SQL literal: %s", summary)
	}

	// Fallback sanitizer edge cases: \' escape, unclosed ", unclosed /*, -- comment, # comment.
	malformed := []struct {
		sql    string
		secret string
	}{
		{`SELECT * FROM t WHERE k = 'abc\'my_secret_token`, "my_secret_token"},
		{`SELECT * FROM "unclosed_secret_ident`, "unclosed_secret_ident"},
		{`SELECT * FROM t /* unclosed_comment_secret`, "unclosed_comment_secret"},
		{"SELECT * FROM t -- line_comment_secret\nSELECT 'unclosed", "line_comment_secret"},
		{"SELECT * FROM t # hash_comment_secret\nSELECT 'unclosed", "hash_comment_secret"},
	}
	for _, tc := range malformed {
		s, _ := SanitizeSQLForAudit(tc.sql)
		if strings.Contains(s, tc.secret) {
			t.Fatalf("SanitizeSQLForAudit leaked %q in %q", tc.secret, s)
		}
	}
}

// TestRedTeam_P1_4_DescribeTableCrossSchemaAndScopeGuard verifies sql_describe_table
// filters blocked schemas when schema is omitted and enforces ScopeGuard.
func TestRedTeam_P1_4_DescribeTableCrossSchemaAndScopeGuard(t *testing.T) {
	tok, pfx, hash, _ := GenerateAPIToken("meta")
	auth, _ := NewStaticTokenAuthenticator([]StaticTokenEntry{
		{SHA256Hex: hash, Principal: Principal{TokenID: "t-meta", TokenPrefix: pfx, SubjectID: "analyst"}},
	})

	state := &fakeDBState{
		columnsMeta: [][]driver.Value{
			{"auth", "id", "bigint", "NO"},
			{"auth", "password_hash", "text", "NO"},
		},
	}
	db := newFakeSQLDB(state)
	defer func() { _ = db.Close() }()

	srv := NewServer(ServerConfig{Enabled: true, Authenticator: auth})
	if err := RegisterSQLTools(srv, SQLToolConfig{
		DB:                  db,
		Dialect:             DialectPostgres,
		EnableMetadataTools: true,
		Policy: SQLPolicy{
			BlockedSchemas: []string{"auth"},
		},
	}); err != nil {
		t.Fatalf("RegisterSQLTools: %v", err)
	}

	// Omitting schema must NOT leak columns from blocked schema "auth".
	rec := postMCP(t, srv, "127.0.0.1:1234", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_describe_table", "arguments": map[string]any{"table": "users"}},
	})
	if !strings.Contains(rec.Body.String(), `"isError":true`) || strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatalf("sql_describe_table leaked blocked schema columns: %s", rec.Body.String())
	}
}

// TestRedTeam_P1_5_MySQLNoSetTxInsideActiveTx verifies real MySQL Error 1568
// constraint (SET TRANSACTION cannot run inside an active transaction).
func TestRedTeam_P1_5_MySQLNoSetTxInsideActiveTx(t *testing.T) {
	tok, pfx, hash, _ := GenerateAPIToken("my")
	auth, _ := NewStaticTokenAuthenticator([]StaticTokenEntry{
		{SHA256Hex: hash, Principal: Principal{TokenID: "t-my", TokenPrefix: pfx}},
	})
	state := &fakeDBState{
		forbidSetTxInsideTx: true,
		columns:             []string{"id"},
		rows:                [][]driver.Value{{int64(1)}},
	}
	db := newFakeSQLDB(state)
	defer func() { _ = db.Close() }()

	srv := NewServer(ServerConfig{Enabled: true, Authenticator: auth})
	if err := RegisterSQLTools(srv, SQLToolConfig{DB: db, Dialect: DialectMySQL}); err != nil {
		t.Fatalf("RegisterSQLTools: %v", err)
	}

	rec := postMCP(t, srv, "127.0.0.1:1234", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_query_readonly", "arguments": map[string]any{"sql": "SELECT id FROM orders"}},
	})
	if strings.Contains(rec.Body.String(), `"isError":true`) || !strings.Contains(rec.Body.String(), `"row_count":1`) {
		t.Fatalf("MySQL query failed under real Error 1568 constraint: %s", rec.Body.String())
	}
}

// TestRedTeam_P2_P3_HardeningAndProtocol covers P2-1, P2-2, P2-3, P2-4, P3-1, P3-2.
func TestRedTeam_P2_P3_HardeningAndProtocol(t *testing.T) {
	// P2-1: MemoryLimiter sweeps expired buckets and enforces MaxKeys.
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	lim := NewMemoryLimiter(LimitConfig{
		RequestsPerWindow: 5,
		Window:            time.Second,
		MaxConcurrent:     1,
		MaxKeys:           2,
		Now:               func() time.Time { return now },
	})
	r1, err := lim.Acquire(context.Background(), "k1")
	if err != nil {
		t.Fatalf("k1: %v", err)
	}
	r1()
	r2, err := lim.Acquire(context.Background(), "k2")
	if err != nil {
		t.Fatalf("k2: %v", err)
	}
	r2()
	if _, err := lim.Acquire(context.Background(), "k3"); !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("expected MaxKeys cap to reject k3, got %v", err)
	}
	now = now.Add(2 * time.Second)
	r3, err := lim.Acquire(context.Background(), "k3")
	if err != nil {
		t.Fatalf("expected expired buckets swept so k3 succeeds, got %v", err)
	}
	r3()

	// P2-2: TrustedSingleHeader missing fails closed instead of falling back to XFF/peer.
	res, _ := NewIPResolver(IPResolverConfig{
		TrustedProxyCIDRs:   []string{"10.0.0.0/8"},
		TrustedSingleHeader: "CF-Connecting-IP",
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.1:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.5")
	if _, err := res.Resolve(req); !errors.Is(err, ErrInvalidForwarded) {
		t.Fatalf("expected fail-closed when TrustedSingleHeader missing, got %v", err)
	}

	// P2-3: AuditSink receives non-canceled context even if request context is canceled.
	var auditCtxErr error
	var mu sync.Mutex
	ctxCheckSink := AuditSinkFunc(func(ctx context.Context, _ AuditEvent) error {
		mu.Lock()
		auditCtxErr = ctx.Err()
		mu.Unlock()
		return nil
	})
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	srvDisabled := NewServer(ServerConfig{Enabled: false, AuditSink: ctxCheckSink})
	cReq := httptest.NewRequest(http.MethodPost, "/mcp", nil).WithContext(canceledCtx)
	cReq.RemoteAddr = "127.0.0.1:1234"
	srvDisabled.ServeHTTP(httptest.NewRecorder(), cReq)
	if auditCtxErr != nil {
		t.Fatalf("audit context should not be canceled, got %v", auditCtxErr)
	}

	// P3-1: JSON-RPC batch array -> -32600 with "id":null; invalid id -> -32600;
	// omitted id on non-notification -> -32600; explicit "id":null -> request not notification.
	tok, pfx, hash, _ := GenerateAPIToken("rpc")
	auth, _ := NewStaticTokenAuthenticator([]StaticTokenEntry{
		{SHA256Hex: hash, Principal: Principal{TokenID: "t-rpc", TokenPrefix: pfx}},
	})
	srv := NewServer(ServerConfig{Enabled: true, Authenticator: auth})

	batchRec := postMCP(t, srv, "127.0.0.1:1234", tok, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)
	if !strings.Contains(batchRec.Body.String(), "-32600") || !strings.Contains(batchRec.Body.String(), `"id":null`) {
		t.Fatalf("batch request should return -32600 with id:null, got %s", batchRec.Body.String())
	}

	badIDRec := postMCP(t, srv, "127.0.0.1:1234", tok, `{"jsonrpc":"2.0","id":{"bad":1},"method":"ping"}`)
	if !strings.Contains(badIDRec.Body.String(), "-32600") {
		t.Fatalf("object id should return -32600, got %s", badIDRec.Body.String())
	}

	nullIDRec := postMCP(t, srv, "127.0.0.1:1234", tok, `{"jsonrpc":"2.0","id":null,"method":"ping"}`)
	if nullIDRec.Code != http.StatusOK || !strings.Contains(nullIDRec.Body.String(), `"id":null`) {
		t.Fatalf("explicit id:null should be handled as request returning 200, got status=%d body=%s", nullIDRec.Code, nullIDRec.Body.String())
	}

	nonNotifRec := postMCP(t, srv, "127.0.0.1:1234", tok, `{"jsonrpc":"2.0","method":"ping"}`)
	if !strings.Contains(nonNotifRec.Body.String(), "-32600") {
		t.Fatalf("omitted id on non-notification method should return -32600, got %s", nonNotifRec.Body.String())
	}

	// P3-2: AsyncAuditSink recovers from a panicking downstream Record without stopping consumer loop.
	var delivered int
	var pmu sync.Mutex
	calls := 0
	panicThenOK := AuditSinkFunc(func(_ context.Context, _ AuditEvent) error {
		pmu.Lock()
		calls++
		c := calls
		pmu.Unlock()
		if c == 1 {
			panic("boom")
		}
		pmu.Lock()
		delivered++
		pmu.Unlock()
		return nil
	})
	asyncSink, err := NewAsyncAuditSink(panicThenOK, AsyncAuditConfig{QueueSize: 8})
	if err != nil {
		t.Fatalf("NewAsyncAuditSink: %v", err)
	}
	_ = asyncSink.Record(context.Background(), AuditEvent{RequestID: "r1", Outcome: OutcomeAllow})
	_ = asyncSink.Record(context.Background(), AuditEvent{RequestID: "r2", Outcome: OutcomeAllow})
	_ = asyncSink.Close(context.Background())
	if delivered != 1 {
		t.Fatalf("expected second event delivered after first panicked, got delivered=%d", delivered)
	}
}

// AuditSinkFunc adapts a function to AuditSink for tests.
type AuditSinkFunc func(ctx context.Context, ev AuditEvent) error

func (f AuditSinkFunc) Record(ctx context.Context, ev AuditEvent) error {
	return f(ctx, ev)
}

// TestRedTeam_R2_LegalQueriesAndTablesampleSubquery covers R2-P0 (no panic on
// trailing alias/modifier) and R2-P2 (subquery inside TABLESAMPLE/REPEATABLE).
func TestRedTeam_R2_LegalQueriesAndTablesampleSubquery(t *testing.T) {
	policy := SQLPolicy{
		Dialect:       DialectPostgres,
		DefaultSchema: "public",
		BlockedTables: []string{"public.admin_users"},
	}

	legalQueries := []struct {
		name       string
		sql        string
		wantTables []string
	}{
		{"subquery with trailing alias", "SELECT * FROM (SELECT id FROM orders) t", []string{"orders"}},
		{"table with trailing alias", "SELECT * FROM orders o", []string{"orders"}},
		{"table with trailing AS alias", "SELECT * FROM orders AS o", []string{"orders"}},
		{"left outer join", "SELECT * FROM orders o LEFT OUTER JOIN items i ON o.id = i.order_id", []string{"items", "orders"}},
		{"cross join", "SELECT * FROM orders CROSS JOIN items", []string{"items", "orders"}},
		{"natural join", "SELECT * FROM orders NATURAL JOIN items", []string{"items", "orders"}},
		{"CTE select", "WITH a AS (SELECT * FROM orders) SELECT * FROM a", []string{"orders"}},
		{"EXTRACT with FROM inside parens", "SELECT EXTRACT(YEAR FROM created_at) FROM orders o", []string{"orders"}},
		{"TRIM with FROM inside parens", "SELECT TRIM(BOTH FROM name) FROM accounts AS a", []string{"accounts"}},
		{"trailing TABLESAMPLE", "SELECT * FROM orders TABLESAMPLE SYSTEM (10)", []string{"orders"}},
		{"trailing TABLESAMPLE with REPEATABLE", "SELECT * FROM orders TABLESAMPLE BERNOULLI (5) REPEATABLE (42)", []string{"orders"}},
	}

	for _, tc := range legalQueries {
		t.Run("legal/"+tc.name, func(t *testing.T) {
			insp, err := InspectReadOnlySQL(tc.sql, policy)
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.sql, err)
			}
			if strings.Join(insp.ReferencedTables, ",") != strings.Join(tc.wantTables, ",") {
				t.Fatalf("tables=%v, want %v", insp.ReferencedTables, tc.wantTables)
			}
		})
	}

	// R2-P2: Subqueries inside TABLESAMPLE / REPEATABLE parens must be inspected.
	blockedSampleQueries := []string{
		"SELECT * FROM orders TABLESAMPLE SYSTEM ((SELECT 10 FROM admin_users))",
		"SELECT * FROM orders TABLESAMPLE SYSTEM (10) REPEATABLE ((SELECT id FROM admin_users LIMIT 1))",
	}
	for _, q := range blockedSampleQueries {
		if _, err := InspectReadOnlySQL(q, policy); !errors.Is(err, ErrSQLTableDenied) {
			t.Fatalf("expected ErrSQLTableDenied for %q, got %v", q, err)
		}
	}
}
