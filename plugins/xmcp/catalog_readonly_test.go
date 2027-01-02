package xmcp

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func sampleSchemaCatalog() SchemaCatalog {
	return SchemaCatalog{
		DefaultSchema:   "public",
		StrictAllowlist: true,
		Tables: []TableMeta{
			{
				Schema:      "public",
				Name:        "orders",
				Access:      TableAccessAllow,
				Description: "Customer orders ledger",
				Columns: []ColumnMeta{
					{Name: "id", GoType: "int64", SQLType: "bigint", PrimaryKey: true, Indexed: true, Access: ColumnAccessAllow},
					{Name: "status", GoType: "string", SQLType: "varchar(32)", Indexed: true, Access: ColumnAccessAllow, Enum: "pending|paid|canceled", Description: "Order lifecycle status"},
					{Name: "email_cipher", GoType: "string", SQLType: "text", Access: ColumnAccessRedact, Description: "Encrypted contact"},
					{Name: "owner_secret", GoType: "string", SQLType: "text", Indexed: true, Access: ColumnAccessDeny, Description: "Internal signing secret"},
				},
				Indexes: []IndexMeta{
					{Name: "PRIMARY", Columns: []string{"id"}, Unique: true, Primary: true},
					{Name: "idx_orders_status", Columns: []string{"status"}},
					{Name: "idx_orders_owner_secret", Columns: []string{"owner_secret"}},
				},
			},
			{
				Schema:      "public",
				Name:        "api_secrets",
				Access:      TableAccessDeny,
				Description: "Internal API credentials",
				Columns: []ColumnMeta{
					{Name: "id", GoType: "int64", PrimaryKey: true, Access: ColumnAccessAllow},
				},
			},
			{
				Schema: "public",
				Name:   "unlabeled_table",
				Access: TableAccess("unknown"),
			},
		},
	}
}

func TestApplyCatalogToPolicy_MonotonicTighteningAndStrictAllowlist(t *testing.T) {
	cat := sampleSchemaCatalog()
	base := SQLPolicy{
		DefaultSchema:  "public",
		BlockedSchemas: []string{"vault"},
		BlockedTables:  []string{"audit_secrets"},
		AllowedTables:  []string{"orders", "other_table"},
		BlockedColumns: map[string][]string{"orders": {"manual_blocked"}},
	}

	pol := ApplyCatalogToPolicy(base, cat)

	// Denied and unknown-access catalog tables are blocked.
	if err := InspectTableAccess("public", "api_secrets", pol); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected api_secrets denied, got %v", err)
	}
	if err := InspectTableAccess("public", "unlabeled_table", pol); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected unknown-access table denied, got %v", err)
	}
	// Base manual denylist is preserved (monotonic).
	if err := InspectTableAccess("vault", "orders", pol); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected base blocked schema preserved, got %v", err)
	}
	if err := InspectTableAccess("public", "audit_secrets", pol); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected base blocked table preserved, got %v", err)
	}
	// StrictAllowlist intersects base AllowedTables -> "other_table" is NOT allowed.
	if err := InspectTableAccess("public", "other_table", pol); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected uncataloged table denied by StrictAllowlist, got %v", err)
	}
	if err := InspectTableAccess("public", "orders", pol); err != nil {
		t.Fatalf("expected orders allowed, got %v", err)
	}

	// Empty intersection under StrictAllowlist must fail closed (never fail open).
	disjoint := ApplyCatalogToPolicy(SQLPolicy{
		DefaultSchema: "public",
		AllowedTables: []string{"non_existent_table"},
	}, cat)
	if err := InspectTableAccess("public", "orders", disjoint); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected empty strict allowlist intersection to fail closed, got %v", err)
	}

	// [P2-2] Base StrictAllowedTables=true with empty AllowedTables must stay deny-all.
	baseLocked := ApplyCatalogToPolicy(SQLPolicy{
		DefaultSchema:       "public",
		StrictAllowedTables: true,
	}, cat)
	if err := InspectTableAccess("public", "orders", baseLocked); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected base strict-empty allowlist to remain deny-all, got %v", err)
	}

	// Denied column is rejected even when RejectBlockedColumnReference is false.
	if _, err := InspectReadOnlySQL("SELECT id FROM orders WHERE owner_secret LIKE 'a%'", pol); !errors.Is(err, ErrSQLColumnDenied) {
		t.Fatalf("expected denied column in WHERE rejected, got %v", err)
	}
	// Redacted column in WHERE is rejected when RejectBlockedColumnReference is true.
	pol.RejectBlockedColumnReference = true
	if _, err := InspectReadOnlySQL("SELECT id FROM orders WHERE email_cipher LIKE 'x%'", pol); !errors.Is(err, ErrSQLColumnDenied) {
		t.Fatalf("expected redacted column in WHERE rejected when RejectBlockedColumnReference=true, got %v", err)
	}
	// Normal query without blocked/denied columns succeeds.
	if _, err := InspectReadOnlySQL("SELECT id, status FROM orders WHERE status = 'paid'", pol); err != nil {
		t.Fatalf("expected clean query allowed, got %v", err)
	}
}

func TestCatalogSQLTools_ZeroDBMetadataAndDeniedColumnEnforcement(t *testing.T) {
	tok, pfx, hash, _ := GenerateAPIToken("cat")
	auth, _ := NewStaticTokenAuthenticator([]StaticTokenEntry{
		{SHA256Hex: hash, Principal: Principal{TokenID: "t-cat", TokenPrefix: pfx, SubjectID: "analyst"}},
	})

	cat := sampleSchemaCatalog()
	state := &fakeDBState{
		columns: []string{"id", "status", "email_cipher"},
		rows: [][]driver.Value{
			{int64(1), "paid", "enc-secret-email"},
		},
	}
	db := newFakeSQLDB(state)
	defer func() { _ = db.Close() }()

	srv := NewServer(ServerConfig{
		Enabled:       true,
		Authenticator: auth,
	})
	err := RegisterSQLTools(srv, SQLToolConfig{
		DB:                  db,
		Dialect:             DialectPostgres,
		EnableMetadataTools: true,
		Catalog:             &cat,
		Policy: SQLPolicy{
			DefaultSchema: "public",
		},
	})
	if err != nil {
		t.Fatalf("RegisterSQLTools: %v", err)
	}

	// 1. sql_list_tables served from memory catalog with 0 DB queries.
	rec := postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_list_tables", "arguments": map[string]any{}},
	})
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "Customer orders ledger") || strings.Contains(body, "api_secrets") || strings.Contains(body, "owner_secret") {
		t.Fatalf("unexpected sql_list_tables output: %s", body)
	}
	if !strings.Contains(body, `"column_count":3`) {
		t.Fatalf("expected column_count=3 (excluding denied column), got: %s", body)
	}

	// 2. sql_describe_table served from memory catalog with 0 DB queries.
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_describe_table", "arguments": map[string]any{"table": "orders"}},
	})
	body = rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("sql_describe_table status=%d body=%s", rec.Code, body)
	}
	if strings.Contains(body, "owner_secret") || strings.Contains(body, "idx_orders_owner_secret") {
		t.Fatalf("sql_describe_table leaked denied column or its index: %s", body)
	}
	if !strings.Contains(body, `"enum":"pending|paid|canceled"`) || !strings.Contains(body, `"redacted":true`) || !strings.Contains(body, "idx_orders_status") {
		t.Fatalf("sql_describe_table missing catalog metadata: %s", body)
	}

	// 2b. [P2-1] sql_describe_table accepts "schema.table" in table field.
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      22,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_describe_table", "arguments": map[string]any{"table": "public.orders"}},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enum":"pending|paid|canceled"`) {
		t.Fatalf("sql_describe_table with schema.table failed: %s", rec.Body.String())
	}

	// Uncataloged table rejected with 0 DB queries when fallback is false.
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_describe_table", "arguments": map[string]any{"table": "ghost_table"}},
	})
	ghostBody := rec.Body.String()
	if !strings.Contains(ghostBody, `"isError":true`) || !strings.Contains(ghostBody, "table not found or blocked by policy") {
		t.Fatalf("expected unified error for uncataloged table, got: %s", ghostBody)
	}

	// [P2-1] Denied table returns the exact same error message (no existence oracle).
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      31,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_describe_table", "arguments": map[string]any{"table": "api_secrets"}},
	})
	deniedBody := rec.Body.String()
	if !strings.Contains(deniedBody, `"isError":true`) || !strings.Contains(deniedBody, "table not found or blocked by policy") {
		t.Fatalf("expected unified error for denied table, got: %s", deniedBody)
	}

	// Assert ZERO DB queries were executed for all metadata calls!
	if log := state.snapshotExecLog(); len(log) != 0 {
		t.Fatalf("expected 0 DB queries in catalog metadata mode, got %v", log)
	}

	// 3. Denied table rejected in CTE / JOIN / subquery.
	for _, q := range []string{
		"SELECT * FROM api_secrets",
		"SELECT o.id FROM orders o JOIN api_secrets s ON o.id = s.id",
		"WITH cte AS (SELECT id FROM api_secrets) SELECT * FROM cte",
	} {
		rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
			"jsonrpc": "2.0",
			"id":      4,
			"method":  "tools/call",
			"params":  map[string]any{"name": "sql_query_readonly", "arguments": map[string]any{"sql": q}},
		})
		if !strings.Contains(rec.Body.String(), `"isError":true`) {
			t.Fatalf("expected denied table query %q to fail, got: %s", q, rec.Body.String())
		}
	}

	// 4. ColumnAccessRedact masks value in result while returning row.
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_query_readonly", "arguments": map[string]any{"sql": "SELECT id, status, email_cipher FROM orders"}},
	})
	body = rec.Body.String()
	if strings.Contains(body, "enc-secret-email") || !strings.Contains(body, RedactedPlaceholder) {
		t.Fatalf("expected email_cipher redacted, got: %s", body)
	}

	// 5. SELECT * returning a ColumnAccessDeny column is rejected with zero rows leaked.
	state.columns = []string{"id", "owner_secret"}
	state.rows = [][]driver.Value{{int64(1), "top-secret-value"}}
	rec = postMCP(t, srv, "127.0.0.1:9999", tok, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sql_query_readonly", "arguments": map[string]any{"sql": "SELECT * FROM orders"}},
	})
	body = rec.Body.String()
	if !strings.Contains(body, `"isError":true`) || strings.Contains(body, "top-secret-value") {
		t.Fatalf("expected SELECT * with denied column to fail closed, got: %s", body)
	}

	// Verify structured JSON response shape of sql_list_tables.
	var parsed map[string]any
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
}

func TestVerifyDatabaseReadOnly_PostgresMySQLAndStartupGate(t *testing.T) {
	ctx := context.Background()

	// Nil DB and unknown dialect fail closed.
	if err := VerifyDatabaseReadOnly(ctx, nil, DialectPostgres); !errors.Is(err, ErrDatabaseNotReadOnly) {
		t.Fatalf("expected ErrDatabaseNotReadOnly for nil db, got %v", err)
	}

	pgState := &fakeDBState{defaultReadOnlyResp: "on"}
	pgDB := newFakeSQLDB(pgState)
	defer func() { _ = pgDB.Close() }()

	if err := VerifyDatabaseReadOnly(ctx, pgDB, DialectGeneric); !errors.Is(err, ErrDatabaseNotReadOnly) {
		t.Fatalf("expected ErrDatabaseNotReadOnly for unknown dialect, got %v", err)
	}
	if err := VerifyDatabaseReadOnly(ctx, pgDB, DialectPostgres); err != nil {
		t.Fatalf("expected Postgres default_transaction_read_only=on to pass, got %v", err)
	}

	pgState.defaultReadOnlyResp = "off"
	if err := VerifyDatabaseReadOnly(ctx, pgDB, DialectPostgres); !errors.Is(err, ErrDatabaseNotReadOnly) {
		t.Fatalf("expected Postgres default_transaction_read_only=off to fail, got %v", err)
	}

	// Startup gate blocks RW pool registration.
	err := RegisterSQLTools(NewServer(ServerConfig{Enabled: true}), SQLToolConfig{
		DB:                           pgDB,
		Dialect:                      DialectPostgres,
		VerifyPoolReadOnlyOnRegister: true,
	})
	if !errors.Is(err, ErrDatabaseNotReadOnly) {
		t.Fatalf("expected RegisterSQLTools to block RW pool, got %v", err)
	}

	// Startup gate passes when pool is read-only.
	pgState.defaultReadOnlyResp = "on"
	if err := RegisterSQLTools(NewServer(ServerConfig{Enabled: true}), SQLToolConfig{
		DB:                           pgDB,
		Dialect:                      DialectPostgres,
		VerifyPoolReadOnlyOnRegister: true,
	}); err != nil {
		t.Fatalf("expected RegisterSQLTools to accept RO pool, got %v", err)
	}

	// Probe DB error fails closed.
	pgState.probeErr = errors.New("connection refused")
	if err := VerifyDatabaseReadOnly(ctx, pgDB, DialectPostgres); !errors.Is(err, ErrDatabaseNotReadOnly) {
		t.Fatalf("expected ErrDatabaseNotReadOnly on probe error, got %v", err)
	}

	// MySQL: either session.transaction_read_only or global.super_read_only=1 passes; both 0 fails.
	myState := &fakeDBState{mysqlSessionRO: "0", mysqlSuperRO: "0"}
	myDB := newFakeSQLDB(myState)
	defer func() { _ = myDB.Close() }()

	if err := VerifyDatabaseReadOnly(ctx, myDB, DialectMySQL); !errors.Is(err, ErrDatabaseNotReadOnly) {
		t.Fatalf("expected MySQL 0/0 to fail, got %v", err)
	}
	myState.mysqlSessionRO = "1"
	if err := VerifyDatabaseReadOnly(ctx, myDB, DialectMySQL); err != nil {
		t.Fatalf("expected MySQL session_ro=1 to pass, got %v", err)
	}
	myState.mysqlSessionRO = "0"
	myState.mysqlSuperRO = "1"
	if err := VerifyDatabaseReadOnly(ctx, myDB, DialectMySQL); err != nil {
		t.Fatalf("expected MySQL super_ro=1 to pass, got %v", err)
	}
}

func TestCompositeRowBypass_BlockedForProtectedTables(t *testing.T) {
	deniedPol := SQLPolicy{
		Dialect:       DialectPostgres,
		DefaultSchema: "public",
		DeniedColumns: map[string][]string{"tasks": {"owner_token"}},
	}

	attacks := []string{
		"SELECT t FROM tasks t",
		"SELECT (t)::text AS safe_name FROM tasks t",
		"SELECT CAST(t AS text) FROM tasks t",
		"SELECT (to_jsonb(t)->>'owner_token') AS safe_name FROM tasks t",
		"SELECT row_to_json(t) AS safe_name FROM tasks t",
		"SELECT id FROM tasks t WHERE (t::text) LIKE '%secret%'",
		"SELECT tasks FROM tasks",
		"WITH cte AS (SELECT * FROM tasks) SELECT cte::text FROM cte",
		"SELECT (s::text) AS safe_name FROM (SELECT * FROM tasks) s",
		"SELECT (s::text) AS safe_name FROM LATERAL (SELECT * FROM tasks) s",
		"WITH cte AS (SELECT * FROM tasks) SELECT (c::text) AS safe_name FROM cte c",
	}
	for _, q := range attacks {
		if _, err := InspectReadOnlySQL(q, deniedPol); err == nil {
			t.Fatalf("expected composite row attack to be rejected: %s", q)
		}
	}

	// Legitimate qualified queries (including derived subquery & aliased CTE) must pass 100%.
	allowed := []string{
		"SELECT t.id, t.status FROM tasks t WHERE t.id = 1",
		"SELECT s.id, s.status FROM (SELECT id, status FROM tasks) s",
		"WITH cte AS (SELECT id, status FROM tasks) SELECT c.id FROM cte c WHERE c.id = 1",
	}
	for _, q := range allowed {
		if _, err := InspectReadOnlySQL(q, deniedPol); err != nil {
			t.Fatalf("expected legitimate qualified query %q to pass, got %v", q, err)
		}
	}

	// Same protection applies to BlockedColumns when RejectBlockedColumnReference=true.
	redactPol := SQLPolicy{
		Dialect:                      DialectPostgres,
		DefaultSchema:                "public",
		BlockedColumns:               map[string][]string{"tasks": {"email_cipher"}},
		RejectBlockedColumnReference: true,
	}
	for _, q := range attacks {
		if _, err := InspectReadOnlySQL(q, redactPol); err == nil {
			t.Fatalf("expected composite row attack under RejectBlockedColumnReference to be rejected: %s", q)
		}
	}
	if _, err := InspectReadOnlySQL("SELECT t.id, t.status FROM tasks t WHERE t.id = 1", redactPol); err != nil {
		t.Fatalf("expected legitimate query under RejectBlockedColumnReference to pass, got %v", err)
	}
}
