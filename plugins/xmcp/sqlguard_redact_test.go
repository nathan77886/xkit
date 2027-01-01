package xmcp

import (
	"errors"
	"strings"
	"testing"
)

func TestInspectReadOnlySQL_AdversarialCases(t *testing.T) {
	policy := SQLPolicy{
		AllowExplain:   true,
		DefaultSchema:  "public",
		BlockedSchemas: []string{"vault", "internal_secret"},
		BlockedTables:  []string{"vault_keys", "audit.secret_logs"},
		BlockedColumns: map[string][]string{
			"accounts": {"raw_secret_col"},
		},
		RejectBlockedColumnReference: true,
		ExtraBlockedFunctions:        []string{"custom_danger_fn"},
	}

	allowedCases := []struct {
		name       string
		sql        string
		wantTables []string
	}{
		{
			name:       "basic select",
			sql:        "SELECT id, status FROM orders WHERE id = 42;",
			wantTables: []string{"orders"},
		},
		{
			name:       "nested block comment containing write keyword",
			sql:        "SELECT /* outer /* DELETE FROM orders */ outer */ id FROM orders",
			wantTables: []string{"orders"},
		},
		{
			name:       "dollar quoted string containing semicolon and drop",
			sql:        "SELECT id, $a$;DROP TABLE orders;$a$ AS note FROM orders",
			wantTables: []string{"orders"},
		},
		{
			name:       "valid cte referencing allowed tables",
			sql:        "WITH recent_orders AS (SELECT id, account_id FROM orders LIMIT 10) SELECT r.id, a.name FROM recent_orders r JOIN accounts a ON a.id = r.account_id",
			wantTables: []string{"accounts", "orders"},
		},
		{
			name:       "explain without analyze",
			sql:        "EXPLAIN SELECT id FROM orders",
			wantTables: []string{"orders"},
		},
	}

	for _, tc := range allowedCases {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			insp, err := InspectReadOnlySQL(tc.sql, policy)
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.sql, err)
			}
			if strings.Join(insp.ReferencedTables, ",") != strings.Join(tc.wantTables, ",") {
				t.Fatalf("tables = %v, want %v", insp.ReferencedTables, tc.wantTables)
			}
		})
	}

	deniedCases := []struct {
		name    string
		sql     string
		wantErr error
	}{
		{"empty", "   -- only comment", ErrSQLEmpty},
		{"null byte", "SELECT 1\x00 FROM orders", ErrSQLNullByte},
		{"unclosed nested comment", "SELECT /* /* inner */ 1 FROM orders", ErrSQLUnclosedComment},
		{"unclosed string", "SELECT 'abc FROM orders", ErrSQLUnclosedString},
		{"unclosed dollar quote", "SELECT $tag$abc FROM orders", ErrSQLUnclosedDollarQuote},
		{"multi statement", "SELECT 1 FROM orders; DROP TABLE orders", ErrSQLMultiStatement},
		{"writable CTE delete", "WITH d AS (DELETE FROM orders RETURNING id) SELECT * FROM d", ErrSQLForbiddenKeyword},
		{"select into", "SELECT * INTO temp_orders FROM orders", ErrSQLForbiddenKeyword},
		{"explain analyze", "EXPLAIN ANALYZE SELECT * FROM orders", ErrSQLForbiddenKeyword},
		{"lock for update", "SELECT * FROM orders FOR UPDATE", ErrSQLForbiddenKeyword},
		{"lock for share", "SELECT * FROM orders FOR SHARE", ErrSQLForbiddenKeyword},
		{"lock skip locked", "SELECT * FROM orders SKIP LOCKED", ErrSQLForbiddenKeyword},
		{"pg_sleep", "SELECT pg_sleep(5)", ErrSQLForbiddenFunc},
		{"pg_read_file", "SELECT pg_read_file('/etc/passwd')", ErrSQLForbiddenFunc},
		{"pg_advisory_lock", "SELECT pg_advisory_lock(1)", ErrSQLForbiddenFunc},
		{"extra blocked func", "SELECT custom_danger_fn(1)", ErrSQLForbiddenFunc},
		{"builtin pg_authid", "SELECT * FROM pg_catalog.pg_authid", ErrSQLTableDenied},
		{"builtin mysql.user", "SELECT * FROM mysql.user", ErrSQLTableDenied},
		{"blocked schema", "SELECT * FROM vault.keys", ErrSQLTableDenied},
		{"blocked bare table across schemas", "SELECT * FROM public.vault_keys", ErrSQLTableDenied},
		{"blocked schema.table", "SELECT * FROM audit.secret_logs", ErrSQLTableDenied},
		{"cte alias shadowing blocked table", "WITH vault_keys AS (SELECT 1) SELECT * FROM vault_keys", ErrSQLTableDenied},
		{"blocked column ref", "SELECT raw_secret_col FROM accounts", ErrSQLColumnDenied},
	}

	for _, tc := range deniedCases {
		t.Run("deny/"+tc.name, func(t *testing.T) {
			_, err := InspectReadOnlySQL(tc.sql, policy)
			if err == nil {
				t.Fatalf("expected error for %q, got nil", tc.sql)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestInspectReadOnlySQL_AllowedTablesAndSchemas(t *testing.T) {
	policy := SQLPolicy{
		DefaultSchema:  "public",
		AllowedSchemas: []string{"public"},
		AllowedTables:  []string{"orders", "public.items"},
	}

	if _, err := InspectReadOnlySQL("SELECT * FROM orders JOIN public.items ON orders.id = items.order_id", policy); err != nil {
		t.Fatalf("expected allowed tables to pass, got %v", err)
	}
	if _, err := InspectReadOnlySQL("SELECT * FROM accounts", policy); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected ErrSQLTableDenied for non-allowlisted table, got %v", err)
	}
	if _, err := InspectReadOnlySQL("SELECT * FROM analytics.orders", policy); !errors.Is(err, ErrSQLTableDenied) {
		t.Fatalf("expected ErrSQLTableDenied for non-allowlisted schema, got %v", err)
	}
}

func TestRedactor_ColumnsCellsAndSQLAuditSanitization(t *testing.T) {
	red := NewRedactor(RedactConfig{
		ExtraSensitiveColumns: []string{"custom_pin"},
		SafeColumns:           []string{"public_token_label"},
		BlockedColumns:        map[string][]string{"accounts": {"internal_note"}},
		MaxCellBytes:          16,
	})

	sensitive := []string{
		"password_hash", "totp_cipher", "session_cipher",
		"lease_token", "secret", "api_key_hash",
		"private_key_pem", "user_password", "custom_pin",
	}
	for _, col := range sensitive {
		val, wasRedacted, _ := red.RedactCell([]string{"accounts"}, col, "sensitive-value")
		if !wasRedacted || val != RedactedPlaceholder {
			t.Fatalf("column %q: got (%v, %v), want redacted", col, val, wasRedacted)
		}
	}

	// Non-credential token metadata columns must NOT be redacted.
	preserved := []string{"token_symbol", "token_decimals", "order_id", "public_token_label"}
	for _, col := range preserved {
		val, wasRedacted, _ := red.RedactCell([]string{"accounts"}, col, "ACME")
		if wasRedacted || val != "ACME" {
			t.Fatalf("column %q should be preserved, got (%v, %v)", col, val, wasRedacted)
		}
	}

	// Table-scoped blocked column.
	if val, wasRedacted, _ := red.RedactCell([]string{"public.accounts"}, "internal_note", "private"); !wasRedacted || val != RedactedPlaceholder {
		t.Fatalf("expected table-scoped blocked column to be redacted, got (%v, %v)", val, wasRedacted)
	}

	// MaxCellBytes truncation.
	longVal := strings.Repeat("a", 40)
	clamped, wasRedacted, wasTrunc := red.RedactCell([]string{"orders"}, "memo", longVal)
	if wasRedacted || !wasTrunc || !strings.HasSuffix(clamped.(string), cellTruncatedSuffix) {
		t.Fatalf("expected truncated cell, got (%v, %v, %v)", clamped, wasRedacted, wasTrunc)
	}

	// SQL audit sanitization must mask string, dollar-quoted, and numeric literals.
	summary, sha := SanitizeSQLForAudit("SELECT id FROM accounts WHERE phone = '+15550109999' AND pin = 987654 AND bio = $s$super-secret$s$")
	if strings.Contains(summary, "15550109999") || strings.Contains(summary, "987654") || strings.Contains(summary, "super-secret") {
		t.Fatalf("audit summary leaked literals: %q", summary)
	}
	if len(sha) != 64 {
		t.Fatalf("expected 64-hex sha256, got %q", sha)
	}

	// Malformed/unclosed SQL must also never leak secrets.
	badSummary, _ := SanitizeSQLForAudit("SELECT * FROM accounts WHERE secret = 'unclosed-secret-value")
	if strings.Contains(badSummary, "unclosed-secret-value") {
		t.Fatalf("fallback sanitizer leaked unclosed literal: %q", badSummary)
	}
}
