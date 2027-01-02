package xmcp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// SQL guard errors.
var (
	ErrSQLEmpty             = errors.New("xmcp: SQL statement is empty")
	ErrSQLMultiStatement    = errors.New("xmcp: multiple SQL statements are forbidden")
	ErrSQLNotReadOnly       = errors.New("xmcp: only read-only SELECT/WITH queries are allowed")
	ErrSQLForbiddenKeyword  = errors.New("xmcp: SQL contains forbidden keyword or clause")
	ErrSQLForbiddenFunc     = errors.New("xmcp: SQL invokes forbidden function")
	ErrSQLTableDenied       = errors.New("xmcp: SQL references blocked or disallowed table/schema")
	ErrSQLColumnDenied      = errors.New("xmcp: SQL references blocked column")
	ErrSQLUnsupportedSyntax = errors.New("xmcp: SQL contains unsupported or ambiguous syntax")
)

// SQLPolicy defines read-only SQL allow/block rules.
type SQLPolicy struct {
	Dialect                      SQLDialect
	AllowExplain                 bool
	AllowBackslashEscape         bool
	DefaultSchema                string
	AllowedSchemas               []string
	BlockedSchemas               []string
	AllowedTables                []string
	StrictAllowedTables          bool
	BlockedTables                []string
	BlockedColumns               map[string][]string
	DeniedColumns                map[string][]string
	RejectBlockedColumnReference bool
	ExtraBlockedFunctions        []string
}

// TableRef represents a normalized table reference extracted from a SQL query.
type TableRef struct {
	Schema    string
	Table     string
	Qualified string
}

// SQLInspection holds the validated metadata of a read-only SQL query.
type SQLInspection struct {
	StatementSummary string
	StatementSHA256  string
	ReferencedTables []string
	TableRefs        []TableRef
	CTENames         []string
}

// InspectReadOnlySQL parses and validates query against policy.
func InspectReadOnlySQL(query string, policy SQLPolicy) (SQLInspection, error) {
	tokens, err := TokenizeSQL(query, LexOptions{
		Dialect:              policy.Dialect,
		AllowBackslashEscape: policy.AllowBackslashEscape,
	})
	if err != nil {
		return SQLInspection{}, err
	}
	if len(tokens) == 0 {
		return SQLInspection{}, ErrSQLEmpty
	}

	// Reject multi-statement queries; allow a single trailing semicolon.
	for i := 0; i < len(tokens); i++ {
		if tokens[i].Kind == tokSemicolon {
			if i != len(tokens)-1 {
				return SQLInspection{}, ErrSQLMultiStatement
			}
			tokens = tokens[:i]
			break
		}
	}
	if len(tokens) == 0 {
		return SQLInspection{}, ErrSQLEmpty
	}

	if err := checkLeadingKeyword(tokens, policy); err != nil {
		return SQLInspection{}, err
	}
	if err := checkForbiddenTokensAndLocks(tokens); err != nil {
		return SQLInspection{}, err
	}
	if err := checkForbiddenFunctions(tokens, policy.ExtraBlockedFunctions); err != nil {
		return SQLInspection{}, err
	}

	parsed, err := parseQueryTables(tokens, policy)
	if err != nil {
		return SQLInspection{}, err
	}
	refs := parsed.refs
	cteNames := parsed.cteNames
	for _, ref := range refs {
		if err := InspectTableAccess(ref.Schema, ref.Table, policy); err != nil {
			return SQLInspection{}, err
		}
	}

	refNames := make([]string, 0, len(refs))
	seenRef := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if _, ok := seenRef[ref.Qualified]; !ok {
			seenRef[ref.Qualified] = struct{}{}
			refNames = append(refNames, ref.Qualified)
		}
	}
	slices.Sort(refNames)

	if len(policy.DeniedColumns) > 0 {
		if err := checkBlockedColumnRefs(tokens, refNames, policy.DeniedColumns); err != nil {
			return SQLInspection{}, err
		}
		if err := checkCompositeRowRefs(tokens, parsed, policy.DeniedColumns); err != nil {
			return SQLInspection{}, err
		}
	}

	if policy.RejectBlockedColumnReference && len(policy.BlockedColumns) > 0 {
		if err := checkBlockedColumnRefs(tokens, refNames, policy.BlockedColumns); err != nil {
			return SQLInspection{}, err
		}
		if err := checkCompositeRowRefs(tokens, parsed, policy.BlockedColumns); err != nil {
			return SQLInspection{}, err
		}
	}

	summary, sha := SanitizeSQLForAudit(query)
	return SQLInspection{
		StatementSummary: summary,
		StatementSHA256:  sha,
		ReferencedTables: refNames,
		TableRefs:        refs,
		CTENames:         cteNames,
	}, nil
}

// InspectTableAccess checks whether accessing (schema, table) is permitted by policy.
func InspectTableAccess(schema, table string, policy SQLPolicy) error {
	ref := makeTableRef(schema, table)
	if ref.Table == "" {
		return ErrSQLTableDenied
	}

	effSchema := ref.Schema
	if effSchema == "" {
		effSchema = normalizeIdent(policy.DefaultSchema)
	}

	if isBuiltinBlockedTable(ref, effSchema) {
		return fmt.Errorf("%w: %s", ErrSQLTableDenied, ref.Qualified)
	}

	for _, bs := range policy.BlockedSchemas {
		nb := normalizeIdent(bs)
		if nb != "" && (ref.Schema == nb || effSchema == nb) {
			return fmt.Errorf("%w: schema %s", ErrSQLTableDenied, nb)
		}
	}

	if len(policy.AllowedSchemas) > 0 {
		allowed := false
		for _, as := range policy.AllowedSchemas {
			if na := normalizeIdent(as); na != "" && effSchema == na {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: schema %q not in allowlist", ErrSQLTableDenied, effSchema)
		}
	}

	if isTableBlocked(ref, effSchema, policy) {
		return fmt.Errorf("%w: %s", ErrSQLTableDenied, ref.Qualified)
	}

	if policy.StrictAllowedTables || len(policy.AllowedTables) > 0 {
		if !isTableInList(ref, effSchema, policy.AllowedTables) {
			return fmt.Errorf("%w: %s not in allowlist", ErrSQLTableDenied, ref.Qualified)
		}
	}
	return nil
}

func checkLeadingKeyword(tokens []SQLToken, policy SQLPolicy) error {
	first := tokens[0]
	if first.Kind != tokWord {
		return ErrSQLNotReadOnly
	}
	switch first.Upper {
	case "SELECT", "WITH":
		return nil
	case "EXPLAIN":
		if !policy.AllowExplain {
			return ErrSQLNotReadOnly
		}
		for _, tok := range tokens[1:] {
			if tok.Kind == tokWord && tok.Upper == "ANALYZE" {
				return fmt.Errorf("%w: EXPLAIN with ANALYZE is forbidden", ErrSQLForbiddenKeyword)
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: statement starts with %s", ErrSQLNotReadOnly, first.Upper)
	}
}

func checkForbiddenTokensAndLocks(tokens []SQLToken) error {
	for i, tok := range tokens {
		if tok.Kind != tokWord {
			continue
		}
		if isForbiddenSQLKeyword(tok.Upper) {
			return fmt.Errorf("%w: %s", ErrSQLForbiddenKeyword, tok.Upper)
		}
		if i+1 < len(tokens) && tokens[i+1].Kind == tokWord {
			next := tokens[i+1].Upper
			if tok.Upper == "FOR" && (next == "UPDATE" || next == "SHARE" || next == "NO" || next == "KEY") {
				return fmt.Errorf("%w: row locking clause", ErrSQLForbiddenKeyword)
			}
			if tok.Upper == "SKIP" && next == "LOCKED" {
				return fmt.Errorf("%w: row locking clause", ErrSQLForbiddenKeyword)
			}
			if tok.Upper == "LOCK" && next == "IN" {
				return fmt.Errorf("%w: table locking clause", ErrSQLForbiddenKeyword)
			}
		}
	}
	return nil
}

func isForbiddenSQLKeyword(kw string) bool {
	switch kw {
	case "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "REPLACE",
		"DROP", "ALTER", "CREATE", "TRUNCATE",
		"GRANT", "REVOKE", "COPY", "CALL", "DO",
		"EXECUTE", "PREPARE", "DEALLOCATE",
		"SET", "RESET", "LISTEN", "NOTIFY", "UNLISTEN",
		"VACUUM", "ANALYZE", "CLUSTER", "REINDEX", "REFRESH",
		"LOCK", "COMMENT", "LOAD", "IMPORT", "INTO", "UESCAPE":
		return true
	default:
		return false
	}
}

func checkForbiddenFunctions(tokens []SQLToken, extra []string) error {
	extraSet := make(map[string]struct{}, len(extra))
	for _, fn := range extra {
		if n := normalizeIdent(fn); n != "" {
			extraSet[n] = struct{}{}
		}
	}

	for i := 0; i < len(tokens)-1; i++ {
		if tokens[i+1].Kind != tokLParen {
			continue
		}
		if tokens[i].Kind != tokWord && tokens[i].Kind != tokQuotedIdent {
			continue
		}
		fn := strings.ToLower(tokens[i].Val)
		if isBuiltinBlockedFunc(fn) {
			return fmt.Errorf("%w: %s", ErrSQLForbiddenFunc, fn)
		}
		if _, ok := extraSet[fn]; ok {
			return fmt.Errorf("%w: %s", ErrSQLForbiddenFunc, fn)
		}
	}
	return nil
}

func isBuiltinBlockedFunc(fn string) bool {
	switch fn {
	case "sleep", "benchmark", "load_file",
		"pg_stat_file", "pg_terminate_backend", "pg_cancel_backend",
		"pg_reload_conf", "pg_rotate_logfile",
		"lo_import", "lo_export", "lo_unlink", "lo_put", "lo_from_bytea",
		"lo_get", "lo_open", "loread",
		"set_config", "current_setting",
		"pg_table_size", "pg_relation_size", "pg_total_relation_size", "pg_indexes_size",
		"col_description", "obj_description", "shobj_description",
		"pg_get_viewdef", "pg_get_functiondef", "pg_get_triggerdef",
		"pg_get_ruledef", "pg_get_constraintdef", "pg_get_indexdef",
		"pg_get_userbyid",
		"row_to_json", "to_json", "to_jsonb", "to_xml",
		"xmlforest", "xmlelement", "record_out", "record_send", "hstore":
		return true
	}
	if strings.HasPrefix(fn, "pg_") && strings.Contains(fn, "advisory") {
		return true
	}
	prefixes := []string{
		"pg_sleep", "pg_read_", "pg_ls_",
		"dblink", "query_to_xml", "table_to_xml",
		"database_to_xml", "cursor_to_xml", "schema_to_xml",
	}
	for _, pfx := range prefixes {
		if strings.HasPrefix(fn, pfx) {
			return true
		}
	}
	return false
}
