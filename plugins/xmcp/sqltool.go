package xmcp

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// SQLDialect identifies the target SQL database engine for session fencing.
type SQLDialect string

const (
	DialectPostgres SQLDialect = "postgres"
	DialectMySQL    SQLDialect = "mysql"
	DialectGeneric  SQLDialect = "generic"
)

const (
	defaultSQLTimeout     = 5 * time.Second
	hardMaxSQLTimeout     = 15 * time.Second
	defaultSQLLockTimeout = 2 * time.Second
	defaultSQLIdleTimeout = 10 * time.Second
	defaultSQLMaxRows     = 200
	hardMaxSQLRows        = 1000
	defaultSQLMaxBytes    = 1 << 20 // 1 MiB
	hardMaxSQLBytes       = 2 << 20 // 2 MiB
)

// SQLToolConfig configures RegisterSQLTools.
type SQLToolConfig struct {
	DB                    *sql.DB
	Dialect               SQLDialect
	Policy                SQLPolicy
	Redactor              *Redactor
	DefaultTimeout        time.Duration
	MaxTimeout            time.Duration
	LockTimeout           time.Duration
	IdleTxTimeout         time.Duration
	VerifySessionReadOnly *bool
	MaxRows               int
	MaxBytes              int
	EnableMetadataTools   bool
	ScopeGuard            func(ctx context.Context, p Principal, insp SQLInspection) error
}

// SQLQueryInput is the input payload for sql_query_readonly.
type SQLQueryInput struct {
	SQL       string `json:"sql"`
	MaxRows   int    `json:"max_rows,omitempty"`
	TimeoutMs int    `json:"timeout_ms,omitempty"`
}

// Validate checks SQLQueryInput bounds.
func (in SQLQueryInput) Validate() error {
	if strings.TrimSpace(in.SQL) == "" {
		return ErrSQLEmpty
	}
	return nil
}

// SQLQueryOutput is the structured output of sql_query_readonly.
type SQLQueryOutput struct {
	Columns         []string         `json:"columns"`
	Rows            []map[string]any `json:"rows"`
	RowCount        int              `json:"row_count"`
	Truncated       bool             `json:"truncated"`
	RedactedColumns []string         `json:"redacted_columns,omitempty"`
}

type sqlRunner struct {
	db             *sql.DB
	dialect        SQLDialect
	policy         SQLPolicy
	redactor       *Redactor
	defaultTimeout time.Duration
	maxTimeout     time.Duration
	lockTimeout    time.Duration
	idleTxTimeout  time.Duration
	verifyReadOnly bool
	maxRows        int
	maxBytes       int
	scopeGuard     func(ctx context.Context, p Principal, insp SQLInspection) error
}

// RegisterSQLTools registers sql_query_readonly (and optionally
// sql_list_tables and sql_describe_table) on srv. It fails closed if cfg.DB is nil.
func RegisterSQLTools(srv *Server, cfg SQLToolConfig) error {
	if srv == nil {
		return errors.New("xmcp: nil server")
	}
	if cfg.DB == nil {
		return errors.New("xmcp: SQLToolConfig.DB is required")
	}
	r := newSQLRunner(cfg)

	if err := RegisterTool(srv, ToolSpec{
		Name:        "sql_query_readonly",
		Description: "Execute a single read-only SQL query (SELECT/WITH) with session read-only fencing, row/byte limits, and automatic sensitive-column redaction.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"sql":        map[string]any{"type": "string", "description": "Read-only SQL query"},
				"max_rows":   map[string]any{"type": "integer", "minimum": 1, "maximum": r.maxRows},
				"timeout_ms": map[string]any{"type": "integer", "minimum": 100, "maximum": int(r.maxTimeout / time.Millisecond)},
			},
			"required": []string{"sql"},
		},
	}, r.handleQueryReadonly); err != nil {
		return err
	}

	if cfg.EnableMetadataTools {
		if err := r.registerMetadataTools(srv); err != nil {
			return err
		}
	}
	return nil
}

func newSQLRunner(cfg SQLToolConfig) *sqlRunner {
	dialect := cfg.Dialect
	if dialect == "" {
		dialect = DialectPostgres
	}
	maxTimeout := cfg.MaxTimeout
	if maxTimeout <= 0 || maxTimeout > hardMaxSQLTimeout {
		maxTimeout = hardMaxSQLTimeout
	}
	defTimeout := cfg.DefaultTimeout
	if defTimeout <= 0 {
		defTimeout = defaultSQLTimeout
	}
	if defTimeout > maxTimeout {
		defTimeout = maxTimeout
	}
	lockTimeout := cfg.LockTimeout
	if lockTimeout <= 0 {
		lockTimeout = defaultSQLLockTimeout
	}
	idleTimeout := cfg.IdleTxTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultSQLIdleTimeout
	}
	verifyRO := true
	if cfg.VerifySessionReadOnly != nil {
		verifyRO = *cfg.VerifySessionReadOnly
	}
	maxRows := cfg.MaxRows
	if maxRows <= 0 {
		maxRows = defaultSQLMaxRows
	}
	if maxRows > hardMaxSQLRows {
		maxRows = hardMaxSQLRows
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultSQLMaxBytes
	}
	if maxBytes > hardMaxSQLBytes {
		maxBytes = hardMaxSQLBytes
	}
	redactor := cfg.Redactor
	if redactor == nil {
		redactor = NewRedactor(RedactConfig{BlockedColumns: cfg.Policy.BlockedColumns})
	}
	policy := cfg.Policy
	policy.Dialect = dialect
	if dialect == DialectMySQL {
		policy.AllowBackslashEscape = true
	}

	return &sqlRunner{
		db:             cfg.DB,
		dialect:        dialect,
		policy:         policy,
		redactor:       redactor,
		defaultTimeout: defTimeout,
		maxTimeout:     maxTimeout,
		lockTimeout:    lockTimeout,
		idleTxTimeout:  idleTimeout,
		verifyReadOnly: verifyRO,
		maxRows:        maxRows,
		maxBytes:       maxBytes,
		scopeGuard:     cfg.ScopeGuard,
	}
}

func (r *sqlRunner) handleQueryReadonly(ctx context.Context, in SQLQueryInput) (SQLQueryOutput, error) {
	collector := auditCollectorFrom(ctx)
	summary, sha := SanitizeSQLForAudit(in.SQL)
	collector.setSQL(summary, sha, nil)

	insp, err := InspectReadOnlySQL(in.SQL, r.policy)
	if err != nil {
		return SQLQueryOutput{}, newToolError(OutcomeDenySQLGuard, "sql_guard_denied", err.Error())
	}
	collector.setSQL(insp.StatementSummary, insp.StatementSHA256, insp.ReferencedTables)

	if r.scopeGuard != nil {
		p, _ := PrincipalFrom(ctx)
		if err := r.scopeGuard(ctx, p, insp); err != nil {
			return SQLQueryOutput{}, newToolError(OutcomeDenySQLGuard, "scope_guard_denied", "query denied by scope policy")
		}
	}

	timeout := r.resolveTimeout(in.TimeoutMs)
	rowLimit := r.resolveRowLimit(in.MaxRows)

	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tx, err := r.beginFencedReadOnlyTx(qctx, timeout)
	if err != nil {
		return SQLQueryOutput{}, mapDBToolError(qctx, err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(qctx, in.SQL)
	if err != nil {
		return SQLQueryOutput{}, mapDBToolError(qctx, err)
	}
	defer func() { _ = rows.Close() }()

	out, bytesOut, err := r.scanRows(rows, insp.ReferencedTables, rowLimit)
	if err != nil {
		if _, ok := asToolError(err); ok {
			return SQLQueryOutput{}, err
		}
		return SQLQueryOutput{}, mapDBToolError(qctx, err)
	}
	collector.setResult(out.RowCount, bytesOut, out.Truncated, out.RedactedColumns)
	return out, nil
}

func (r *sqlRunner) resolveTimeout(requestedMs int) time.Duration {
	if requestedMs <= 0 {
		return r.defaultTimeout
	}
	d := time.Duration(requestedMs) * time.Millisecond
	if d > r.maxTimeout {
		return r.maxTimeout
	}
	return d
}

func (r *sqlRunner) resolveRowLimit(requested int) int {
	if requested <= 0 || requested > r.maxRows {
		return r.maxRows
	}
	return requested
}

func (r *sqlRunner) beginFencedReadOnlyTx(ctx context.Context, timeout time.Duration) (*sql.Tx, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	if err := r.applySessionFencing(ctx, tx, timeout); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (r *sqlRunner) applySessionFencing(ctx context.Context, tx *sql.Tx, timeout time.Duration) error {
	switch r.dialect {
	case DialectPostgres:
		stmts := []string{
			"SET TRANSACTION READ ONLY",
			fmt.Sprintf("SET LOCAL statement_timeout = '%dms'", timeout.Milliseconds()),
			fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", r.lockTimeout.Milliseconds()),
			fmt.Sprintf("SET LOCAL idle_in_transaction_session_timeout = '%dms'", r.idleTxTimeout.Milliseconds()),
		}
		for _, stmt := range stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return err
			}
		}
		if r.verifyReadOnly {
			var mode string
			if err := tx.QueryRowContext(ctx, "SHOW transaction_read_only").Scan(&mode); err != nil {
				return err
			}
			if !strings.EqualFold(strings.TrimSpace(mode), "on") {
				return errors.New("read-only session verification failed")
			}
		}
	case DialectMySQL:
		// BeginTx(ReadOnly: true) starts the transaction with START TRANSACTION
		// READ ONLY. Executing SET TRANSACTION inside an active MySQL tx fails
		// with Error 1568, so we verify @@transaction_read_only directly.
		if r.verifyReadOnly {
			var mode string
			if err := tx.QueryRowContext(ctx, "SELECT @@transaction_read_only").Scan(&mode); err != nil {
				return err
			}
			trimmed := strings.ToLower(strings.TrimSpace(mode))
			if trimmed != "1" && trimmed != "true" && trimmed != "on" {
				return errors.New("read-only session verification failed")
			}
		}
	}
	return nil
}

func (r *sqlRunner) scanRows(rows *sql.Rows, tables []string, rowLimit int) (SQLQueryOutput, int, error) {
	cols, err := rows.Columns()
	if err != nil {
		return SQLQueryOutput{}, 0, err
	}

	result := SQLQueryOutput{
		Columns: cols,
		Rows:    make([]map[string]any, 0, min(rowLimit, 32)),
	}
	redactedSet := make(map[string]struct{})
	bytesOut := 2 // "[]"
	maxCell := r.redactor.MaxCellBytes()

	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	for rows.Next() {
		if len(result.Rows) >= rowLimit {
			result.Truncated = true
			break
		}
		if err := rows.Scan(ptrs...); err != nil {
			return SQLQueryOutput{}, 0, err
		}

		rowMap := make(map[string]any, len(cols))
		for i, col := range cols {
			if r.redactor.IsColumnBlocked(tables, col) || r.redactor.IsSensitiveColumn(col) {
				rowMap[col] = RedactedPlaceholder
				redactedSet[normalizeIdent(col)] = struct{}{}
				continue
			}
			norm, normTrunc := normalizeSQLCell(vals[i], maxCell)
			cell, redacted, cellTrunc := r.redactor.RedactCell(tables, col, norm)
			if redacted {
				redactedSet[normalizeIdent(col)] = struct{}{}
			}
			if normTrunc || cellTrunc {
				result.Truncated = true
			}
			rowMap[col] = cell
		}

		encoded, err := json.Marshal(rowMap)
		if err != nil {
			return SQLQueryOutput{}, 0, err
		}
		if bytesOut+len(encoded)+1 > r.maxBytes {
			if len(result.Rows) == 0 {
				return SQLQueryOutput{}, 0, newToolError(OutcomeErrorExec, "row_too_large", "single row exceeded maximum allowed output size")
			}
			result.Truncated = true
			break
		}
		bytesOut += len(encoded) + 1
		result.Rows = append(result.Rows, rowMap)
	}
	if err := rows.Err(); err != nil {
		return SQLQueryOutput{}, 0, err
	}

	result.RowCount = len(result.Rows)
	result.RedactedColumns = sortedKeys(redactedSet)
	return result, bytesOut, nil
}

func normalizeSQLCell(v any, maxCellBytes int) (any, bool) {
	switch val := v.(type) {
	case nil:
		return nil, false
	case []byte:
		truncated := false
		slice := val
		if maxCellBytes > 0 && len(slice) > maxCellBytes {
			slice = slice[:maxCellBytes]
			truncated = true
		}
		if utf8.Valid(slice) {
			if truncated {
				return clampUTF8(string(slice), maxCellBytes) + cellTruncatedSuffix, true
			}
			return string(slice), false
		}
		encoded := "base64:" + base64.StdEncoding.EncodeToString(slice)
		if truncated {
			encoded += cellTruncatedSuffix
		}
		return encoded, truncated
	case time.Time:
		return val.UTC().Format(time.RFC3339Nano), false
	default:
		return val, false
	}
}

// SanitizeDBError converts an arbitrary database driver error into a safe,
// client-facing error message that never exposes DSNs, internal IPs, schema
// details, or raw column values.
func SanitizeDBError(err error) (code string, safeMessage string) {
	if err == nil {
		return "", ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "db_timeout", "database query timed out"
	}
	if errors.Is(err, context.Canceled) {
		return "db_canceled", "database query canceled"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "canceling statement") || strings.Contains(lower, "deadline"):
		return "db_timeout", "database query timed out"
	case strings.Contains(lower, "read-only") || strings.Contains(lower, "read only"):
		return "db_readonly_denied", "database rejected non-read-only operation"
	case strings.Contains(lower, "syntax") || strings.Contains(lower, "does not exist") || strings.Contains(lower, "unknown column") || strings.Contains(lower, "permission denied"):
		return "db_query_rejected", "database query could not be executed"
	default:
		return "db_unavailable", "database query failed"
	}
}

func mapDBToolError(ctx context.Context, err error) error {
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return newToolError(OutcomeErrorTimeout, "db_timeout", "database query timed out")
	}
	code, msg := SanitizeDBError(err)
	outcome := OutcomeErrorExec
	if code == "db_timeout" {
		outcome = OutcomeErrorTimeout
	} else if code == "db_readonly_denied" {
		outcome = OutcomeDenySQLGuard
	}
	return newToolError(outcome, code, msg)
}
