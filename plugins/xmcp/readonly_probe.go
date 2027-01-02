package xmcp

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const defaultReadOnlyProbeTimeout = 3 * time.Second

// ErrDatabaseNotReadOnly is returned when startup read-only pool verification fails.
var ErrDatabaseNotReadOnly = errors.New("xmcp: database pool is not read-only")

// VerifyDatabaseReadOnly probes db to confirm that the database session/role
// enforces read-only transactions at the database engine level.
// Because this probes a single pooled connection, callers must enforce read-only
// isolation via database role privileges or pool/DSN-level read-only parameters
// rather than ad-hoc per-connection SET statements.
func VerifyDatabaseReadOnly(ctx context.Context, db *sql.DB, dialect SQLDialect) error {
	if db == nil {
		return fmt.Errorf("%w: nil database handle", ErrDatabaseNotReadOnly)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	switch dialect {
	case DialectPostgres:
		var mode string
		if err := db.QueryRowContext(ctx, "SHOW default_transaction_read_only").Scan(&mode); err != nil {
			return fmt.Errorf("%w: postgres probe failed: %v", ErrDatabaseNotReadOnly, err)
		}
		if !strings.EqualFold(strings.TrimSpace(mode), "on") {
			return fmt.Errorf("%w: postgres default_transaction_read_only=%q (set ALTER ROLE ... SET default_transaction_read_only = on or DSN default_transaction_read_only=on)", ErrDatabaseNotReadOnly, strings.TrimSpace(mode))
		}
		return nil

	case DialectMySQL:
		var txRO, superRO string
		if err := db.QueryRowContext(ctx, "SELECT @@session.transaction_read_only, @@global.super_read_only").Scan(&txRO, &superRO); err != nil {
			return fmt.Errorf("%w: mysql probe failed: %v", ErrDatabaseNotReadOnly, err)
		}
		if !isTruthySQLFlag(txRO) && !isTruthySQLFlag(superRO) {
			return fmt.Errorf("%w: mysql session.transaction_read_only=%q global.super_read_only=%q", ErrDatabaseNotReadOnly, strings.TrimSpace(txRO), strings.TrimSpace(superRO))
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported dialect %q", ErrDatabaseNotReadOnly, dialect)
	}
}

func isTruthySQLFlag(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on":
		return true
	default:
		return false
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
