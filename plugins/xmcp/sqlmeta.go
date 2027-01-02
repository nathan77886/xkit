package xmcp

import (
	"context"
	"strings"
)

// SQLListTablesInput is the input payload for sql_list_tables.
type SQLListTablesInput struct {
	Schema string `json:"schema,omitempty"`
}

// TableSummary describes a single accessible table returned by sql_list_tables.
type TableSummary struct {
	Schema         string   `json:"schema"`
	Table          string   `json:"table"`
	Type           string   `json:"type,omitempty"`
	Description    string   `json:"description,omitempty"`
	ColumnCount    int      `json:"column_count,omitempty"`
	PrimaryKey     []string `json:"primary_key,omitempty"`
	IndexedColumns []string `json:"indexed_columns,omitempty"`
}

// SQLListTablesOutput is the structured output of sql_list_tables.
type SQLListTablesOutput struct {
	Tables    []TableSummary `json:"tables"`
	Truncated bool           `json:"truncated,omitempty"`
}

// SQLDescribeTableInput is the input payload for sql_describe_table.
type SQLDescribeTableInput struct {
	Schema string `json:"schema,omitempty"`
	Table  string `json:"table"`
}

// Validate checks that Table is provided.
func (in SQLDescribeTableInput) Validate() error {
	if strings.TrimSpace(in.Table) == "" {
		return ErrSQLTableDenied
	}
	return nil
}

// DescribedColumn describes a column returned by sql_describe_table.
type DescribedColumn struct {
	Name        string `json:"name"`
	Type        string `json:"type,omitempty"`
	DataType    string `json:"data_type,omitempty"`
	Nullable    bool   `json:"nullable"`
	PrimaryKey  bool   `json:"primary_key,omitempty"`
	Indexed     bool   `json:"indexed,omitempty"`
	Redacted    bool   `json:"redacted,omitempty"`
	Sensitive   bool   `json:"sensitive,omitempty"`
	Enum        string `json:"enum,omitempty"`
	Description string `json:"description,omitempty"`
}

// SQLDescribeTableOutput is the structured output of sql_describe_table.
type SQLDescribeTableOutput struct {
	Schema      string            `json:"schema"`
	Table       string            `json:"table"`
	Description string            `json:"description,omitempty"`
	Columns     []DescribedColumn `json:"columns"`
	Indexes     []IndexMeta       `json:"indexes,omitempty"`
}

func (r *sqlRunner) registerMetadataTools(srv *Server) error {
	if err := RegisterTool(srv, ToolSpec{
		Name:        "sql_list_tables",
		Description: "List accessible database tables from information_schema with blocked schemas and tables automatically filtered out.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"schema": map[string]any{"type": "string", "description": "Optional schema name filter"},
			},
		},
	}, r.handleListTables); err != nil {
		return err
	}

	return RegisterTool(srv, ToolSpec{
		Name:        "sql_describe_table",
		Description: "Describe columns of an accessible table from information_schema with blocked columns hidden and sensitive columns marked.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"schema": map[string]any{"type": "string", "description": "Optional schema name"},
				"table":  map[string]any{"type": "string", "description": "Table name to inspect"},
			},
			"required": []string{"table"},
		},
	}, r.handleDescribeTable)
}

func (r *sqlRunner) handleListTables(ctx context.Context, in SQLListTablesInput) (SQLListTablesOutput, error) {
	schema := normalizeIdent(in.Schema)
	if schema == "" {
		schema = normalizeIdent(r.policy.DefaultSchema)
	}
	if schema != "" {
		for _, bs := range r.policy.BlockedSchemas {
			if normalizeIdent(bs) == schema {
				return SQLListTablesOutput{}, newToolError(OutcomeDenySQLGuard, "schema_denied", "schema is blocked by policy")
			}
		}
	}
	if r.scopeGuard != nil {
		p, _ := PrincipalFrom(ctx)
		insp := SQLInspection{
			StatementSummary: "LIST_TABLES",
			ReferencedTables: []string{"information_schema.tables"},
		}
		if err := r.scopeGuard(ctx, p, insp); err != nil {
			return SQLListTablesOutput{}, newToolError(OutcomeDenySQLGuard, "scope_guard_denied", "metadata query denied by scope policy")
		}
	}

	if r.catalog != nil {
		out, err := r.listTablesFromCatalog(schema)
		if err != nil {
			return SQLListTablesOutput{}, err
		}
		auditCollectorFrom(ctx).setResult(len(out.Tables), 0, out.Truncated, nil)
		return out, nil
	}

	qctx, cancel := context.WithTimeout(ctx, r.defaultTimeout)
	defer cancel()

	tx, err := r.beginFencedReadOnlyTx(qctx, r.defaultTimeout)
	if err != nil {
		return SQLListTablesOutput{}, mapDBToolError(qctx, err)
	}
	defer func() { _ = tx.Rollback() }()

	query, args := r.buildListTablesQuery(schema)
	rows, err := tx.QueryContext(qctx, query, args...)
	if err != nil {
		return SQLListTablesOutput{}, mapDBToolError(qctx, err)
	}
	defer func() { _ = rows.Close() }()

	tables := make([]TableSummary, 0)
	truncated := false
	for rows.Next() {
		var tSchema, tName, tType string
		if err := rows.Scan(&tSchema, &tName, &tType); err != nil {
			return SQLListTablesOutput{}, mapDBToolError(qctx, err)
		}
		if err := InspectTableAccess(tSchema, tName, r.policy); err != nil {
			continue
		}
		if len(tables) >= hardMaxSQLRows {
			truncated = true
			break
		}
		tables = append(tables, TableSummary{
			Schema: tSchema,
			Table:  tName,
			Type:   tType,
		})
	}
	if err := rows.Err(); err != nil {
		return SQLListTablesOutput{}, mapDBToolError(qctx, err)
	}
	auditCollectorFrom(ctx).setResult(len(tables), 0, truncated, nil)
	return SQLListTablesOutput{Tables: tables, Truncated: truncated}, nil
}

func (r *sqlRunner) handleDescribeTable(ctx context.Context, in SQLDescribeTableInput) (SQLDescribeTableOutput, error) {
	schema := normalizeIdent(in.Schema)
	table := normalizeIdent(in.Table)
	if schema == "" {
		if s, t, ok := strings.Cut(table, "."); ok && !strings.Contains(t, ".") {
			schema = normalizeIdent(s)
			table = normalizeIdent(t)
		}
	}
	if schema == "" {
		schema = normalizeIdent(r.policy.DefaultSchema)
	}

	if err := InspectTableAccess(schema, table, r.policy); err != nil {
		return SQLDescribeTableOutput{}, newToolError(OutcomeDenySQLGuard, "table_denied", "table not found or blocked by policy")
	}
	ref := makeTableRef(schema, table)
	auditCollectorFrom(ctx).setSQL("DESCRIBE "+ref.Qualified, "", []string{ref.Qualified})

	if r.scopeGuard != nil {
		p, _ := PrincipalFrom(ctx)
		insp := SQLInspection{
			StatementSummary: "DESCRIBE " + ref.Qualified,
			ReferencedTables: []string{ref.Qualified},
			TableRefs:        []TableRef{ref},
		}
		if err := r.scopeGuard(ctx, p, insp); err != nil {
			return SQLDescribeTableOutput{}, newToolError(OutcomeDenySQLGuard, "scope_guard_denied", "metadata query denied by scope policy")
		}
	}

	if r.catalog != nil {
		if out, redactedCols, found := r.describeTableFromCatalog(schema, table); found {
			auditCollectorFrom(ctx).setResult(len(out.Columns), 0, false, redactedCols)
			return out, nil
		}
		if !r.catalogFallback {
			return SQLDescribeTableOutput{}, newToolError(OutcomeDenySQLGuard, "table_denied", "table not found or blocked by policy")
		}
	}

	qctx, cancel := context.WithTimeout(ctx, r.defaultTimeout)
	defer cancel()

	tx, err := r.beginFencedReadOnlyTx(qctx, r.defaultTimeout)
	if err != nil {
		return SQLDescribeTableOutput{}, mapDBToolError(qctx, err)
	}
	defer func() { _ = tx.Rollback() }()

	query, args := r.buildDescribeTableQuery(schema, table)
	rows, err := tx.QueryContext(qctx, query, args...)
	if err != nil {
		return SQLDescribeTableOutput{}, mapDBToolError(qctx, err)
	}
	defer func() { _ = rows.Close() }()

	cols := make([]DescribedColumn, 0)
	var redactedCols []string
	resolvedSchema := schema
	for rows.Next() {
		var rowSchema, colName, dataType, isNullable string
		if err := rows.Scan(&rowSchema, &colName, &dataType, &isNullable); err != nil {
			return SQLDescribeTableOutput{}, mapDBToolError(qctx, err)
		}
		if err := InspectTableAccess(rowSchema, table, r.policy); err != nil {
			continue
		}
		if resolvedSchema == "" {
			resolvedSchema = normalizeIdent(rowSchema)
		}
		rowRef := makeTableRef(rowSchema, table)
		tablesForCheck := []string{rowRef.Qualified}
		if r.isColumnDenied(tablesForCheck, colName) || r.isColumnRedacted(tablesForCheck, colName) {
			redactedCols = append(redactedCols, normalizeIdent(colName))
			continue
		}
		sens := r.redactor.IsSensitiveColumn(colName)
		if sens {
			redactedCols = append(redactedCols, normalizeIdent(colName))
		}
		cols = append(cols, DescribedColumn{
			Name:      colName,
			Type:      dataType,
			DataType:  dataType,
			Nullable:  strings.EqualFold(isNullable, "YES"),
			Redacted:  sens,
			Sensitive: sens,
		})
	}
	if err := rows.Err(); err != nil {
		return SQLDescribeTableOutput{}, mapDBToolError(qctx, err)
	}
	if len(cols) == 0 && len(redactedCols) == 0 {
		return SQLDescribeTableOutput{}, newToolError(OutcomeDenySQLGuard, "table_denied", "table not found or blocked by policy")
	}
	auditCollectorFrom(ctx).setResult(len(cols), 0, false, redactedCols)
	return SQLDescribeTableOutput{
		Schema:  resolvedSchema,
		Table:   table,
		Columns: cols,
	}, nil
}

func (r *sqlRunner) buildListTablesQuery(schema string) (string, []any) {
	if schema == "" {
		return "SELECT table_schema, table_name, table_type FROM information_schema.tables ORDER BY table_schema, table_name", nil
	}
	if r.dialect == DialectPostgres {
		return "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema = $1 ORDER BY table_schema, table_name", []any{schema}
	}
	return "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema = ? ORDER BY table_schema, table_name", []any{schema}
}

func (r *sqlRunner) buildDescribeTableQuery(schema, table string) (string, []any) {
	if schema == "" {
		if r.dialect == DialectPostgres {
			return "SELECT table_schema, column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name = $1 ORDER BY table_schema, ordinal_position", []any{table}
		}
		return "SELECT table_schema, column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name = ? ORDER BY table_schema, ordinal_position", []any{table}
	}
	if r.dialect == DialectPostgres {
		return "SELECT table_schema, column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position", []any{schema, table}
	}
	return "SELECT table_schema, column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema = ? AND table_name = ? ORDER BY ordinal_position", []any{schema, table}
}
