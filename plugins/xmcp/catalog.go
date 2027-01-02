package xmcp

import (
	"slices"
)

// TableAccess controls whether a cataloged table can be queried or described.
type TableAccess string

const (
	TableAccessAllow TableAccess = "allow"
	TableAccessDeny  TableAccess = "deny"
)

// ColumnAccess controls how a cataloged column is exposed and protected.
type ColumnAccess string

const (
	ColumnAccessAllow  ColumnAccess = "allow"
	ColumnAccessRedact ColumnAccess = "redact"
	ColumnAccessDeny   ColumnAccess = "deny"
)

// IndexMeta describes a table index in a SchemaCatalog and sql_describe_table output.
type IndexMeta struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Unique  bool     `json:"unique,omitempty"`
	Primary bool     `json:"primary,omitempty"`
}

// ColumnMeta describes a single column in a static SchemaCatalog.
type ColumnMeta struct {
	Name        string       `json:"name"`
	GoType      string       `json:"go_type,omitempty"`
	SQLType     string       `json:"sql_type,omitempty"`
	PrimaryKey  bool         `json:"primary_key,omitempty"`
	Indexed     bool         `json:"indexed,omitempty"`
	Nullable    bool         `json:"nullable,omitempty"`
	Access      ColumnAccess `json:"access,omitempty"`
	Enum        string       `json:"enum,omitempty"`
	Description string       `json:"description,omitempty"`
}

// TableMeta describes a single table in a static SchemaCatalog.
type TableMeta struct {
	Schema      string       `json:"schema,omitempty"`
	Name        string       `json:"name"`
	Access      TableAccess  `json:"access,omitempty"`
	Description string       `json:"description,omitempty"`
	Columns     []ColumnMeta `json:"columns,omitempty"`
	Indexes     []IndexMeta  `json:"indexes,omitempty"`
}

// SchemaCatalog is a static, code-generatable catalog of database tables,
// columns, indexes, and access policies.
type SchemaCatalog struct {
	DefaultSchema   string      `json:"default_schema,omitempty"`
	StrictAllowlist bool        `json:"strict_allowlist,omitempty"`
	Tables          []TableMeta `json:"tables,omitempty"`
}

// ApplyCatalogToPolicy derives a tightened SQLPolicy by merging cat onto base.
// Rules are strictly monotonic: catalog entries can only add restrictions or
// intersect existing allowlists, never relax manual base denylists.
func ApplyCatalogToPolicy(base SQLPolicy, cat SchemaCatalog) SQLPolicy {
	out := cloneSQLPolicy(base)
	if out.DefaultSchema == "" && cat.DefaultSchema != "" {
		out.DefaultSchema = cat.DefaultSchema
	}

	blockedSet := makeStringSet(out.BlockedTables)
	allowedCandidates := make([]TableRef, 0, len(cat.Tables))

	for _, tbl := range cat.Tables {
		name := normalizeIdent(tbl.Name)
		if name == "" {
			continue
		}
		schema := resolveCatalogSchema(tbl.Schema, cat.DefaultSchema, out.DefaultSchema)
		ref := makeTableRef(schema, name)

		if tbl.Access != TableAccessAllow {
			// Fail-closed: deny explicit TableAccessDeny and any unknown/empty access.
			addUniqueEntry(&out.BlockedTables, blockedSet, name)
			if schema != "" {
				addUniqueEntry(&out.BlockedTables, blockedSet, ref.Qualified)
			}
		} else {
			allowedCandidates = append(allowedCandidates, ref)
		}

		for _, col := range tbl.Columns {
			colName := normalizeIdent(col.Name)
			if colName == "" {
				continue
			}
			switch col.Access {
			case "", ColumnAccessAllow:
				continue
			case ColumnAccessRedact:
				addPolicyColumn(&out.BlockedColumns, name, schema, colName)
			default:
				// ColumnAccessDeny and any unknown access value fail closed as denied.
				addPolicyColumn(&out.BlockedColumns, name, schema, colName)
				addPolicyColumn(&out.DeniedColumns, name, schema, colName)
			}
		}
	}

	if cat.StrictAllowlist {
		out.StrictAllowedTables = true
		out.AllowedTables = intersectAllowedTables(base.StrictAllowedTables, base.AllowedTables, allowedCandidates)
	}
	return out
}

func cloneSQLPolicy(in SQLPolicy) SQLPolicy {
	out := in
	out.AllowedSchemas = slices.Clone(in.AllowedSchemas)
	out.BlockedSchemas = slices.Clone(in.BlockedSchemas)
	out.AllowedTables = slices.Clone(in.AllowedTables)
	out.BlockedTables = slices.Clone(in.BlockedTables)
	out.ExtraBlockedFunctions = slices.Clone(in.ExtraBlockedFunctions)
	out.BlockedColumns = cloneStringSliceMap(in.BlockedColumns)
	out.DeniedColumns = cloneStringSliceMap(in.DeniedColumns)
	return out
}

func cloneStringSliceMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string][]string, len(src))
	for k, v := range src {
		dst[k] = slices.Clone(v)
	}
	return dst
}

func resolveCatalogSchema(tableSchema, catDefault, policyDefault string) string {
	if s := normalizeIdent(tableSchema); s != "" {
		return s
	}
	if s := normalizeIdent(catDefault); s != "" {
		return s
	}
	return normalizeIdent(policyDefault)
}

func makeStringSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		if n := normalizeIdent(item); n != "" {
			set[n] = struct{}{}
		}
	}
	return set
}

func addUniqueEntry(dst *[]string, seen map[string]struct{}, val string) {
	if val == "" {
		return
	}
	if _, ok := seen[val]; ok {
		return
	}
	seen[val] = struct{}{}
	*dst = append(*dst, val)
}

func addPolicyColumn(dst *map[string][]string, tableName, schema, colName string) {
	if *dst == nil {
		*dst = make(map[string][]string)
	}
	appendUniqueColumn(*dst, tableName, colName)
	if schema != "" {
		appendUniqueColumn(*dst, schema+"."+tableName, colName)
	}
}

func appendUniqueColumn(m map[string][]string, tableKey, colName string) {
	for _, existing := range m[tableKey] {
		if normalizeIdent(existing) == colName {
			return
		}
	}
	m[tableKey] = append(m[tableKey], colName)
}

func intersectAllowedTables(baseStrict bool, baseAllowed []string, candidates []TableRef) []string {
	if baseStrict && len(baseAllowed) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, ref := range candidates {
		if len(baseAllowed) > 0 && !isTableInList(ref, ref.Schema, baseAllowed) {
			continue
		}
		entry := ref.Qualified
		if entry == "" {
			entry = ref.Table
		}
		addUniqueEntry(&out, seen, entry)
	}
	return out
}

func (r *sqlRunner) listTablesFromCatalog(schemaFilter string) (SQLListTablesOutput, error) {
	tables := make([]TableSummary, 0, len(r.catalog.Tables))
	truncated := false

	for _, tbl := range r.catalog.Tables {
		tName := normalizeIdent(tbl.Name)
		if tName == "" {
			continue
		}
		tSchema := resolveCatalogSchema(tbl.Schema, r.catalog.DefaultSchema, r.policy.DefaultSchema)
		if schemaFilter != "" && tSchema != schemaFilter {
			continue
		}
		if err := InspectTableAccess(tSchema, tName, r.policy); err != nil {
			continue
		}
		if len(tables) >= hardMaxSQLRows {
			truncated = true
			break
		}
		tables = append(tables, r.buildTableSummary(tSchema, tbl))
	}

	return SQLListTablesOutput{Tables: tables, Truncated: truncated}, nil
}

func (r *sqlRunner) buildTableSummary(tSchema string, tbl TableMeta) TableSummary {
	ref := makeTableRef(tSchema, tbl.Name)
	tablesForCheck := []string{ref.Qualified}

	colCount := 0
	var pkCols []string
	indexedSet := make(map[string]struct{})
	deniedSet := make(map[string]struct{})

	for _, col := range tbl.Columns {
		cName := normalizeIdent(col.Name)
		if isCatalogColumnDenied(col, r.deniedRedactor, tablesForCheck) {
			deniedSet[cName] = struct{}{}
			continue
		}
		colCount++
		if col.PrimaryKey {
			pkCols = append(pkCols, col.Name)
		}
		if col.Indexed || col.PrimaryKey {
			indexedSet[col.Name] = struct{}{}
		}
	}
	for _, idx := range tbl.Indexes {
		if indexContainsDenied(idx, deniedSet) {
			continue
		}
		for _, c := range idx.Columns {
			indexedSet[c] = struct{}{}
		}
	}

	return TableSummary{
		Schema:         tSchema,
		Table:          tbl.Name,
		Description:    tbl.Description,
		ColumnCount:    colCount,
		PrimaryKey:     pkCols,
		IndexedColumns: sortedKeys(indexedSet),
	}
}

func (r *sqlRunner) describeTableFromCatalog(schema, table string) (SQLDescribeTableOutput, []string, bool) {
	tbl, resolvedSchema, ok := r.findCatalogTable(schema, table)
	if !ok {
		return SQLDescribeTableOutput{}, nil, false
	}
	ref := makeTableRef(resolvedSchema, tbl.Name)
	tablesForCheck := []string{ref.Qualified}

	cols := make([]DescribedColumn, 0, len(tbl.Columns))
	deniedSet := make(map[string]struct{})
	var redactedCols []string

	for _, col := range tbl.Columns {
		cName := normalizeIdent(col.Name)
		if isCatalogColumnDenied(col, r.deniedRedactor, tablesForCheck) {
			deniedSet[cName] = struct{}{}
			redactedCols = append(redactedCols, cName)
			continue
		}
		isRedacted := col.Access == ColumnAccessRedact ||
			r.isColumnRedacted(tablesForCheck, col.Name) ||
			(col.Access != ColumnAccessAllow && r.redactor.IsSensitiveColumn(col.Name))
		if isRedacted {
			redactedCols = append(redactedCols, cName)
		}
		colType := col.SQLType
		if colType == "" {
			colType = col.GoType
		}
		cols = append(cols, DescribedColumn{
			Name:        col.Name,
			Type:        colType,
			Nullable:    col.Nullable,
			PrimaryKey:  col.PrimaryKey,
			Indexed:     col.Indexed,
			Redacted:    isRedacted,
			Sensitive:   isRedacted,
			Enum:        col.Enum,
			Description: col.Description,
		})
	}

	var indexes []IndexMeta
	for _, idx := range tbl.Indexes {
		if indexContainsDenied(idx, deniedSet) {
			continue
		}
		indexes = append(indexes, idx)
	}

	return SQLDescribeTableOutput{
		Schema:      resolvedSchema,
		Table:       tbl.Name,
		Description: tbl.Description,
		Columns:     cols,
		Indexes:     indexes,
	}, redactedCols, true
}

func (r *sqlRunner) findCatalogTable(schema, table string) (TableMeta, string, bool) {
	if r.catalog == nil {
		return TableMeta{}, "", false
	}
	target := normalizeIdent(table)
	for _, tbl := range r.catalog.Tables {
		if normalizeIdent(tbl.Name) != target {
			continue
		}
		tSchema := resolveCatalogSchema(tbl.Schema, r.catalog.DefaultSchema, r.policy.DefaultSchema)
		if schema != "" && tSchema != schema {
			continue
		}
		return tbl, tSchema, true
	}
	return TableMeta{}, "", false
}

func isCatalogColumnDenied(col ColumnMeta, deniedRedactor *Redactor, tables []string) bool {
	if col.Access != "" && col.Access != ColumnAccessAllow && col.Access != ColumnAccessRedact {
		return true
	}
	return deniedRedactor != nil && deniedRedactor.IsColumnBlocked(tables, col.Name)
}

func indexContainsDenied(idx IndexMeta, deniedSet map[string]struct{}) bool {
	if len(deniedSet) == 0 {
		return false
	}
	for _, col := range idx.Columns {
		if _, ok := deniedSet[normalizeIdent(col)]; ok {
			return true
		}
	}
	return false
}
