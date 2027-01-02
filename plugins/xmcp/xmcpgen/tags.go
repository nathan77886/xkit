package xmcpgen

import (
	"fmt"
	"go/ast"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/nathan77886/xkit/plugins/xmcp"
)

func extractStructColumns(st *ast.StructType, structs map[string]structDef, visited map[string]bool, prefix string) ([]parsedColumn, error) {
	if st == nil || st.Fields == nil {
		return nil, nil
	}
	var cols []parsedColumn
	for _, f := range st.Fields.List {
		tag := parseFieldTag(f)
		gormTag := tag.Get("gorm")
		skip, embedded, embeddedPrefix := parseGormEmbedFlags(gormTag)
		if skip {
			continue
		}

		if len(f.Names) == 0 {
			expanded, err := expandEmbeddedField(f.Type, structs, visited, prefix+embeddedPrefix)
			if err != nil {
				return nil, err
			}
			cols = append(cols, expanded...)
			continue
		}
		for _, ident := range f.Names {
			if !ast.IsExported(ident.Name) {
				continue
			}
			if embedded {
				expanded, err := expandEmbeddedField(f.Type, structs, visited, prefix+embeddedPrefix)
				if err != nil {
					return nil, err
				}
				cols = append(cols, expanded...)
				continue
			}
			col, ok, err := parseStructField(ident.Name, f, tag, prefix)
			if err != nil {
				return nil, err
			}
			if ok {
				cols = append(cols, col)
			}
		}
	}
	return cols, nil
}

func parseFieldTag(f *ast.Field) reflect.StructTag {
	if f.Tag == nil {
		return ""
	}
	if unquoted, err := strconv.Unquote(f.Tag.Value); err == nil {
		return reflect.StructTag(unquoted)
	}
	return ""
}

func parseGormEmbedFlags(raw string) (skip bool, embedded bool, embeddedPrefix string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, false, ""
	}
	if trimmed == "-" || strings.HasPrefix(trimmed, "-:") {
		return true, false, ""
	}
	for _, part := range strings.Split(trimmed, ";") {
		p := strings.TrimSpace(part)
		lower := strings.ToLower(p)
		switch {
		case p == "-" || strings.HasPrefix(lower, "-:"):
			return true, false, ""
		case lower == "embedded":
			embedded = true
		case strings.HasPrefix(lower, "embeddedprefix:"):
			embedded = true
			embeddedPrefix = p[len("embeddedprefix:"):]
		}
	}
	return false, embedded, embeddedPrefix
}

func expandEmbeddedField(expr ast.Expr, structs map[string]structDef, visited map[string]bool, prefix string) ([]parsedColumn, error) {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "gorm" && sel.Sel.Name == "Model" {
			return standardGormModelColumns(prefix), nil
		}
		return nil, nil
	}
	id, ok := expr.(*ast.Ident)
	if !ok || visited[id.Name] {
		return nil, nil
	}
	sd, ok := structs[id.Name]
	if !ok {
		return nil, nil
	}
	visited[id.Name] = true
	defer delete(visited, id.Name)
	return extractStructColumns(sd.st, structs, visited, prefix)
}

func standardGormModelColumns(prefix string) []parsedColumn {
	return []parsedColumn{
		{
			fieldName: "ID",
			meta:      xmcp.ColumnMeta{Name: prefix + "id", GoType: "uint", PrimaryKey: true, Indexed: true},
		},
		{
			fieldName: "CreatedAt",
			meta:      xmcp.ColumnMeta{Name: prefix + "created_at", GoType: "time.Time"},
		},
		{
			fieldName: "UpdatedAt",
			meta:      xmcp.ColumnMeta{Name: prefix + "updated_at", GoType: "time.Time"},
		},
		{
			fieldName:  "DeletedAt",
			meta:       xmcp.ColumnMeta{Name: prefix + "deleted_at", GoType: "gorm.DeletedAt", Indexed: true, Nullable: true},
			indexNames: []indexSpec{{name: ""}},
		},
	}
}

func parseStructField(fieldName string, f *ast.Field, tag reflect.StructTag, prefix string) (parsedColumn, bool, error) {
	gormTag := tag.Get("gorm")
	if gormTag == "-" || strings.HasPrefix(gormTag, "-:") {
		return parsedColumn{}, false, nil
	}

	goType := exprToString(f.Type)
	col := parsedColumn{
		fieldName: fieldName,
		meta: xmcp.ColumnMeta{
			Name:     toSnakeCase(fieldName),
			GoType:   goType,
			Nullable: isNullableGoType(goType),
		},
	}

	applyGormTag(&col, gormTag)
	if prefix != "" {
		col.meta.Name = prefix + col.meta.Name
	}
	if err := applyXMCPTag(&col, tag.Get("xmcp")); err != nil {
		return parsedColumn{}, false, err
	}

	if col.meta.Description == "" {
		if f.Comment != nil {
			col.meta.Description = strings.TrimSpace(f.Comment.Text())
		} else if f.Doc != nil {
			col.meta.Description = extractPlainDoc(f.Doc.Text())
		}
	}
	return col, true, nil
}

func applyGormTag(col *parsedColumn, raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	for _, part := range strings.Split(raw, ";") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		switch {
		case lower == "primarykey" || lower == "primary_key":
			col.meta.PrimaryKey = true
			col.meta.Indexed = true
			col.meta.Nullable = false
		case lower == "not null":
			col.meta.Nullable = false
		case lower == "index":
			col.meta.Indexed = true
			col.indexNames = append(col.indexNames, indexSpec{name: ""})
		case strings.HasPrefix(lower, "index:"):
			col.meta.Indexed = true
			name := extractIndexName(p[len("index:"):])
			col.indexNames = append(col.indexNames, indexSpec{name: name})
		case lower == "uniqueindex" || lower == "unique_index" || lower == "unique":
			col.meta.Indexed = true
			col.indexNames = append(col.indexNames, indexSpec{name: "", unique: true})
		case strings.HasPrefix(lower, "uniqueindex:") || strings.HasPrefix(lower, "unique_index:"):
			col.meta.Indexed = true
			idx := strings.IndexByte(p, ':')
			name := extractIndexName(p[idx+1:])
			col.indexNames = append(col.indexNames, indexSpec{name: name, unique: true})
		case strings.HasPrefix(lower, "column:"):
			if v := strings.TrimSpace(p[len("column:"):]); v != "" {
				col.meta.Name = v
			}
		case strings.HasPrefix(lower, "type:"):
			col.meta.SQLType = strings.TrimSpace(p[len("type:"):])
		case strings.HasPrefix(lower, "comment:"):
			if col.meta.Description == "" {
				col.meta.Description = strings.Trim(strings.TrimSpace(p[len("comment:"):]), `"'`)
			}
		}
	}
}

func extractIndexName(spec string) string {
	name, _, _ := strings.Cut(spec, ",")
	return strings.TrimSpace(name)
}

func applyXMCPTag(col *parsedColumn, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	sep := ";"
	if !strings.Contains(raw, ";") && strings.Contains(raw, ",") {
		sep = ","
	}
	for _, part := range strings.Split(raw, sep) {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		switch {
		case lower == "deny":
			col.meta.Access = mergeColumnAccess(col.meta.Access, xmcp.ColumnAccessDeny)
			col.explicitAccess = true
		case lower == "redact":
			col.meta.Access = mergeColumnAccess(col.meta.Access, xmcp.ColumnAccessRedact)
			col.explicitAccess = true
		case lower == "allow":
			col.meta.Access = mergeColumnAccess(col.meta.Access, xmcp.ColumnAccessAllow)
			col.explicitAccess = true
		case strings.HasPrefix(lower, "enum="):
			col.meta.Enum = strings.TrimSpace(p[len("enum="):])
		case strings.HasPrefix(lower, "desc="):
			col.meta.Description = strings.TrimSpace(p[len("desc="):])
		default:
			return fmt.Errorf("unknown xmcp tag directive %q on field %s", p, col.fieldName)
		}
	}
	return nil
}

func buildTableIndexes(tableName string, cols []parsedColumn) []xmcp.IndexMeta {
	var pkCols []string
	type idxAcc struct {
		name   string
		unique bool
		cols   []string
	}
	named := make(map[string]*idxAcc)
	var namedOrder []string

	for _, col := range cols {
		if col.meta.PrimaryKey {
			pkCols = append(pkCols, col.meta.Name)
		}
		for _, spec := range col.indexNames {
			name := spec.name
			if name == "" {
				prefix := "idx"
				if spec.unique {
					prefix = "uniq"
				}
				name = fmt.Sprintf("%s_%s_%s", prefix, tableName, col.meta.Name)
			}
			acc, ok := named[name]
			if !ok {
				acc = &idxAcc{name: name, unique: spec.unique}
				named[name] = acc
				namedOrder = append(namedOrder, name)
			}
			if spec.unique {
				acc.unique = true
			}
			if !slices.Contains(acc.cols, col.meta.Name) {
				acc.cols = append(acc.cols, col.meta.Name)
			}
		}
	}

	var out []xmcp.IndexMeta
	if len(pkCols) > 0 {
		out = append(out, xmcp.IndexMeta{
			Name:    "PRIMARY",
			Columns: pkCols,
			Unique:  true,
			Primary: true,
		})
	}
	slices.Sort(namedOrder)
	for _, name := range namedOrder {
		acc := named[name]
		out = append(out, xmcp.IndexMeta{
			Name:    acc.name,
			Columns: acc.cols,
			Unique:  acc.unique,
		})
	}
	return out
}

func isNullableGoType(goType string) bool {
	if strings.HasPrefix(goType, "*") {
		return true
	}
	return strings.HasPrefix(goType, "sql.Null") || goType == "gorm.DeletedAt"
}

func exprToString(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return "*" + exprToString(t.X)
	case *ast.SelectorExpr:
		return exprToString(t.X) + "." + t.Sel.Name
	case *ast.ArrayType:
		if t.Len == nil {
			return "[]" + exprToString(t.Elt)
		}
		return "[...]" + exprToString(t.Elt)
	case *ast.MapType:
		return "map[" + exprToString(t.Key) + "]" + exprToString(t.Value)
	default:
		return "any"
	}
}

func toSnakeCase(s string) string {
	runes := []rune(s)
	var b strings.Builder
	for i, r := range runes {
		if unicode.IsUpper(r) {
			if i > 0 {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
				if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
					b.WriteByte('_')
				}
			}
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
