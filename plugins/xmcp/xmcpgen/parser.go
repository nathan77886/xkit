package xmcpgen

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/nathan77886/xkit/plugins/xmcp"
)

type parsedColumn struct {
	meta           xmcp.ColumnMeta
	fieldName      string
	explicitAccess bool
	indexNames     []indexSpec
}

type indexSpec struct {
	name   string
	unique bool
}

type parsedTable struct {
	structName string
	schema     string
	name       string
	access     xmcp.TableAccess
	hasAccess  bool
	desc       string
	columns    []parsedColumn
	indexes    []xmcp.IndexMeta
}

type structDef struct {
	name    string
	st      *ast.StructType
	docText string
}

type tableDirective struct {
	present bool
	name    string
	schema  string
	access  xmcp.TableAccess
	hasAcc  bool
	desc    string
}

func parseModelDirs(dirs []string, recursive bool, outFile string) ([]parsedTable, error) {
	if len(dirs) == 0 {
		return nil, fmt.Errorf("xmcpgen: at least one model directory is required")
	}
	absOut := ""
	if strings.TrimSpace(outFile) != "" {
		if a, err := filepath.Abs(outFile); err == nil {
			absOut = a
		}
	}

	filesByDir := make(map[string][]string)
	for _, dir := range dirs {
		d := strings.TrimSpace(dir)
		if d == "" {
			continue
		}
		if err := collectGoFiles(d, recursive, absOut, filesByDir); err != nil {
			return nil, err
		}
	}

	sortedDirs := make([]string, 0, len(filesByDir))
	for d := range filesByDir {
		sortedDirs = append(sortedDirs, d)
	}
	slices.Sort(sortedDirs)

	var tables []parsedTable
	for _, dir := range sortedDirs {
		files := filesByDir[dir]
		slices.Sort(files)
		dirTables, err := parsePackageFiles(files)
		if err != nil {
			return nil, err
		}
		tables = append(tables, dirTables...)
	}
	return tables, nil
}

func collectGoFiles(root string, recursive bool, absOut string, dst map[string][]string) error {
	if !recursive {
		entries, err := filepath.Glob(filepath.Join(root, "*.go"))
		if err != nil {
			return fmt.Errorf("xmcpgen: scan %q: %w", root, err)
		}
		for _, f := range entries {
			if shouldSkipGoFile(f, absOut) {
				continue
			}
			dst[root] = append(dst[root], f)
		}
		return nil
	}

	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if path != root && (strings.HasPrefix(base, ".") || base == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || shouldSkipGoFile(path, absOut) {
			return nil
		}
		dir := filepath.Dir(path)
		dst[dir] = append(dst[dir], path)
		return nil
	})
}

func shouldSkipGoFile(path, absOut string) bool {
	if strings.HasSuffix(path, "_test.go") {
		return true
	}
	if absOut != "" {
		if a, err := filepath.Abs(path); err == nil && a == absOut {
			return true
		}
	}
	return false
}

func parsePackageFiles(files []string) ([]parsedTable, error) {
	fset := token.NewFileSet()
	astFiles := make([]*ast.File, 0, len(files))
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("xmcpgen: parse %q: %w", f, err)
		}
		astFiles = append(astFiles, af)
	}

	consts := extractStringConsts(astFiles)
	structs, structOrder := extractStructs(astFiles)
	tableNames := extractTableNameMethods(astFiles, consts)

	var out []parsedTable
	for _, sName := range structOrder {
		sd := structs[sName]
		dir, err := parseTableDirective(sd.docText, sName)
		if err != nil {
			return nil, err
		}
		tblName, hasMethod := tableNames[sName]
		if !hasMethod && !dir.present {
			continue
		}
		if dir.name != "" {
			tblName = dir.name
		}
		if tblName == "" {
			tblName = toSnakeCase(sName)
		}

		desc := dir.desc
		if desc == "" {
			desc = extractPlainDoc(sd.docText)
		}

		cols, err := extractStructColumns(sd.st, structs, map[string]bool{sName: true}, "")
		if err != nil {
			return nil, fmt.Errorf("xmcpgen: struct %s: %w", sName, err)
		}
		indexes := buildTableIndexes(tblName, cols)
		out = append(out, parsedTable{
			structName: sName,
			schema:     dir.schema,
			name:       tblName,
			access:     dir.access,
			hasAccess:  dir.hasAcc,
			desc:       desc,
			columns:    cols,
			indexes:    indexes,
		})
	}
	return out, nil
}

func extractStringConsts(files []*ast.File) map[string]string {
	consts := make(map[string]string)
	for _, af := range files {
		for _, decl := range af.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, ident := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if val, err := strconv.Unquote(lit.Value); err == nil {
							consts[ident.Name] = val
						}
					}
				}
			}
		}
	}
	return consts
}

func extractStructs(files []*ast.File) (map[string]structDef, []string) {
	defs := make(map[string]structDef)
	var order []string
	for _, af := range files {
		for _, decl := range af.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				doc := ""
				if ts.Doc != nil {
					doc = ts.Doc.Text()
				} else if gd.Doc != nil {
					doc = gd.Doc.Text()
				}
				if _, exists := defs[ts.Name.Name]; !exists {
					order = append(order, ts.Name.Name)
				}
				defs[ts.Name.Name] = structDef{name: ts.Name.Name, st: st, docText: doc}
			}
		}
	}
	return defs, order
}

func extractTableNameMethods(files []*ast.File, consts map[string]string) map[string]string {
	out := make(map[string]string)
	for _, af := range files {
		for _, decl := range af.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || len(fd.Recv.List) != 1 || fd.Name.Name != "TableName" {
				continue
			}
			if fd.Type.Params != nil && len(fd.Type.Params.List) > 0 {
				continue
			}
			if fd.Type.Results == nil || len(fd.Type.Results.List) != 1 {
				continue
			}
			recv := receiverTypeName(fd.Recv.List[0].Type)
			if recv == "" || fd.Body == nil {
				continue
			}
			if tbl := extractReturnedString(fd.Body, consts); tbl != "" {
				out[recv] = tbl
			}
		}
	}
	return out
}

func receiverTypeName(expr ast.Expr) string {
	for {
		switch t := expr.(type) {
		case *ast.Ident:
			return t.Name
		case *ast.StarExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		default:
			return ""
		}
	}
}

func extractReturnedString(body *ast.BlockStmt, consts map[string]string) string {
	for _, stmt := range body.List {
		ret, ok := stmt.(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			continue
		}
		switch expr := ret.Results[0].(type) {
		case *ast.BasicLit:
			if expr.Kind == token.STRING {
				if val, err := strconv.Unquote(expr.Value); err == nil {
					return strings.TrimSpace(val)
				}
			}
		case *ast.Ident:
			if val, ok := consts[expr.Name]; ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}

func parseTableDirective(doc, structName string) (tableDirective, error) {
	var td tableDirective
	for _, rawLine := range strings.Split(doc, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "xmcp:table") {
			continue
		}
		td.present = true
		rest := strings.TrimSpace(strings.TrimPrefix(line, "xmcp:table"))
		for _, tok := range splitDirectiveTokens(rest) {
			switch {
			case tok == "deny":
				td.access = xmcp.TableAccessDeny
				td.hasAcc = true
			case tok == "allow":
				td.access = xmcp.TableAccessAllow
				td.hasAcc = true
			case strings.HasPrefix(tok, "access="):
				val := strings.ToLower(strings.TrimPrefix(tok, "access="))
				if val != string(xmcp.TableAccessAllow) && val != string(xmcp.TableAccessDeny) {
					return tableDirective{}, fmt.Errorf("xmcpgen: struct %s: invalid xmcp:table access %q", structName, val)
				}
				td.access = xmcp.TableAccess(val)
				td.hasAcc = true
			case strings.HasPrefix(tok, "schema="):
				td.schema = strings.TrimPrefix(tok, "schema=")
			case strings.HasPrefix(tok, "name="):
				td.name = strings.TrimPrefix(tok, "name=")
			case strings.HasPrefix(tok, "desc="):
				td.desc = unquoteValue(strings.TrimPrefix(tok, "desc="))
			default:
				return tableDirective{}, fmt.Errorf("xmcpgen: struct %s: unknown xmcp:table directive %q", structName, tok)
			}
		}
	}
	return td, nil
}

func splitDirectiveTokens(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuote = !inQuote
			cur.WriteByte(ch)
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func unquoteValue(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
	}
	return strings.Trim(s, `"`)
}

func extractPlainDoc(doc string) string {
	var lines []string
	for _, rawLine := range strings.Split(doc, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			if len(lines) > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(line, "xmcp:") {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, " ")
}
