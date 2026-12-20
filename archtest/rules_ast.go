package archtest

import (
	"go/ast"
	"go/token"
	"reflect"
	"strconv"
	"strings"
)

func checkASTFile(fset *token.FileSet, file *ast.File, relPath string, cfg Config, add func(rule string, line int, msg string)) {
	checkImports(fset, file, relPath, cfg, add)
	checkFuncsAndSize(fset, file, relPath, cfg, add)
	checkPackageMutableMaps(fset, file, relPath, cfg, add)
	checkStatementsAndCalls(fset, file, relPath, cfg, add)
}

func checkImports(fset *token.FileSet, file *ast.File, relPath string, cfg Config, add func(string, int, string)) {
	if len(cfg.ForbiddenImports) == 0 {
		return
	}
	for _, imp := range file.Imports {
		impPath := strings.Trim(imp.Path.Value, `"`)
		line := fset.Position(imp.Pos()).Line
		for _, rule := range cfg.ForbiddenImports {
			forbid := strings.TrimSpace(rule.ForbidPrefix)
			if forbid == "" {
				continue
			}
			if matchesRuleScope(relPath, rule.FromPrefix) && strings.Contains(impPath, forbid) {
				add("ForbiddenImports", line, "import "+impPath+" is forbidden from "+relPath)
			}
		}
	}
}

func matchesRuleScope(relPath, fromPrefix string) bool {
	trimmed := strings.TrimSpace(fromPrefix)
	if trimmed == "" || trimmed == "." || trimmed == "*" {
		return true
	}
	return matchPathPrefix(relPath, trimmed)
}

func checkFuncsAndSize(fset *token.FileSet, file *ast.File, relPath string, cfg Config, add func(string, int, string)) {
	allowInit := isAllowed(relPath, cfg.AllowInit)
	allowBareTx := isAllowed(relPath, cfg.AllowBareTx)

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line

		if fn.Recv == nil && fn.Name.Name == "init" && !allowInit {
			add("NoImplicitInit", startLine, "func init() is forbidden; use explicit registration")
		}

		if cfg.MaxFuncLines > 0 && fn.Body != nil {
			lines := endLine - startLine + 1
			if lines > cfg.MaxFuncLines {
				add("MaxFuncLines", startLine, "function "+fn.Name.Name+" exceeds max lines")
			}
		}

		if !allowBareTx && fn.Type != nil && fn.Type.Params != nil {
			checkTxParams(fset, fn.Type.Params, add)
		}
	}
}

func checkTxParams(fset *token.FileSet, params *ast.FieldList, add func(string, int, string)) {
	for _, field := range params.List {
		if !isGormDBType(field.Type) {
			continue
		}
		for _, name := range field.Names {
			if isTxParamName(name.Name) {
				add("NoTxParamOrBareTx", fset.Position(name.Pos()).Line, "do not pass *gorm.DB parameter named tx; use xgorm.DB(ctx, db)")
			}
		}
	}
}

func isTxParamName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "tx" || strings.HasPrefix(lower, "tx_") || strings.HasPrefix(name, "tx")
}

func isGormDBType(expr ast.Expr) bool {
	star, ok := expr.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && ident.Name == "gorm" && sel.Sel.Name == "DB"
}

func checkPackageMutableMaps(fset *token.FileSet, file *ast.File, relPath string, cfg Config, add func(string, int, string)) {
	if isAllowed(relPath, cfg.AllowPackageMutMap) {
		return
	}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			line := fset.Position(vs.Pos()).Line
			if isMapOrSyncMapType(vs.Type) {
				add("NoPackageMutableMap", line, "package-level mutable map or sync.Map is forbidden")
				continue
			}
			for _, val := range vs.Values {
				if isMapOrSyncMapExpr(val) {
					add("NoPackageMutableMap", line, "package-level mutable map or sync.Map is forbidden")
					break
				}
			}
		}
	}
}

func isMapOrSyncMapType(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	if _, ok := expr.(*ast.MapType); ok {
		return true
	}
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "sync" && sel.Sel.Name == "Map" {
			return true
		}
	}
	return false
}

func isMapOrSyncMapExpr(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return isMapOrSyncMapType(e.Type)
	case *ast.UnaryExpr:
		return isMapOrSyncMapExpr(e.X)
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "make" && len(e.Args) > 0 {
			return isMapOrSyncMapType(e.Args[0])
		}
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "new" && len(e.Args) > 0 {
			return isMapOrSyncMapType(e.Args[0])
		}
	}
	return false
}

func checkStatementsAndCalls(fset *token.FileSet, file *ast.File, relPath string, cfg Config, add func(string, int, string)) {
	allowBareGo := isAllowed(relPath, cfg.AllowBareGo)
	allowBareTx := isAllowed(relPath, cfg.AllowBareTx)
	allowDBSave := isAllowed(relPath, cfg.AllowDBLocksOrSave)

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.GoStmt:
			if !allowBareGo {
				add("NoBareGo", fset.Position(node.Pos()).Line, "bare go statement is forbidden; use xasync.Runner")
			}
		case *ast.StructType:
			if !allowDBSave {
				checkStructGormTags(fset, node, add)
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			line := fset.Position(sel.Pos()).Line
			if sel.Sel.Name == "FixedZone" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
					add("NoFixedTimezone", line, "time.FixedZone is forbidden")
				}
			}
			if !allowBareTx && sel.Sel.Name == "Transaction" {
				if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "xgorm" {
					add("NoTxParamOrBareTx", line, "direct .Transaction() call is forbidden outside xgorm")
				}
			}
			if !allowDBSave && sel.Sel.Name == "Save" {
				if isLikelyGormReceiver(sel.X) {
					add("NoDBLocksOrSave", line, "GORM .Save() is forbidden; use conditional atomic updates")
				}
			}
		}
		return true
	})
}

func checkStructGormTags(fset *token.FileSet, st *ast.StructType, add func(string, int, string)) {
	if st.Fields == nil {
		return
	}
	for _, field := range st.Fields.List {
		if field.Tag == nil {
			continue
		}
		tagVal, err := strconv.Unquote(field.Tag.Value)
		if err != nil {
			continue
		}
		gormTag := reflect.StructTag(tagVal).Get("gorm")
		if gormTag == "" {
			continue
		}
		for _, part := range strings.Split(gormTag, ";") {
			directive := strings.ToLower(strings.TrimSpace(part))
			if directive == "default" || strings.HasPrefix(directive, "default:") {
				add("NoDBLocksOrSave", fset.Position(field.Tag.Pos()).Line, "gorm default: tag is forbidden")
				break
			}
		}
	}
}

func isLikelyGormReceiver(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		lower := strings.ToLower(e.Name)
		return lower == "db" || lower == "tx" || strings.HasSuffix(lower, "db")
	case *ast.SelectorExpr:
		lower := strings.ToLower(e.Sel.Name)
		return lower == "db" || lower == "tx" || strings.HasSuffix(lower, "db")
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "DB", "WithContext", "Model", "Where", "Table", "Session",
				"Clauses", "Debug", "Unscoped", "Omit", "Select", "Preload", "Joins", "Scopes":
				return true
			}
			return isLikelyGormReceiver(sel.X)
		}
	case *ast.ParenExpr:
		return isLikelyGormReceiver(e.X)
	}
	return false
}
