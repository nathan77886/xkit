package archtest

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

// Only bind names in packages that call Save. Partial type information lets us
// follow shadowing and select the right field across files without loading imports.
type savePackage struct {
	files    []*ast.File
	info     *types.Info
	declared map[types.Object]ast.Expr
}

func (pkg *savePackage) bind(fset *token.FileSet) {
	pkg.info = &types.Info{
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
		Types: make(map[ast.Expr]types.TypeAndValue),
	}
	// A source tree may contain snippets with unresolved dependencies. We
	// only need local bindings, so keep collecting them after type errors.
	cfg := types.Config{Error: func(error) {}}
	cfg.Check(pkg.files[0].Name.Name, fset, pkg.files, pkg.info)
	pkg.declared = make(map[types.Object]ast.Expr)
	for _, file := range pkg.files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.Field:
				pkg.record(node.Names, node.Type)
			case *ast.ValueSpec:
				pkg.record(node.Names, node.Type)
			case *ast.TypeSpec:
				if node.Assign.IsValid() {
					pkg.record([]*ast.Ident{node.Name}, node.Type)
				}
			}
			return true
		})
	}
}

func (pkg *savePackage) record(names []*ast.Ident, typ ast.Expr) {
	if typ == nil {
		return
	}
	for _, name := range names {
		if obj := pkg.info.Defs[name]; obj != nil {
			pkg.declared[obj] = typ
		}
	}
}

func (pkg *savePackage) isGormReceiver(fset *token.FileSet, expr ast.Expr) bool {
	if pkg.info == nil {
		pkg.bind(fset)
	}
	for {
		switch e := ast.Unparen(expr).(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.CallExpr:
			if isLocalType(pkg.info.TypeOf(e)) {
				return false
			}
			sel, ok := ast.Unparen(e.Fun).(*ast.SelectorExpr)
			if !ok {
				return false
			}
			if sel.Sel.Name == "DB" {
				return true
			}
			expr = sel.X
		case *ast.Ident:
			return pkg.isHandle(e)
		case *ast.SelectorExpr:
			return pkg.isHandle(e.Sel)
		default:
			return false
		}
	}
}

// Only locally defined types resolve without an importer. A pointer to an
// unresolved type still needs the declaration or the fallback check.
func isLocalType(t types.Type) bool {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	_, ok := t.(*types.Named)
	return ok
}

func (pkg *savePackage) isHandle(id *ast.Ident) bool {
	obj := pkg.info.Uses[id]
	typ := pkg.declared[obj]
	if typ == nil {
		if obj != nil && isLocalType(obj.Type()) {
			return false
		}
		// Preserve the naming convention for incomplete source.
		lower := strings.ToLower(id.Name)
		return lower == "tx" || strings.HasSuffix(lower, "db")
	}
	// Bound the walk even for invalid, cyclic aliases.
	for aliases := 0; aliases <= len(pkg.declared); {
		switch t := ast.Unparen(typ).(type) {
		case *ast.StarExpr:
			typ = t.X
		case *ast.Ident:
			aliases++
			typ = pkg.declared[pkg.info.Uses[t]]
			if typ == nil {
				return false
			}
		case *ast.SelectorExpr:
			qualifier, ok := t.X.(*ast.Ident)
			if !ok || t.Sel.Name != "DB" {
				return false
			}
			name, ok := pkg.info.Uses[qualifier].(*types.PkgName)
			if !ok {
				return qualifier.Name == "gorm"
			}
			path := name.Imported().Path()
			return path == "gorm.io/gorm" || path == "github.com/jinzhu/gorm"
		default:
			return false
		}
	}
	return false
}
