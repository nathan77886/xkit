package archtest

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

// Bind local names lazily for packages with Save calls. No dependency loading,
// module downloads or successful build are required to inspect source trees.
type savePackage struct {
	files    []*ast.File
	info     *types.Info
	explicit map[types.Object]bool
}

func isGormPath(path string) bool {
	return path == "gorm.io/gorm" || path == "github.com/jinzhu/gorm"
}

// Model just DB and its Save method. go/types handles aliases, shadowing and
// method promotion. Fluent methods remain opaque and are traced back by syntax.
type saveImports map[string]*types.Package

func (imports saveImports) Import(path string) (*types.Package, error) {
	if !isGormPath(path) {
		return nil, fmt.Errorf("external package %q not loaded", path)
	}
	if pkg := imports[path]; pkg != nil {
		return pkg, nil
	}

	pkg := types.NewPackage(path, "gorm")
	obj := types.NewTypeName(token.NoPos, pkg, "DB", nil)
	db := types.NewNamed(obj, types.NewStruct(nil, nil), nil)
	pkg.Scope().Insert(obj)
	handle := types.NewPointer(db)
	recv := types.NewVar(token.NoPos, pkg, "db", handle)
	arg := types.NewVar(token.NoPos, pkg, "value", types.Universe.Lookup("any").Type())
	ret := types.NewVar(token.NoPos, pkg, "", handle)
	sig := types.NewSignatureType(recv, nil, nil, types.NewTuple(arg), types.NewTuple(ret), false)
	db.AddMethod(types.NewFunc(token.NoPos, pkg, "Save", sig))
	pkg.MarkComplete()
	imports[path] = pkg
	return pkg, nil
}

func (pkg *savePackage) bind(fset *token.FileSet) {
	pkg.info = &types.Info{
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
		Types: make(map[ast.Expr]types.TypeAndValue),
	}
	// Missing imports and unrelated type errors must not stop name resolution.
	cfg := types.Config{Importer: make(saveImports), Error: func(error) {}}
	cfg.Check(pkg.files[0].Name.Name, fset, pkg.files, pkg.info)

	// A declared external field (for example *sql.DB) can have invalid type
	// information. Do not classify it as GORM based only on its name.
	pkg.explicit = make(map[types.Object]bool)
	for _, file := range pkg.files {
		ast.Inspect(file, func(n ast.Node) bool {
			var names []*ast.Ident
			switch node := n.(type) {
			case *ast.Field:
				names = node.Names
			case *ast.ValueSpec:
				if node.Type != nil {
					names = node.Names
				}
			}
			for _, id := range names {
				if obj := pkg.info.Defs[id]; obj != nil {
					pkg.explicit[obj] = true
				}
			}
			return true
		})
	}
}

func (pkg *savePackage) isGormReceiver(fset *token.FileSet, expr ast.Expr) bool {
	if pkg.info == nil {
		pkg.bind(fset)
	}
	for {
		expr = ast.Unparen(expr)
		if t := pkg.info.TypeOf(expr); t != nil && t != types.Typ[types.Invalid] {
			method, _, _ := types.LookupFieldOrMethod(t, true, nil, "Save")
			if method != nil {
				return method.Pkg() != nil && isGormPath(method.Pkg().Path())
			}
			if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
				t = ptr.Elem()
			}
			if _, known := types.Unalias(t).(*types.Named); known {
				return false
			}
		}
		switch e := expr.(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.CallExpr:
			sel, ok := ast.Unparen(e.Fun).(*ast.SelectorExpr)
			if !ok {
				return false
			}
			if sel.Sel.Name == "DB" {
				return true
			}
			expr = sel.X
		case *ast.Ident:
			return pkg.unresolvedDB(e)
		case *ast.SelectorExpr:
			return pkg.unresolvedDB(e.Sel)
		default:
			return false
		}
	}
}

func (pkg *savePackage) unresolvedDB(id *ast.Ident) bool {
	if pkg.explicit[pkg.info.Uses[id]] {
		return false
	}
	lower := strings.ToLower(id.Name)
	return lower == "tx" || strings.HasSuffix(lower, "db")
}
