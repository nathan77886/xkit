package archtest

import (
	"os"
	"path/filepath"
	"testing"
)

func runArchOnFile(t *testing.T, relPath, src string, cfgMut func(*Config)) []Violation {
	t.Helper()
	dir := t.TempDir()
	fullPath := filepath.Join(dir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", fullPath, err)
	}
	if err := os.WriteFile(fullPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write %s: %v", fullPath, err)
	}
	cfg := DefaultConfig(dir)
	cfg.AllowBareGo = nil
	cfg.AllowBareTx = nil
	cfg.AllowDBLocksOrSave = nil
	if cfgMut != nil {
		cfgMut(&cfg)
	}
	violations, err := Run(cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return violations
}

func countRule(violations []Violation, rule string) int {
	n := 0
	for _, v := range violations {
		if v.Rule == rule {
			n++
		}
	}
	return n
}

func TestGormDefaultTagASTCheck(t *testing.T) {
	tests := []struct {
		name     string
		fieldTag string
		wantHits int
	}{
		{
			name:     "embedded default after semicolon",
			fieldTag: "`gorm:\"column:status;not null;default:1\"`",
			wantHits: 1,
		},
		{
			name:     "leading default directive",
			fieldTag: "`gorm:\"default:true\"`",
			wantHits: 1,
		},
		{
			name:     "uppercase DEFAULT directive",
			fieldTag: "`gorm:\"DEFAULT:0\"`",
			wantHits: 1,
		},
		{
			name:     "spaced default directive before colon",
			fieldTag: "`gorm:\"column:status;default :1\"`",
			wantHits: 1,
		},
		{
			name:     "bare default directive without value",
			fieldTag: "`gorm:\"column:flag;default\"`",
			wantHits: 1,
		},
		{
			name:     "column name containing default prefix is allowed",
			fieldTag: "`gorm:\"column:default_locale;not null\"`",
			wantHits: 0,
		},
		{
			name:     "other struct tag with default is allowed",
			fieldTag: "`json:\"default\" gorm:\"column:locale\"`",
			wantHits: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := "package model\n\ntype Record struct {\n\tField string " + tc.fieldTag + "\n}\n"
			violations := runArchOnFile(t, "model/record.go", src, nil)
			got := countRule(violations, "NoDBLocksOrSave")
			if got != tc.wantHits {
				t.Fatalf("got %d NoDBLocksOrSave violations, want %d; all=%v", got, tc.wantHits, violations)
			}
		})
	}
}

func TestForbiddenImportsScope(t *testing.T) {
	src := `package app

import (
	"fmt"
	_ "example.com/testonly"
)

func use() { _ = fmt.Sprint(1) }
`
	tests := []struct {
		name     string
		relPath  string
		rule     ImportRule
		wantHits int
	}{
		{
			name:     "empty from prefix applies repo-wide",
			relPath:  "internal/service/svc.go",
			rule:     ImportRule{FromPrefix: "", ForbidPrefix: "example.com/testonly"},
			wantHits: 1,
		},
		{
			name:     "star from prefix applies repo-wide",
			relPath:  "internal/service/svc.go",
			rule:     ImportRule{FromPrefix: "*", ForbidPrefix: "example.com/testonly"},
			wantHits: 1,
		},
		{
			name:     "dot from prefix applies repo-wide",
			relPath:  "internal/service/svc.go",
			rule:     ImportRule{FromPrefix: ".", ForbidPrefix: "example.com/testonly"},
			wantHits: 1,
		},
		{
			name:     "scoped cmd prefix matches cmd file",
			relPath:  "cmd/app/main.go",
			rule:     ImportRule{FromPrefix: "cmd", ForbidPrefix: "example.com/testonly"},
			wantHits: 1,
		},
		{
			name:     "scoped cmd prefix does not match internal file",
			relPath:  "internal/service/svc.go",
			rule:     ImportRule{FromPrefix: "cmd", ForbidPrefix: "example.com/testonly"},
			wantHits: 0,
		},
		{
			name:     "empty forbid prefix is skipped",
			relPath:  "internal/service/svc.go",
			rule:     ImportRule{FromPrefix: "", ForbidPrefix: "   "},
			wantHits: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			violations := runArchOnFile(t, tc.relPath, src, func(cfg *Config) {
				cfg.ForbiddenImports = []ImportRule{tc.rule}
			})
			got := countRule(violations, "ForbiddenImports")
			if got != tc.wantHits {
				t.Fatalf("got %d ForbiddenImports violations, want %d; all=%v", got, tc.wantHits, violations)
			}
		})
	}

	if isAllowed("internal/service/svc.go", []string{""}) {
		t.Fatal("expected isAllowed with empty prefix to return false")
	}
}

func TestGormSaveReceiverDetection(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantHits int
	}{
		{
			name:     "struct field uppercase DB.Save",
			body:     "s.DB.Save(&m)",
			wantHits: 1,
		},
		{
			name:     "struct field lowercase db with WithContext.Save",
			body:     "r.db.WithContext(ctx).Save(&m)",
			wantHits: 1,
		},
		{
			name:     "struct field DB with Clauses.Save",
			body:     "s.DB.Clauses(opt).Save(&m)",
			wantHits: 1,
		},
		{
			name:     "struct field DB with Debug and Unscoped.Save",
			body:     "s.DB.Debug().Unscoped().Save(&m)",
			wantHits: 1,
		},
		{
			name:     "xgorm.DB helper .Save",
			body:     "xgorm.DB(ctx, s.db).Save(&m)",
			wantHits: 1,
		},
		{
			name:     "chained arbitrary helper rooted at s.DB",
			body:     "s.DB.CustomScope().Save(&m)",
			wantHits: 1,
		},
		{
			name:     "unrelated cfg.Save is allowed",
			body:     "cfg.Save()",
			wantHits: 0,
		},
		{
			name:     "unrelated non-db struct field Save is allowed",
			body:     "s.config.Save()",
			wantHits: 0,
		},
		{
			name:     "non-db fluent WithContext.Save is allowed",
			body:     "cfg.WithContext(ctx).Save()",
			wantHits: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := "package repo\n\nfunc run() {\n\t" + tc.body + "\n}\n"
			violations := runArchOnFile(t, "repo/store.go", src, nil)
			got := countRule(violations, "NoDBLocksOrSave")
			if got != tc.wantHits {
				t.Fatalf("got %d NoDBLocksOrSave violations, want %d; all=%v", got, tc.wantHits, violations)
			}
		})
	}
}

func TestTxParamDetection(t *testing.T) {
	tests := []struct {
		name     string
		sig      string
		wantHits int
	}{
		{
			name:     "exact tx parameter",
			sig:      "func foo(ctx context.Context, tx *gorm.DB) {}",
			wantHits: 1,
		},
		{
			name:     "txDB prefix parameter",
			sig:      "func bar(txDB *gorm.DB) {}",
			wantHits: 1,
		},
		{
			name:     "tx_conn underscore prefix parameter",
			sig:      "func qux(tx_conn *gorm.DB) {}",
			wantHits: 1,
		},
		{
			name:     "mixed-case TxDB prefix parameter",
			sig:      "func mixed(TxDB *gorm.DB) {}",
			wantHits: 1,
		},
		{
			name:     "function literal with tx parameter",
			sig:      "var cb = func(tx *gorm.DB) {}",
			wantHits: 1,
		},
		{
			name:     "normal db parameter is allowed",
			sig:      "func ok(ctx context.Context, db *gorm.DB) {}",
			wantHits: 0,
		},
		{
			name:     "tx parameter of non-gorm type is allowed",
			sig:      "func other(tx string) {}",
			wantHits: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := "package svc\n\n" + tc.sig + "\n"
			violations := runArchOnFile(t, "svc/service.go", src, nil)
			got := countRule(violations, "NoTxParamOrBareTx")
			if got != tc.wantHits {
				t.Fatalf("got %d NoTxParamOrBareTx violations, want %d; all=%v", got, tc.wantHits, violations)
			}
		})
	}
}
