package archtest

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Run executes all configured static architectural rules and returns all violations
// (filtered against BaselinePath if configured).
func Run(cfg Config) ([]Violation, error) {
	if cfg.RootDir == "" {
		cfg.RootDir = "."
	}
	absRoot, err := filepath.Abs(cfg.RootDir)
	if err != nil {
		return nil, fmt.Errorf("archtest: abs root: %w", err)
	}

	skipSet := make(map[string]struct{}, len(cfg.SkipDirs))
	for _, d := range cfg.SkipDirs {
		skipSet[d] = struct{}{}
	}

	lowerTokens := make([]string, 0, len(cfg.ForbiddenTokens))
	for _, tok := range cfg.ForbiddenTokens {
		t := strings.ToLower(strings.TrimSpace(tok))
		if t != "" {
			lowerTokens = append(lowerTokens, t)
		}
	}

	// Keep sibling declarations together without retaining the entire tree's AST.
	var dirs []string
	paths := make(map[string][]string)
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if _, skip := skipSet[d.Name()]; skip {
				return filepath.SkipDir
			}
			return nil
		}

		dir := filepath.Dir(path)
		if _, ok := paths[dir]; !ok {
			dirs = append(dirs, dir)
		}
		paths[dir] = append(paths[dir], path)
		return nil
	})
	if err != nil {
		return nil, err
	}

	var violations []Violation
	for _, dir := range dirs {
		found, err := checkDir(absRoot, paths[dir], lowerTokens, cfg)
		if err != nil {
			return nil, err
		}
		violations = append(violations, found...)
	}
	if cfg.BaselinePath != "" {
		b, err := LoadBaseline(cfg.BaselinePath)
		if err != nil {
			return nil, fmt.Errorf("archtest: load baseline %q: %w", cfg.BaselinePath, err)
		}
		violations = FilterWithBaseline(violations, b)
	}
	return violations, nil
}

func checkDir(absRoot string, paths, lowerTokens []string, cfg Config) ([]Violation, error) {
	var violations []Violation
	addFor := func(rel string) func(string, int, string) {
		return func(rule string, line int, msg string) {
			violations = append(violations, Violation{Rule: rule, File: rel, Line: line, Message: msg})
		}
	}
	fset := token.NewFileSet()
	type sourceFile struct {
		file *ast.File
		pkg  *savePackage
	}
	var files []sourceFile
	packages := make(map[string]*savePackage)
	for _, path := range paths {
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)

		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}

		isGo := strings.HasSuffix(rel, ".go")
		isTest := strings.HasSuffix(rel, "_test.go")
		add := addFor(rel)

		if len(lowerTokens) > 0 && (isGo || (cfg.ScanNonGoForTokens && isTextFile(rel, raw))) {
			scanForbiddenTokens(rel, raw, lowerTokens, func(line int, msg string) {
				add("ForbiddenTokens", line, msg)
			})
		}

		if !isGo || isTest {
			continue
		}

		if cfg.MaxFileLines > 0 {
			lineCount := countLines(raw)
			if lineCount > cfg.MaxFileLines {
				add("MaxFileLines", lineCount, fmt.Sprintf("file has %d lines (max %d)", lineCount, cfg.MaxFileLines))
			}
		}

		if !isAllowed(rel, cfg.AllowDBLocksOrSave) {
			scanDBPatterns(raw, func(line int, msg string) {
				add("NoDBLocksOrSave", line, msg)
			})
		}

		astFile, err := parser.ParseFile(fset, rel, raw, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("archtest: parse %s: %w", rel, err)
		}
		// Keep scanning excluded files, but isolate their declarations so
		// mutually exclusive implementations cannot shadow the active one.
		ctx := build.Default
		ctx.OpenFile = func(string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(raw)), nil
		}
		active, err := ctx.MatchFile(filepath.Dir(path), filepath.Base(path))
		if err != nil {
			return nil, fmt.Errorf("archtest: build constraints %s: %w", rel, err)
		}
		name := astFile.Name.Name
		if !active {
			name = rel
		}
		if packages[name] == nil {
			packages[name] = &savePackage{}
		}
		pkg := packages[name]
		pkg.files = append(pkg.files, astFile)
		files = append(files, sourceFile{astFile, pkg})
	}
	for _, src := range files {
		rel := fset.PositionFor(src.file.Pos(), false).Filename
		checkASTFile(fset, src.file, rel, cfg, src.pkg, addFor(rel))
	}
	return violations, nil
}

func scanDBPatterns(raw []byte, add func(line int, msg string)) {
	patterns := []struct {
		needle string
		label  string
	}{
		{needle: "for " + "update", label: "FOR UPDATE row lock is forbidden"},
		{needle: "skip " + "locked", label: "SKIP LOCKED is forbidden"},
		{needle: "pg_advisory" + "_lock", label: "pg_advisory_lock is forbidden"},
		{needle: "foreign " + "key", label: "physical FOREIGN KEY is forbidden"},
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	lineNum := 0
	for sc.Scan() {
		lineNum++
		lower := strings.ToLower(sc.Text())
		trimmed := strings.TrimSpace(lower)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		for _, p := range patterns {
			if strings.Contains(lower, p.needle) {
				add(lineNum, p.label)
			}
		}
	}
}

func scanForbiddenTokens(rel string, raw []byte, lowerTokens []string, add func(line int, msg string)) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 1024*1024)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		lower := strings.ToLower(sc.Text())
		for _, tok := range lowerTokens {
			if strings.Contains(lower, tok) {
				add(lineNum, "forbidden token detected in "+rel)
			}
		}
	}
}

func countLines(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	n := bytes.Count(raw, []byte{'\n'})
	if raw[len(raw)-1] != '\n' {
		n++
	}
	return n
}

func isAllowed(relPath string, prefixes []string) bool {
	for _, p := range prefixes {
		if matchPathPrefix(relPath, p) {
			return true
		}
	}
	return false
}

func matchPathPrefix(relPath, prefix string) bool {
	p := strings.Trim(filepath.ToSlash(prefix), "/")
	if p == "" {
		return false
	}
	return relPath == p || strings.HasPrefix(relPath, p+"/")
}

func isTextFile(rel string, raw []byte) bool {
	if bytes.IndexByte(raw, 0) >= 0 {
		return false
	}
	ext := strings.ToLower(filepath.Ext(rel))
	switch ext {
	case ".go", ".mod", ".sum", ".md", ".yaml", ".yml", ".json", ".sh", ".txt", ".sql", ".toml", "":
		return true
	default:
		return false
	}
}
