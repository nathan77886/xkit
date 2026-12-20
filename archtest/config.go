package archtest

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// ImportRule forbids files under FromPrefix from importing any package matching ForbidPrefix.
// An empty, ".", or "*" FromPrefix applies repository-wide.
type ImportRule struct {
	FromPrefix   string `json:"from_prefix"`
	ForbidPrefix string `json:"forbid_prefix"`
}

// Config configures the static architectural linter.
type Config struct {
	RootDir             string       `json:"root_dir"`
	MaxFileLines        int          `json:"max_file_lines"`
	MaxFuncLines        int          `json:"max_func_lines"`
	AllowBareGo         []string     `json:"allow_bare_go"`
	AllowInit           []string     `json:"allow_init"`
	AllowBareTx         []string     `json:"allow_bare_tx"`
	AllowDBLocksOrSave  []string     `json:"allow_db_locks_or_save"`
	AllowPackageMutMap  []string     `json:"allow_package_mut_map"`
	ForbiddenImports    []ImportRule `json:"forbidden_imports"`
	ForbiddenTokens     []string     `json:"forbidden_tokens"`
	SkipDirs            []string     `json:"skip_dirs"`
	BaselinePath        string       `json:"baseline_path"`
	ScanNonGoForTokens  bool         `json:"scan_non_go_for_tokens"`
}

// DefaultConfig returns the standard xkit architectural ruleset.
func DefaultConfig(rootDir string) Config {
	if rootDir == "" {
		rootDir = "."
	}
	return Config{
		RootDir:            rootDir,
		MaxFileLines:       500,
		MaxFuncLines:       150,
		AllowBareGo:        []string{"xasync"},
		AllowBareTx:        []string{"plugins/xgorm"},
		AllowDBLocksOrSave: []string{"archtest"},
		SkipDirs:           []string{".git", "vendor", "node_modules", "dist", "build"},
		ScanNonGoForTokens: true,
	}
}

// Violation represents a single rule failure.
type Violation struct {
	Rule    string `json:"rule"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// String formats Violation for human and CI output.
func (v Violation) String() string {
	if v.Line > 0 {
		return fmt.Sprintf("[%s] %s:%d: %s", v.Rule, v.File, v.Line, v.Message)
	}
	return fmt.Sprintf("[%s] %s: %s", v.Rule, v.File, v.Message)
}

// Baseline stores legacy violation counts per rule and file for Ratchet enforcement.
// Existing counts may only stay equal or decrease; any new violation fails immediately.
type Baseline struct {
	Counts map[string]map[string]int `json:"counts"`
}

// LoadBaseline loads a JSON ratchet baseline from path.
func LoadBaseline(path string) (*Baseline, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	if b.Counts == nil {
		b.Counts = make(map[string]map[string]int)
	}
	return &b, nil
}

// BuildBaseline summarizes violations into a Ratchet Baseline.
func BuildBaseline(violations []Violation) *Baseline {
	b := &Baseline{Counts: make(map[string]map[string]int)}
	for _, v := range violations {
		if b.Counts[v.Rule] == nil {
			b.Counts[v.Rule] = make(map[string]int)
		}
		b.Counts[v.Rule][v.File]++
	}
	return b
}

// WriteBaseline writes a Baseline as indented JSON.
func WriteBaseline(path string, b *Baseline) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// FilterWithBaseline returns only violations that exceed the recorded baseline counts.
func FilterWithBaseline(violations []Violation, b *Baseline) []Violation {
	if b == nil {
		return violations
	}
	grouped := make(map[string]map[string][]Violation)
	for _, v := range violations {
		if grouped[v.Rule] == nil {
			grouped[v.Rule] = make(map[string][]Violation)
		}
		grouped[v.Rule][v.File] = append(grouped[v.Rule][v.File], v)
	}

	var excess []Violation
	for rule, byFile := range grouped {
		for file, list := range byFile {
			allowed := 0
			if b.Counts != nil && b.Counts[rule] != nil {
				allowed = b.Counts[rule][file]
			}
			if len(list) > allowed {
				excess = append(excess, list[allowed:]...)
			}
		}
	}
	sort.Slice(excess, func(i, j int) bool {
		if excess[i].Rule != excess[j].Rule {
			return excess[i].Rule < excess[j].Rule
		}
		if excess[i].File != excess[j].File {
			return excess[i].File < excess[j].File
		}
		return excess[i].Line < excess[j].Line
	})
	return excess
}
