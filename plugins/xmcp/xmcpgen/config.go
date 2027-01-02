package xmcpgen

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/nathan77886/xkit/plugins/xmcp"
)

// ErrCatalogDrift is returned by Verify when the generated file on disk does
// not match the current model AST and policy configuration.
var ErrCatalogDrift = errors.New("xmcpgen: generated catalog is out of date")

// Config configures AST model scanning, policy merging, sensitive-column
// enforcement, and deterministic Go code generation.
type Config struct {
	ModelDirs              []string
	Recursive              bool
	OutFile                string
	PackageName            string
	VarName                string
	DefaultSchema          string
	StrictAllowlist        bool
	StrictSensitiveCheck   *bool
	PolicyFile             string
	DenyTables             []string
	AllowTables            []string
	ColumnPolicies         map[string]xmcp.ColumnAccess
	ColumnEnums            map[string]string
	TableDescriptions      map[string]string
	ExtraSensitivePatterns []string
}

// PolicyFileConfig is the JSON sidecar schema for externalizing table/column
// policies (especially useful for generated *.gen.go model files).
type PolicyFileConfig struct {
	DefaultSchema          string                       `json:"default_schema,omitempty"`
	StrictAllowlist        *bool                        `json:"strict_allowlist,omitempty"`
	DenyTables             []string                     `json:"deny_tables,omitempty"`
	AllowTables            []string                     `json:"allow_tables,omitempty"`
	ColumnPolicies         map[string]xmcp.ColumnAccess `json:"column_policies,omitempty"`
	ColumnEnums            map[string]string            `json:"column_enums,omitempty"`
	TableDescriptions      map[string]string            `json:"table_descriptions,omitempty"`
	ExtraSensitivePatterns []string                     `json:"extra_sensitive_patterns,omitempty"`
}

// SensitiveViolation identifies a sensitive-looking column that has not been
// explicitly labeled as deny, redact, or allow.
type SensitiveViolation struct {
	Table      string
	Column     string
	StructName string
	FieldName  string
	Pattern    string
}

// SensitiveCheckError is returned when StrictSensitiveCheck detects one or more
// unlabeled sensitive columns in allowed tables.
type SensitiveCheckError struct {
	Violations []SensitiveViolation
}

// Error formats all sensitive column violations in a deterministic multi-line message.
func (e *SensitiveCheckError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "xmcpgen: %d unlabeled sensitive column(s) found (label with xmcp:\"deny|redact|allow\" or policy config):", len(e.Violations))
	for _, v := range e.Violations {
		fmt.Fprintf(&b, "\n  - %s.%s (%s.%s) matched pattern %q", v.Table, v.Column, v.StructName, v.FieldName, v.Pattern)
	}
	return b.String()
}

// LoadPolicyFile reads and parses a sidecar JSON policy file.
func LoadPolicyFile(path string) (PolicyFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return PolicyFileConfig{}, fmt.Errorf("xmcpgen: read policy file %q: %w", path, err)
	}
	var pc PolicyFileConfig
	if err := json.Unmarshal(raw, &pc); err != nil {
		return PolicyFileConfig{}, fmt.Errorf("xmcpgen: parse policy file %q: %w", path, err)
	}
	return pc, nil
}

func (c Config) strictSensitiveEnabled() bool {
	if c.StrictSensitiveCheck == nil {
		return true
	}
	return *c.StrictSensitiveCheck
}

func resolveConfig(cfg Config) (Config, error) {
	out := cfg
	if strings.TrimSpace(out.VarName) == "" {
		out.VarName = "Catalog"
	}
	out.ColumnPolicies = copyAccessMap(cfg.ColumnPolicies)
	out.ColumnEnums = copyStringMap(cfg.ColumnEnums)
	out.TableDescriptions = copyStringMap(cfg.TableDescriptions)
	out.DenyTables = append([]string(nil), cfg.DenyTables...)
	out.AllowTables = append([]string(nil), cfg.AllowTables...)
	out.ExtraSensitivePatterns = append([]string(nil), cfg.ExtraSensitivePatterns...)

	if strings.TrimSpace(cfg.PolicyFile) == "" {
		return out, nil
	}
	pf, err := LoadPolicyFile(cfg.PolicyFile)
	if err != nil {
		return Config{}, err
	}
	if out.DefaultSchema == "" && pf.DefaultSchema != "" {
		out.DefaultSchema = pf.DefaultSchema
	}
	if !out.StrictAllowlist && pf.StrictAllowlist != nil {
		out.StrictAllowlist = *pf.StrictAllowlist
	}
	out.DenyTables = append(out.DenyTables, pf.DenyTables...)
	out.AllowTables = append(out.AllowTables, pf.AllowTables...)
	out.ExtraSensitivePatterns = append(out.ExtraSensitivePatterns, pf.ExtraSensitivePatterns...)

	for k, v := range pf.ColumnPolicies {
		out.ColumnPolicies[normalizeKey(k)] = mergeColumnAccess(out.ColumnPolicies[normalizeKey(k)], v)
	}
	for k, v := range pf.ColumnEnums {
		nk := normalizeKey(k)
		if out.ColumnEnums[nk] == "" {
			out.ColumnEnums[nk] = v
		}
	}
	for k, v := range pf.TableDescriptions {
		nk := normalizeKey(k)
		if out.TableDescriptions[nk] == "" {
			out.TableDescriptions[nk] = v
		}
	}
	return out, nil
}

func copyAccessMap(src map[string]xmcp.ColumnAccess) map[string]xmcp.ColumnAccess {
	dst := make(map[string]xmcp.ColumnAccess, len(src))
	for k, v := range src {
		dst[normalizeKey(k)] = v
	}
	return dst
}

func copyStringMap(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[normalizeKey(k)] = v
	}
	return dst
}

func normalizeKey(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func accessRank(a xmcp.ColumnAccess) int {
	switch a {
	case xmcp.ColumnAccessDeny:
		return 3
	case xmcp.ColumnAccessRedact:
		return 2
	case xmcp.ColumnAccessAllow:
		return 1
	case "":
		return 0
	default:
		// Unknown access value fails closed as deny.
		return 3
	}
}

func mergeColumnAccess(a, b xmcp.ColumnAccess) xmcp.ColumnAccess {
	if accessRank(b) > accessRank(a) {
		return b
	}
	if a != "" {
		return a
	}
	return b
}
