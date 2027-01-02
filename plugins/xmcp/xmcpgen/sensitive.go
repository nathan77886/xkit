package xmcpgen

import (
	"slices"
	"strings"

	"github.com/nathan77886/xkit/plugins/xmcp"
)

func builtinSensitivePatterns() []string {
	return []string{
		"*secret*",
		"*password*",
		"*passwd*",
		"pwd_hash",
		"*cipher*",
		"*ciphertext*",
		"*private_key*",
		"*signing_key*",
		"*mnemonic*",
		"*seed_phrase*",
		"*totp*",
		"*recovery_code*",
		"*credential*",
		"*api_key*",
		"*salt*",
		"*key_ref*",
		"*initialization_key*",
		"token",
		"*_token",
		"token_*",
		"*session_string*",
		"*session_hash*",
		"*lease_owner*",
		"*callback*body*",
		"*raw_body*",
		"*tx_hex*",
		"*state_init_hex*",
		"*evidence*",
	}
}

func checkSensitiveColumns(tables []parsedTable, extraPatterns []string) error {
	patterns := builtinSensitivePatterns()
	for _, p := range extraPatterns {
		if np := normalizeKey(p); np != "" {
			patterns = append(patterns, np)
		}
	}

	var violations []SensitiveViolation
	for _, tbl := range tables {
		if tbl.access != xmcp.TableAccessAllow {
			continue
		}
		for _, col := range tbl.columns {
			if col.explicitAccess || col.meta.Access == xmcp.ColumnAccessDeny || col.meta.Access == xmcp.ColumnAccessRedact {
				continue
			}
			colKey := normalizeKey(col.meta.Name)
			fieldKey := toSnakeCase(col.fieldName)
			if pat, hit := matchSensitivePattern(colKey, fieldKey, patterns); hit {
				violations = append(violations, SensitiveViolation{
					Table:      tbl.name,
					Column:     col.meta.Name,
					StructName: tbl.structName,
					FieldName:  col.fieldName,
					Pattern:    pat,
				})
			}
		}
	}
	if len(violations) == 0 {
		return nil
	}
	slices.SortFunc(violations, func(a, b SensitiveViolation) int {
		if c := strings.Compare(a.Table, b.Table); c != 0 {
			return c
		}
		return strings.Compare(a.Column, b.Column)
	})
	return &SensitiveCheckError{Violations: violations}
}

func matchSensitivePattern(colKey, fieldKey string, patterns []string) (string, bool) {
	for _, pat := range patterns {
		if wildcardMatch(pat, colKey) || (fieldKey != "" && fieldKey != colKey && wildcardMatch(pat, fieldKey)) {
			return pat, true
		}
	}
	return "", false
}

// wildcardMatch matches s against a lowercase glob pattern supporting '*' wildcards.
func wildcardMatch(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}

	pos := 0
	if first := parts[0]; first != "" {
		if !strings.HasPrefix(s, first) {
			return false
		}
		pos = len(first)
	}

	last := parts[len(parts)-1]
	end := len(s)
	if last != "" {
		if !strings.HasSuffix(s[pos:], last) {
			return false
		}
		end = len(s) - len(last)
	}

	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := strings.Index(s[pos:end], mid)
		if idx < 0 {
			return false
		}
		pos += idx + len(mid)
	}
	return true
}
