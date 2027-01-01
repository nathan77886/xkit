package xmcp

import (
	"fmt"
	"strings"
)

func parseIdentParts(tokens []SQLToken, start, end int) ([]string, int, bool) {
	if start >= end || !isIdentToken(tokens[start]) {
		return nil, start, false
	}
	parts := []string{strings.ToLower(tokens[start].Val)}
	i := start + 1
	for i+1 < end && tokens[i].Kind == tokDot && isIdentToken(tokens[i+1]) {
		parts = append(parts, strings.ToLower(tokens[i+1].Val))
		i += 2
	}
	return parts, i, true
}

func findMatchingRParen(tokens []SQLToken, openIdx, end int) (int, bool) {
	depth := 0
	for i := openIdx; i < end; i++ {
		switch tokens[i].Kind {
		case tokLParen:
			depth++
		case tokRParen:
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func startsSubquery(tokens []SQLToken, start, end int) bool {
	if start >= end {
		return false
	}
	if tokens[start].Kind == tokWord {
		switch tokens[start].Upper {
		case "SELECT", "WITH", "VALUES", "TABLE":
			return true
		}
	}
	return false
}

func isFromTerminator(tok SQLToken) bool {
	if tok.Kind == tokRParen {
		return true
	}
	if tok.Kind != tokWord {
		return false
	}
	switch tok.Upper {
	case "WHERE", "GROUP", "ORDER", "LIMIT", "OFFSET", "HAVING",
		"UNION", "INTERSECT", "EXCEPT", "WINDOW", "FETCH", "FOR",
		"QUALIFY", "INTO":
		return true
	default:
		return false
	}
}

func isJoinStart(tokens []SQLToken, i, end int) bool {
	if i >= end || tokens[i].Kind != tokWord {
		return false
	}
	switch tokens[i].Upper {
	case "JOIN", "STRAIGHT_JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "NATURAL":
		return true
	default:
		return false
	}
}

func consumeJoinKeywords(tokens []SQLToken, start, end int) (int, error) {
	i := start
	if i < end && tokens[i].Kind == tokWord && tokens[i].Upper == "NATURAL" {
		i++
	}
	if i < end && tokens[i].Kind == tokWord {
		switch tokens[i].Upper {
		case "INNER", "LEFT", "RIGHT", "FULL", "CROSS":
			i++
		}
	}
	if i < end && tokens[i].Kind == tokWord && tokens[i].Upper == "OUTER" {
		i++
	}
	if i < end && tokens[i].Kind == tokWord && (tokens[i].Upper == "JOIN" || tokens[i].Upper == "STRAIGHT_JOIN") {
		return i + 1, nil
	}
	return 0, fmt.Errorf("%w: incomplete JOIN clause", ErrSQLUnsupportedSyntax)
}

func skipAliasWithColumns(tokens []SQLToken, start, end int) int {
	i := start
	if i >= end {
		return i
	}
	if tokens[i].Kind == tokWord && tokens[i].Upper == "AS" {
		if i+1 < end && isIdentToken(tokens[i+1]) {
			i += 2
		} else {
			return start
		}
	} else if isIdentToken(tokens[i]) && !isAliasStopWord(tokens[i]) {
		i++
	} else {
		return start
	}
	if i < end && tokens[i].Kind == tokLParen {
		if closeIdx, ok := findMatchingRParen(tokens, i, end); ok {
			i = closeIdx + 1
		}
	}
	return i
}

func skipMySQLIndexHint(tokens []SQLToken, start, end int) int {
	i := start + 1 // skip USE|FORCE|IGNORE
	if i >= end || tokens[i].Kind != tokWord || (tokens[i].Upper != "INDEX" && tokens[i].Upper != "KEY") {
		return start
	}
	i++
	if i < end && tokens[i].Kind == tokWord && tokens[i].Upper == "FOR" {
		i++
		if i < end && tokens[i].Kind == tokWord {
			switch tokens[i].Upper {
			case "JOIN":
				i++
			case "ORDER", "GROUP":
				i++
				if i < end && tokens[i].Kind == tokWord && tokens[i].Upper == "BY" {
					i++
				}
			}
		}
	}
	if i < end && tokens[i].Kind == tokLParen {
		if closeIdx, ok := findMatchingRParen(tokens, i, end); ok {
			return closeIdx + 1
		}
	}
	return start
}

func isAliasStopWord(tok SQLToken) bool {
	if tok.Kind != tokWord {
		return false
	}
	if isFromTerminator(tok) {
		return true
	}
	switch tok.Upper {
	case "JOIN", "STRAIGHT_JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "NATURAL",
		"ON", "USING", "TABLESAMPLE", "USE", "FORCE", "IGNORE":
		return true
	default:
		return false
	}
}

func isIdentToken(tok SQLToken) bool {
	return tok.Kind == tokWord || tok.Kind == tokQuotedIdent
}

func makeTableRef(schema, table string) TableRef {
	s := normalizeIdent(schema)
	t := normalizeIdent(table)
	q := t
	if s != "" {
		q = s + "." + t
	}
	return TableRef{Schema: s, Table: t, Qualified: q}
}

func isBuiltinBlockedTable(ref TableRef, effSchema string) bool {
	switch ref.Table {
	case "pg_authid", "pg_shadow", "pg_user_mappings",
		"pg_stat_activity", "pg_settings", "pg_file_settings",
		"pg_hba_file_rules", "pg_ident_file_mappings",
		"pg_roles", "pg_user", "pg_group",
		"pg_largeobject", "pg_largeobject_metadata":
		return true
	}
	effQualified := ref.Table
	if effSchema != "" {
		effQualified = effSchema + "." + ref.Table
	}
	switch ref.Qualified {
	case "mysql.user", "mysql.global_grants":
		return true
	}
	switch effQualified {
	case "mysql.user", "mysql.global_grants":
		return true
	}
	return false
}

func isTableBlocked(ref TableRef, effSchema string, policy SQLPolicy) bool {
	effQualified := ref.Table
	if effSchema != "" {
		effQualified = effSchema + "." + ref.Table
	}
	for _, entry := range policy.BlockedTables {
		ne := normalizeIdent(entry)
		if ne == "" {
			continue
		}
		if strings.Contains(ne, ".") {
			if ref.Qualified == ne || effQualified == ne {
				return true
			}
		} else {
			if ref.Table == ne {
				return true
			}
		}
	}
	return false
}

func isTableInList(ref TableRef, effSchema string, list []string) bool {
	effQualified := ref.Table
	if effSchema != "" {
		effQualified = effSchema + "." + ref.Table
	}
	for _, entry := range list {
		ne := normalizeIdent(entry)
		if ne == "" {
			continue
		}
		if strings.Contains(ne, ".") {
			if ref.Qualified == ne || effQualified == ne {
				return true
			}
		} else {
			if ref.Table == ne {
				return true
			}
		}
	}
	return false
}

func checkBlockedColumnRefs(tokens []SQLToken, tables []string, blocked map[string][]string) error {
	r := NewRedactor(RedactConfig{BlockedColumns: blocked})
	for _, tok := range tokens {
		if tok.Kind != tokWord && tok.Kind != tokQuotedIdent {
			continue
		}
		if r.IsColumnBlocked(tables, tok.Val) {
			return fmt.Errorf("%w: %s", ErrSQLColumnDenied, strings.ToLower(tok.Val))
		}
	}
	return nil
}
