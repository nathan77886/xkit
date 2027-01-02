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

func parseAliasWithColumns(tokens []SQLToken, start, end int) (string, int, int) {
	i := start
	if i >= end {
		return "", -1, i
	}
	alias := ""
	aliasIdx := -1
	if tokens[i].Kind == tokWord && tokens[i].Upper == "AS" {
		if i+1 < end && isIdentToken(tokens[i+1]) {
			alias = strings.ToLower(tokens[i+1].Val)
			aliasIdx = i + 1
			i += 2
		} else {
			return "", -1, start
		}
	} else if isIdentToken(tokens[i]) && !isAliasStopWord(tokens[i]) {
		alias = strings.ToLower(tokens[i].Val)
		aliasIdx = i
		i++
	} else {
		return "", -1, start
	}
	if i < end && tokens[i].Kind == tokLParen {
		if closeIdx, ok := findMatchingRParen(tokens, i, end); ok {
			i = closeIdx + 1
		}
	}
	return alias, aliasIdx, i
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

func checkCompositeRowRefs(tokens []SQLToken, parsed parsedQueryMeta, restricted map[string][]string) error {
	protectedNames := collectProtectedRowAliases(parsed, restricted)
	if len(protectedNames) == 0 {
		return nil
	}
	for i, tok := range tokens {
		if _, isDecl := parsed.declTokens[i]; isDecl {
			continue
		}
		if tok.Kind != tokWord && tok.Kind != tokQuotedIdent {
			continue
		}
		if i > 0 && tokens[i-1].Kind == tokDot {
			continue
		}
		if i > 0 && tokens[i-1].Kind == tokWord && tokens[i-1].Upper == "AS" {
			continue
		}
		if i+1 < len(tokens) && tokens[i+1].Kind == tokLParen {
			continue
		}
		name := strings.ToLower(tok.Val)
		if _, ok := protectedNames[name]; !ok {
			continue
		}
		// Qualified column access like t.id is allowed (blocked column names
		// are checked separately); bare row references like t, (t)::text,
		// CAST(t AS text), or format('%s', t) are rejected.
		if i+1 < len(tokens) && tokens[i+1].Kind == tokDot {
			continue
		}
		return fmt.Errorf("%w: composite row reference %q is forbidden on protected table", ErrSQLColumnDenied, name)
	}
	return nil
}

func collectProtectedRowAliases(parsed parsedQueryMeta, restricted map[string][]string) map[string]struct{} {
	if len(restricted) == 0 {
		return nil
	}
	protected := make(map[string]struct{})
	hasAnyProtected := false
	for _, b := range parsed.bindings {
		if !tableHasRestrictedColumns(b.ref, restricted) {
			continue
		}
		hasAnyProtected = true
		if b.alias != "" {
			protected[b.alias] = struct{}{}
		} else if b.ref.Table != "" {
			protected[b.ref.Table] = struct{}{}
		}
	}
	if hasAnyProtected {
		for _, cte := range parsed.cteNames {
			protected[cte] = struct{}{}
		}
		for _, alias := range parsed.derivedAliases {
			protected[alias] = struct{}{}
		}
	}
	return protected
}

func tableHasRestrictedColumns(ref TableRef, restricted map[string][]string) bool {
	if cols := restricted["*"]; len(cols) > 0 {
		return true
	}
	for tbl, cols := range restricted {
		if len(cols) == 0 {
			continue
		}
		nt := normalizeIdent(tbl)
		if nt == ref.Table || nt == ref.Qualified {
			return true
		}
	}
	return false
}

func (p *sqlTableParser) consumeTableSample(start, end int) (int, error) {
	i := start + 1 // skip TABLESAMPLE
	if i < end && isIdentToken(p.tokens[i]) {
		i++
	}
	if i < end && p.tokens[i].Kind == tokLParen {
		closeIdx, ok := findMatchingRParen(p.tokens, i, end)
		if !ok {
			return 0, ErrSQLUnsupportedSyntax
		}
		if err := p.scanExprSubqueries(i+1, closeIdx); err != nil {
			return 0, err
		}
		i = closeIdx + 1
	}
	if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "REPEATABLE" {
		i++
		if i < end && p.tokens[i].Kind == tokLParen {
			closeIdx, ok := findMatchingRParen(p.tokens, i, end)
			if !ok {
				return 0, ErrSQLUnsupportedSyntax
			}
			if err := p.scanExprSubqueries(i+1, closeIdx); err != nil {
				return 0, err
			}
			i = closeIdx + 1
		}
	}
	return i, nil
}

func (p *sqlTableParser) inspectParenGroup(start, end int) error {
	if startsSubquery(p.tokens, start, end) {
		return p.parseStatement(start, end)
	}
	return p.scanExprSubqueries(start, end)
}

func (p *sqlTableParser) scanExprSubqueries(start, end int) error {
	for i := start; i < end; i++ {
		if p.tokens[i].Kind == tokLParen {
			closeIdx, ok := findMatchingRParen(p.tokens, i, end)
			if !ok {
				return ErrSQLUnsupportedSyntax
			}
			if err := p.inspectParenGroup(i+1, closeIdx); err != nil {
				return err
			}
			i = closeIdx
		}
	}
	return nil
}
