package xmcp

import (
	"fmt"
	"strings"
)

type sqlTableParser struct {
	tokens  []SQLToken
	policy  SQLPolicy
	scopes  []map[string]struct{}
	refs    []TableRef
	allCTEs map[string]struct{}
}

func parseQueryTables(tokens []SQLToken, policy SQLPolicy) ([]TableRef, []string, error) {
	p := &sqlTableParser{
		tokens:  tokens,
		policy:  policy,
		allCTEs: make(map[string]struct{}),
	}
	if err := p.parseStatement(0, len(tokens)); err != nil {
		return nil, nil, err
	}
	return p.refs, sortedKeys(p.allCTEs), nil
}

func (p *sqlTableParser) pushScope() {
	p.scopes = append(p.scopes, make(map[string]struct{}))
}

func (p *sqlTableParser) popScope() {
	if len(p.scopes) > 0 {
		p.scopes = p.scopes[:len(p.scopes)-1]
	}
}

func (p *sqlTableParser) addCTE(name string) {
	if len(p.scopes) > 0 {
		p.scopes[len(p.scopes)-1][name] = struct{}{}
	}
	p.allCTEs[name] = struct{}{}
}

func (p *sqlTableParser) isCTEInScope(name string) bool {
	for i := len(p.scopes) - 1; i >= 0; i-- {
		if _, ok := p.scopes[i][name]; ok {
			return true
		}
	}
	return false
}

func (p *sqlTableParser) parseStatement(start, end int) error {
	p.pushScope()
	defer p.popScope()

	i := start
	// Skip leading EXPLAIN [(options)]
	if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "EXPLAIN" {
		i++
		if i < end && p.tokens[i].Kind == tokLParen {
			closeIdx, ok := findMatchingRParen(p.tokens, i, end)
			if !ok {
				return ErrSQLUnsupportedSyntax
			}
			i = closeIdx + 1
		}
	}

	if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "WITH" {
		next, err := p.parseWithClause(i+1, end)
		if err != nil {
			return err
		}
		i = next
	}

	for i < end {
		tok := p.tokens[i]
		if tok.Kind == tokLParen {
			closeIdx, ok := findMatchingRParen(p.tokens, i, end)
			if !ok {
				return ErrSQLUnsupportedSyntax
			}
			if err := p.inspectParenGroup(i+1, closeIdx); err != nil {
				return err
			}
			i = closeIdx + 1
			continue
		}
		if tok.Kind == tokWord {
			switch tok.Upper {
			case "FROM":
				next, err := p.parseFromClause(i+1, end)
				if err != nil {
					return err
				}
				i = next
				continue
			case "TABLE":
				next, err := p.parseTableStmt(i+1, end)
				if err != nil {
					return err
				}
				i = next
				continue
			}
		}
		i++
	}
	return nil
}

func (p *sqlTableParser) parseWithClause(start, end int) (int, error) {
	i := start
	recursive := false
	if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "RECURSIVE" {
		recursive = true
		i++
	}
	effSchema := normalizeIdent(p.policy.DefaultSchema)

	for {
		if i >= end || !isIdentToken(p.tokens[i]) {
			return 0, fmt.Errorf("%w: malformed WITH clause", ErrSQLUnsupportedSyntax)
		}
		cteName := strings.ToLower(p.tokens[i].Val)
		cteRef := makeTableRef("", cteName)
		if isBuiltinBlockedTable(cteRef, effSchema) || isTableBlocked(cteRef, effSchema, p.policy) {
			return 0, fmt.Errorf("%w: CTE alias %q conflicts with blocked table", ErrSQLTableDenied, cteName)
		}
		i++

		if i < end && p.tokens[i].Kind == tokLParen {
			closeIdx, ok := findMatchingRParen(p.tokens, i, end)
			if !ok {
				return 0, ErrSQLUnsupportedSyntax
			}
			i = closeIdx + 1
		}
		if i >= end || p.tokens[i].Kind != tokWord || p.tokens[i].Upper != "AS" {
			return 0, fmt.Errorf("%w: expected AS in WITH clause", ErrSQLUnsupportedSyntax)
		}
		i++
		if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "NOT" {
			i++
		}
		if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "MATERIALIZED" {
			i++
		}
		if i >= end || p.tokens[i].Kind != tokLParen {
			return 0, fmt.Errorf("%w: expected '(' in WITH clause", ErrSQLUnsupportedSyntax)
		}
		closeIdx, ok := findMatchingRParen(p.tokens, i, end)
		if !ok {
			return 0, ErrSQLUnsupportedSyntax
		}

		if recursive {
			p.addCTE(cteName)
		}
		if err := p.parseStatement(i+1, closeIdx); err != nil {
			return 0, err
		}
		if !recursive {
			p.addCTE(cteName)
		}
		i = closeIdx + 1

		if i < end && p.tokens[i].Kind == tokComma {
			i++
			continue
		}
		return i, nil
	}
}

func (p *sqlTableParser) parseTableStmt(start, end int) (int, error) {
	i := start
	if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "ONLY" {
		i++
	}
	if i < end && p.tokens[i].Kind == tokLParen {
		closeIdx, ok := findMatchingRParen(p.tokens, i, end)
		if !ok {
			return 0, ErrSQLUnsupportedSyntax
		}
		next, err := p.parseTableStmt(i+1, closeIdx)
		if err != nil || next != closeIdx {
			return 0, fmt.Errorf("%w: malformed TABLE (...)", ErrSQLUnsupportedSyntax)
		}
		return closeIdx + 1, nil
	}
	parts, next, ok := parseIdentParts(p.tokens, i, end)
	if !ok {
		return 0, fmt.Errorf("%w: expected table name after TABLE", ErrSQLUnsupportedSyntax)
	}
	if err := p.recordTableParts(parts); err != nil {
		return 0, err
	}
	return next, nil
}

func (p *sqlTableParser) parseFromClause(start, end int) (int, error) {
	i := start
	if i >= end || isFromTerminator(p.tokens[i]) {
		return 0, fmt.Errorf("%w: empty FROM clause", ErrSQLUnsupportedSyntax)
	}
	for {
		next, err := p.parseTableExpr(i, end)
		if err != nil {
			return 0, err
		}
		i = next
		if i < end && p.tokens[i].Kind == tokComma {
			i++
			continue
		}
		if i >= end || isFromTerminator(p.tokens[i]) {
			return i, nil
		}
		return 0, fmt.Errorf("%w: unexpected token %q in FROM clause", ErrSQLUnsupportedSyntax, p.tokens[i].Raw)
	}
}

func (p *sqlTableParser) parseTableExpr(start, end int) (int, error) {
	i, err := p.parseTablePrimary(start, end)
	if err != nil {
		return 0, err
	}
	for i < end && isJoinStart(p.tokens, i, end) {
		i, err = consumeJoinKeywords(p.tokens, i, end)
		if err != nil {
			return 0, err
		}
		i, err = p.parseTablePrimary(i, end)
		if err != nil {
			return 0, err
		}
		i, err = p.consumeJoinCondition(i, end)
		if err != nil {
			return 0, err
		}
	}
	return i, nil
}

func (p *sqlTableParser) parseTablePrimary(start, end int) (int, error) {
	i := start
	for i < end && p.tokens[i].Kind == tokWord && (p.tokens[i].Upper == "LATERAL" || p.tokens[i].Upper == "ONLY") {
		i++
	}
	if i >= end || isFromTerminator(p.tokens[i]) {
		return 0, fmt.Errorf("%w: expected table reference", ErrSQLUnsupportedSyntax)
	}

	if p.tokens[i].Kind == tokLParen {
		closeIdx, ok := findMatchingRParen(p.tokens, i, end)
		if !ok {
			return 0, ErrSQLUnsupportedSyntax
		}
		if startsSubquery(p.tokens, i+1, closeIdx) {
			if err := p.parseStatement(i+1, closeIdx); err != nil {
				return 0, err
			}
		} else {
			next, err := p.parseFromClause(i+1, closeIdx)
			if err != nil {
				return 0, err
			}
			if next != closeIdx {
				return 0, fmt.Errorf("%w: trailing tokens in parenthesized table expression", ErrSQLUnsupportedSyntax)
			}
		}
		i = closeIdx + 1
		i, err := p.consumePostTableModifiers(i, end)
		if err != nil {
			return 0, err
		}
		return i, nil
	}

	parts, next, ok := parseIdentParts(p.tokens, i, end)
	if !ok {
		return 0, fmt.Errorf("%w: invalid table reference %q", ErrSQLUnsupportedSyntax, p.tokens[i].Raw)
	}
	i = next

	if i < end && p.tokens[i].Kind == tokLParen {
		closeIdx, ok := findMatchingRParen(p.tokens, i, end)
		if !ok {
			return 0, ErrSQLUnsupportedSyntax
		}
		if err := p.scanExprSubqueries(i+1, closeIdx); err != nil {
			return 0, err
		}
		i = closeIdx + 1
		if i+1 < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "WITH" &&
			p.tokens[i+1].Kind == tokWord && p.tokens[i+1].Upper == "ORDINALITY" {
			i += 2
		}
	} else {
		if err := p.recordTableParts(parts); err != nil {
			return 0, err
		}
	}

	i, err := p.consumePostTableModifiers(i, end)
	if err != nil {
		return 0, err
	}
	return i, nil
}

func (p *sqlTableParser) recordTableParts(parts []string) error {
	if len(parts) > 2 {
		return fmt.Errorf("%w: cross-catalog 3-part table reference is forbidden", ErrSQLTableDenied)
	}
	var ref TableRef
	if len(parts) == 1 {
		ref = makeTableRef("", parts[0])
	} else {
		ref = makeTableRef(parts[0], parts[1])
	}
	if ref.Schema != "" || !p.isCTEInScope(ref.Table) {
		p.refs = append(p.refs, ref)
	}
	return nil
}

func (p *sqlTableParser) consumeJoinCondition(start, end int) (int, error) {
	i := start
	if i >= end || p.tokens[i].Kind != tokWord {
		return i, nil
	}
	switch p.tokens[i].Upper {
	case "USING":
		i++
		if i >= end || p.tokens[i].Kind != tokLParen {
			return 0, fmt.Errorf("%w: expected '(' after USING", ErrSQLUnsupportedSyntax)
		}
		closeIdx, ok := findMatchingRParen(p.tokens, i, end)
		if !ok {
			return 0, ErrSQLUnsupportedSyntax
		}
		return closeIdx + 1, nil
	case "ON":
		i++
		for i < end {
			if p.tokens[i].Kind == tokLParen {
				closeIdx, ok := findMatchingRParen(p.tokens, i, end)
				if !ok {
					return 0, ErrSQLUnsupportedSyntax
				}
				if err := p.inspectParenGroup(i+1, closeIdx); err != nil {
					return 0, err
				}
				i = closeIdx + 1
				continue
			}
			if p.tokens[i].Kind == tokComma || isFromTerminator(p.tokens[i]) || isJoinStart(p.tokens, i, end) {
				break
			}
			i++
		}
		return i, nil
	default:
		return i, nil
	}
}

func (p *sqlTableParser) consumePostTableModifiers(start, end int) (int, error) {
	i := start
	for i < end {
		prev := i
		if i < end && p.tokens[i].Kind == tokWord && p.tokens[i].Upper == "TABLESAMPLE" {
			next, err := p.consumeTableSample(i, end)
			if err != nil {
				return 0, err
			}
			i = next
		}
		i = skipAliasWithColumns(p.tokens, i, end)
		if i < end && p.tokens[i].Kind == tokWord && (p.tokens[i].Upper == "USE" || p.tokens[i].Upper == "FORCE" || p.tokens[i].Upper == "IGNORE") {
			i = skipMySQLIndexHint(p.tokens, i, end)
		}
		if i == prev {
			break
		}
	}
	return i, nil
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
