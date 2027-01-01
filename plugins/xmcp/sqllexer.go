package xmcp

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SQL lexing errors.
var (
	ErrSQLNullByte            = errors.New("xmcp: SQL contains null byte")
	ErrSQLUnclosedComment     = errors.New("xmcp: SQL contains unclosed block comment")
	ErrSQLUnclosedString      = errors.New("xmcp: SQL contains unclosed string literal")
	ErrSQLUnclosedIdent       = errors.New("xmcp: SQL contains unclosed quoted identifier")
	ErrSQLUnclosedDollarQuote = errors.New("xmcp: SQL contains unclosed dollar-quoted string")
	ErrSQLUnicodeEscape       = errors.New("xmcp: SQL unicode escape identifiers or strings are forbidden")
	ErrSQLConditionalComment  = errors.New("xmcp: SQL conditional execution comments are forbidden")
	ErrSQLAmbiguousComment    = errors.New("xmcp: nested block comments are forbidden in MySQL dialect")
	ErrSQLAmbiguousQuote      = errors.New("xmcp: backslash-escaped double quotes are forbidden in MySQL dialect")
)

type sqlTokenKind int

const (
	tokWord sqlTokenKind = iota
	tokQuotedIdent
	tokString
	tokNumber
	tokLParen
	tokRParen
	tokComma
	tokDot
	tokSemicolon
	tokOperator
)

// SQLToken represents a single lexical unit produced by TokenizeSQL.
type SQLToken struct {
	Kind  sqlTokenKind
	Raw   string
	Val   string
	Upper string
}

// LexOptions controls dialect-specific SQL lexing behavior.
type LexOptions struct {
	Dialect SQLDialect
	// AllowBackslashEscape enables \' escaping inside standard single-quoted
	// strings. Always enabled when Dialect == DialectMySQL.
	AllowBackslashEscape bool
}

// TokenizeSQL tokenizes query with a single unified state machine aligned with
// opts.Dialect, failing closed on ambiguous or dialect-differential constructs.
func TokenizeSQL(query string, opts LexOptions) ([]SQLToken, error) {
	if strings.IndexByte(query, 0) >= 0 {
		return nil, ErrSQLNullByte
	}

	isMySQL := opts.Dialect == DialectMySQL
	allowBackslash := opts.AllowBackslashEscape || isMySQL

	var tokens []SQLToken
	n := len(query)
	i := 0

	for i < n {
		ch := query[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v' {
			i++
			continue
		}

		// Line comment: -- ... (and # ... in MySQL dialect)
		if (ch == '-' && i+1 < n && query[i+1] == '-') || (isMySQL && ch == '#') {
			i++
			for i < n && query[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment: /* ... */ (always reject /*! conditional comments)
		if ch == '/' && i+1 < n && query[i+1] == '*' {
			if i+2 < n && query[i+2] == '!' {
				return nil, ErrSQLConditionalComment
			}
			next, err := skipBlockComment(query, i, isMySQL)
			if err != nil {
				return nil, err
			}
			i = next
			continue
		}

		// Reject PostgreSQL Unicode escape identifiers/strings: U&"..." or U&'...'
		if (ch == 'U' || ch == 'u') && i+2 < n && query[i+1] == '&' && (query[i+2] == '"' || query[i+2] == '\'') {
			return nil, ErrSQLUnicodeEscape
		}

		// PostgreSQL E'...' / e'...' escape string literal.
		if (ch == 'E' || ch == 'e') && i+1 < n && query[i+1] == '\'' {
			tok, next, err := scanSingleQuoted(query, i+1, true)
			if err != nil {
				return nil, err
			}
			tok.Raw = query[i:next]
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// Standard single-quoted string literal.
		if ch == '\'' {
			tok, next, err := scanSingleQuoted(query, i, allowBackslash)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// Quoted identifiers: "..." or `...`.
		if ch == '"' || ch == '`' {
			tok, next, err := scanQuotedIdent(query, i, ch, isMySQL)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// PostgreSQL dollar-quoted string: $tag$...$tag$.
		if ch == '$' {
			if tag, tagEnd, ok := matchDollarTag(query, i); ok {
				tok, next, err := scanDollarQuoted(query, i, tag, tagEnd)
				if err != nil {
					return nil, err
				}
				tokens = append(tokens, tok)
				i = next
				continue
			}
		}

		// Numeric literal.
		if isASCIIDigit(ch) {
			tok, next := scanNumber(query, i)
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// Word / unquoted identifier.
		if isIdentStart(query, i) {
			tok, next := scanWord(query, i)
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// Punctuation and operators.
		tok, next := scanPunctOrOp(query, i)
		tokens = append(tokens, tok)
		i = next
	}

	return tokens, nil
}

func skipBlockComment(q string, start int, isMySQL bool) (int, error) {
	depth := 1
	i := start + 2
	n := len(q)
	for i < n && depth > 0 {
		if q[i] == '/' && i+1 < n && q[i+1] == '*' {
			if isMySQL {
				return 0, ErrSQLAmbiguousComment
			}
			depth++
			i += 2
			continue
		}
		if q[i] == '*' && i+1 < n && q[i+1] == '/' {
			depth--
			i += 2
			continue
		}
		i++
	}
	if depth != 0 {
		return 0, ErrSQLUnclosedComment
	}
	return i, nil
}

func scanSingleQuoted(q string, start int, allowBackslash bool) (SQLToken, int, error) {
	var val strings.Builder
	i := start + 1
	n := len(q)
	for i < n {
		ch := q[i]
		if allowBackslash && ch == '\\' {
			if i+1 >= n {
				return SQLToken{}, 0, ErrSQLUnclosedString
			}
			val.WriteByte(q[i+1])
			i += 2
			continue
		}
		if ch == '\'' {
			if i+1 < n && q[i+1] == '\'' {
				val.WriteByte('\'')
				i += 2
				continue
			}
			i++
			return SQLToken{Kind: tokString, Raw: q[start:i], Val: val.String()}, i, nil
		}
		val.WriteByte(ch)
		i++
	}
	return SQLToken{}, 0, ErrSQLUnclosedString
}

func scanQuotedIdent(q string, start int, quote byte, isMySQL bool) (SQLToken, int, error) {
	var val strings.Builder
	i := start + 1
	n := len(q)
	for i < n {
		ch := q[i]
		if isMySQL && quote == '"' && ch == '\\' {
			return SQLToken{}, 0, ErrSQLAmbiguousQuote
		}
		if ch == quote {
			if i+1 < n && q[i+1] == quote {
				val.WriteByte(quote)
				i += 2
				continue
			}
			i++
			s := val.String()
			return SQLToken{
				Kind:  tokQuotedIdent,
				Raw:   q[start:i],
				Val:   s,
				Upper: strings.ToUpper(s),
			}, i, nil
		}
		val.WriteByte(ch)
		i++
	}
	return SQLToken{}, 0, ErrSQLUnclosedIdent
}

func matchDollarTag(q string, start int) (tag string, tagEnd int, ok bool) {
	n := len(q)
	if start+1 >= n {
		return "", 0, false
	}
	if q[start+1] == '$' {
		return "$$", start + 2, true
	}
	if !isASCIIAlpha(q[start+1]) && q[start+1] != '_' {
		return "", 0, false
	}
	i := start + 2
	for i < n && (isASCIIAlphaNum(q[i]) || q[i] == '_') {
		i++
	}
	if i < n && q[i] == '$' {
		return q[start : i+1], i + 1, true
	}
	return "", 0, false
}

func scanDollarQuoted(q string, start int, tag string, contentStart int) (SQLToken, int, error) {
	idx := strings.Index(q[contentStart:], tag)
	if idx < 0 {
		return SQLToken{}, 0, ErrSQLUnclosedDollarQuote
	}
	end := contentStart + idx + len(tag)
	return SQLToken{
		Kind: tokString,
		Raw:  q[start:end],
		Val:  q[contentStart : contentStart+idx],
	}, end, nil
}

func scanNumber(q string, start int) (SQLToken, int) {
	i := start
	n := len(q)
	if q[i] == '0' && i+1 < n && (q[i+1] == 'x' || q[i+1] == 'X') {
		i += 2
		for i < n && isHexDigit(q[i]) {
			i++
		}
		return SQLToken{Kind: tokNumber, Raw: q[start:i], Val: q[start:i]}, i
	}
	for i < n && isASCIIDigit(q[i]) {
		i++
	}
	if i < n && q[i] == '.' && i+1 < n && isASCIIDigit(q[i+1]) {
		i++
		for i < n && isASCIIDigit(q[i]) {
			i++
		}
	}
	if i < n && (q[i] == 'e' || q[i] == 'E') {
		j := i + 1
		if j < n && (q[j] == '+' || q[j] == '-') {
			j++
		}
		if j < n && isASCIIDigit(q[j]) {
			i = j
			for i < n && isASCIIDigit(q[i]) {
				i++
			}
		}
	}
	return SQLToken{Kind: tokNumber, Raw: q[start:i], Val: q[start:i]}, i
}

func scanWord(q string, start int) (SQLToken, int) {
	i := start
	n := len(q)
	for i < n {
		r, size := utf8.DecodeRuneInString(q[i:])
		if i == start {
			if !unicode.IsLetter(r) && r != '_' {
				break
			}
		} else {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '$' {
				break
			}
		}
		i += size
	}
	raw := q[start:i]
	return SQLToken{
		Kind:  tokWord,
		Raw:   raw,
		Val:   raw,
		Upper: strings.ToUpper(raw),
	}, i
}

func scanPunctOrOp(q string, start int) (SQLToken, int) {
	ch := q[start]
	switch ch {
	case '(':
		return SQLToken{Kind: tokLParen, Raw: "(", Val: "("}, start + 1
	case ')':
		return SQLToken{Kind: tokRParen, Raw: ")", Val: ")"}, start + 1
	case ',':
		return SQLToken{Kind: tokComma, Raw: ",", Val: ","}, start + 1
	case '.':
		return SQLToken{Kind: tokDot, Raw: ".", Val: "."}, start + 1
	case ';':
		return SQLToken{Kind: tokSemicolon, Raw: ";", Val: ";"}, start + 1
	default:
		return SQLToken{Kind: tokOperator, Raw: q[start : start+1], Val: q[start : start+1]}, start + 1
	}
}

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }
func isASCIIAlpha(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
func isASCIIAlphaNum(b byte) bool {
	return isASCIIAlpha(b) || isASCIIDigit(b)
}
func isHexDigit(b byte) bool {
	return isASCIIDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
func isIdentStart(q string, idx int) bool {
	r, _ := utf8.DecodeRuneInString(q[idx:])
	return unicode.IsLetter(r) || r == '_'
}
