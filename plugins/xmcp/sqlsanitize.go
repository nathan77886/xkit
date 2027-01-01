package xmcp

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// SanitizeSQLForAudit normalizes query using the SQL lexer, replacing all
// string, dollar-quoted, and numeric literals with '?' and collapsing
// whitespace. It returns a <=512-rune summary and the SHA-256 hex digest of the
// full normalized skeleton.
func SanitizeSQLForAudit(query string) (summary string, sha256Hex string) {
	tokens, err := TokenizeSQL(query, LexOptions{AllowBackslashEscape: true})
	var normalized string
	if err == nil && len(tokens) > 0 {
		parts := make([]string, 0, len(tokens))
		for _, tok := range tokens {
			switch tok.Kind {
			case tokString, tokNumber:
				parts = append(parts, "?")
			case tokQuotedIdent:
				parts = append(parts, `"`+tok.Val+`"`)
			default:
				parts = append(parts, tok.Raw)
			}
		}
		normalized = strings.Join(parts, " ")
	} else {
		normalized = fallbackSanitizeSQL(query)
	}

	sum := sha256.Sum256([]byte(normalized))
	sha256Hex = hex.EncodeToString(sum[:])

	runes := []rune(normalized)
	if len(runes) > maxAuditSummaryRunes {
		summary = string(runes[:maxAuditSummaryRunes])
	} else {
		summary = normalized
	}
	return summary, sha256Hex
}

func fallbackSanitizeSQL(query string) string {
	var b strings.Builder
	b.Grow(len(query))
	n := len(query)
	lastSpace := true

	writeSep := func(ch byte) {
		if !lastSpace {
			b.WriteByte(' ')
		}
		b.WriteByte(ch)
		lastSpace = false
	}

	for i := 0; i < n; i++ {
		ch := query[i]
		if ch == 0 {
			continue
		}
		// Line comments: -- or #
		if (ch == '-' && i+1 < n && query[i+1] == '-') || ch == '#' {
			for i < n && query[i] != '\n' {
				i++
			}
			continue
		}
		// Block comments: /* ... */ (unclosed swallows to end)
		if ch == '/' && i+1 < n && query[i+1] == '*' {
			end := strings.Index(query[i+2:], "*/")
			if end < 0 {
				writeSep('?')
				break
			}
			i = i + 2 + end + 1
			continue
		}
		// Single-quoted string (handles '' and \'; unclosed swallows to end)
		if ch == '\'' {
			writeSep('?')
			i++
			closed := false
			for i < n {
				if query[i] == '\\' {
					i += 2
					continue
				}
				if query[i] == '\'' {
					if i+1 < n && query[i+1] == '\'' {
						i += 2
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				break
			}
			continue
		}
		// Double-quoted or backtick identifier (unclosed swallows to end)
		if ch == '"' || ch == '`' {
			quote := ch
			start := i
			i++
			closed := false
			for i < n {
				if query[i] == '\\' {
					i += 2
					continue
				}
				if query[i] == quote {
					if i+1 < n && query[i+1] == quote {
						i += 2
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				writeSep('?')
				break
			}
			if !lastSpace {
				b.WriteByte(' ')
			}
			b.WriteString(query[start : i+1])
			lastSpace = false
			continue
		}
		if ch == '$' {
			writeSep('?')
			break
		}
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if ch >= '0' && ch <= '9' {
			writeSep('?')
			for i+1 < n && ((query[i+1] >= '0' && query[i+1] <= '9') || query[i+1] == '.') {
				i++
			}
			continue
		}
		b.WriteByte(ch)
		lastSpace = false
	}
	return strings.TrimSpace(b.String())
}
