package xmcp

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// RedactedPlaceholder replaces sensitive values in tool outputs and SQL rows.
	RedactedPlaceholder = "[REDACTED]"

	defaultMaxCellBytes   = 16 * 1024
	maxAuditSummaryRunes  = 512
	cellTruncatedSuffix   = "...[truncated]"
	defaultMaxArgsSummary = 512
)

// RedactConfig configures column/key redaction and cell size clamping.
type RedactConfig struct {
	ExtraSensitiveColumns []string
	SafeColumns           []string
	BlockedColumns        map[string][]string
	MaxCellBytes          int
}

// Redactor masks sensitive fields/columns and clamps oversized cell payloads.
type Redactor struct {
	extraSensitive map[string]struct{}
	safeColumns    map[string]struct{}
	blockedByTable map[string]map[string]struct{}
	maxCellBytes   int
}

// NewRedactor builds a Redactor from cfg.
func NewRedactor(cfg RedactConfig) *Redactor {
	maxCell := cfg.MaxCellBytes
	if maxCell <= 0 {
		maxCell = defaultMaxCellBytes
	}

	extra := make(map[string]struct{}, len(cfg.ExtraSensitiveColumns))
	for _, c := range cfg.ExtraSensitiveColumns {
		if norm := normalizeIdent(c); norm != "" {
			extra[norm] = struct{}{}
		}
	}

	safe := make(map[string]struct{}, len(cfg.SafeColumns))
	for _, c := range cfg.SafeColumns {
		if norm := normalizeIdent(c); norm != "" {
			safe[norm] = struct{}{}
		}
	}

	blocked := make(map[string]map[string]struct{}, len(cfg.BlockedColumns))
	for tbl, cols := range cfg.BlockedColumns {
		normTbl := normalizeIdent(tbl)
		if normTbl == "" {
			continue
		}
		set := blocked[normTbl]
		if set == nil {
			set = make(map[string]struct{}, len(cols))
			blocked[normTbl] = set
		}
		for _, c := range cols {
			if normCol := normalizeIdent(c); normCol != "" {
				set[normCol] = struct{}{}
			}
		}
	}

	return &Redactor{
		extraSensitive: extra,
		safeColumns:    safe,
		blockedByTable: blocked,
		maxCellBytes:   maxCell,
	}
}

// MaxCellBytes returns the configured cell byte cap.
func (r *Redactor) MaxCellBytes() int {
	if r != nil && r.maxCellBytes > 0 {
		return r.maxCellBytes
	}
	return defaultMaxCellBytes
}

// IsSensitiveColumn reports whether col matches built-in or configured
// sensitive column rules (subject to SafeColumns exemptions).
func (r *Redactor) IsSensitiveColumn(col string) bool {
	c := normalizeIdent(col)
	if c == "" {
		return false
	}
	if r != nil {
		if _, ok := r.safeColumns[c]; ok {
			return false
		}
		if _, ok := r.extraSensitive[c]; ok {
			return true
		}
	}
	return isDefaultSensitiveName(c)
}

// IsColumnBlocked reports whether col is explicitly blocked for any of the
// referenced tables (or wildcard "*").
func (r *Redactor) IsColumnBlocked(tables []string, col string) bool {
	if r == nil || len(r.blockedByTable) == 0 {
		return false
	}
	c := normalizeIdent(col)
	if c == "" {
		return false
	}
	if wild, ok := r.blockedByTable["*"]; ok {
		if _, hit := wild[c]; hit {
			return true
		}
	}
	for _, tbl := range tables {
		normTbl := normalizeIdent(tbl)
		if set, ok := r.blockedByTable[normTbl]; ok {
			if _, hit := set[c]; hit {
				return true
			}
		}
		if _, bare, hasDot := strings.Cut(normTbl, "."); hasDot {
			if set, ok := r.blockedByTable[bare]; ok {
				if _, hit := set[c]; hit {
					return true
				}
			}
		}
	}
	return false
}

// RedactCell masks sensitive/blocked SQL cells and enforces MaxCellBytes.
func (r *Redactor) RedactCell(tables []string, col string, val any) (out any, redacted bool, truncated bool) {
	if r.IsColumnBlocked(tables, col) || r.IsSensitiveColumn(col) {
		return RedactedPlaceholder, true, false
	}
	limit := r.MaxCellBytes()

	switch v := val.(type) {
	case string:
		if len(v) > limit {
			return clampUTF8(v, limit) + cellTruncatedSuffix, false, true
		}
		return v, false, false
	case []byte:
		if len(v) > limit {
			return clampUTF8(string(v[:limit]), limit) + cellTruncatedSuffix, false, true
		}
		return string(v), false, false
	default:
		return val, false, false
	}
}

// RedactMap recursively redacts sensitive keys inside m (including nested
// structs, typed maps/slices, and json.RawMessage) and returns a new map
// alongside the sorted list of redacted key names.
func (r *Redactor) RedactMap(m map[string]any) (map[string]any, []string) {
	if m == nil {
		return nil, nil
	}
	seen := make(map[string]struct{})
	out := r.redactMapInner(m, seen)
	return out, sortedKeys(seen)
}

// RedactValue recursively redacts sensitive keys in maps, slices, structs,
// typed containers, and json.RawMessage, returning the sanitized value and
// sorted redacted key names.
func (r *Redactor) RedactValue(v any) (any, []string) {
	if v == nil {
		return nil, nil
	}
	seen := make(map[string]struct{})
	out := r.redactAnyInner(v, seen)
	return out, sortedKeys(seen)
}

func (r *Redactor) redactMapInner(m map[string]any, seen map[string]struct{}) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if r.IsSensitiveColumn(k) || r.IsColumnBlocked(nil, k) {
			out[k] = RedactedPlaceholder
			seen[normalizeIdent(k)] = struct{}{}
			continue
		}
		out[k] = r.redactAnyInner(v, seen)
	}
	return out
}

func (r *Redactor) redactAnyInner(v any, seen map[string]struct{}) any {
	switch val := v.(type) {
	case nil, bool, float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, json.Number:
		return val
	case map[string]any:
		return r.redactMapInner(val, seen)
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = r.redactAnyInner(elem, seen)
		}
		return out
	case string:
		limit := r.MaxCellBytes()
		if len(val) > limit {
			return clampUTF8(val, limit) + cellTruncatedSuffix
		}
		return val
	case json.RawMessage:
		return r.redactJSONBytes(val, seen)
	case []byte:
		return r.redactJSONBytes(val, seen)
	default:
		normalized, ok := normalizeViaJSON(v)
		if !ok {
			return RedactedPlaceholder
		}
		return r.redactAnyInner(normalized, seen)
	}
}

func (r *Redactor) redactJSONBytes(raw []byte, seen map[string]struct{}) any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var parsed any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			return r.redactAnyInner(parsed, seen)
		}
	}
	limit := r.MaxCellBytes()
	if len(raw) > limit {
		return clampUTF8(string(raw[:limit]), limit) + cellTruncatedSuffix
	}
	return string(raw)
}

func normalizeViaJSON(v any) (any, bool) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	var out any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, false
	}
	return out, true
}

func (r *Redactor) summarizeArguments(toolName string, raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var parsed any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return "[unparseable_arguments]"
	}
	if toolName == "sql_query_readonly" {
		if m, ok := parsed.(map[string]any); ok {
			if rawSQL, ok := m["sql"].(string); ok {
				summary, _ := SanitizeSQLForAudit(rawSQL)
				m["sql"] = summary
			}
		}
	}
	redacted, _ := r.RedactValue(parsed)
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return "[marshal_error]"
	}
	s := string(encoded)
	if len(s) > defaultMaxArgsSummary {
		return clampUTF8(s, defaultMaxArgsSummary) + "..."
	}
	return s
}

func isDefaultSensitiveName(c string) bool {
	switch c {
	case "pwd_hash", "seed", "token":
		return true
	}
	containsRules := []string{
		"password", "secret", "cipher", "credential", "totp", "seed_phrase",
	}
	for _, sub := range containsRules {
		if strings.Contains(c, sub) {
			return true
		}
	}
	prefixRules := []string{
		"passwd", "private_key", "signing_key",
		"session_string", "session_cipher", "mnemonic",
		"recovery_code", "api_key", "token_hash",
		"access_token", "refresh_token", "bot_token",
		"auth_token", "bearer_token", "lease_token",
	}
	for _, pfx := range prefixRules {
		if strings.HasPrefix(c, pfx) {
			return true
		}
	}
	suffixRules := []string{
		"_password", "_secret", "_cipher", "_ciphertext",
		"_credential", "_private_key", "_signing_key",
		"_token", "_api_key", "_recovery_code",
	}
	for _, sfx := range suffixRules {
		if strings.HasSuffix(c, sfx) {
			return true
		}
	}
	return false
}

func normalizeIdent(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func clampUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
