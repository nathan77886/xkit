package xlog

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/nathan77886/xkit/xctx"
)

const (
	defaultMaxSnippetBytes = 512
	redactedValue          = "[REDACTED]"
)

// Config controls slog logger creation.
type Config struct {
	Level     slog.Level
	Format    string // "json" (default) or "text"
	AddSource bool
	Writer    io.Writer
}

// New constructs a configured *slog.Logger.
func New(cfg Config) *slog.Logger {
	w := cfg.Writer
	if w == nil {
		w = os.Stdout
	}
	opts := &slog.HandlerOptions{
		Level:     cfg.Level,
		AddSource: cfg.AddSource,
	}
	if strings.EqualFold(cfg.Format, "text") {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// CallRecord describes a single outbound HTTP or RPC call for structured logging.
type CallRecord struct {
	Method       string
	Target       string
	Status       int
	Duration     time.Duration
	Headers      map[string]string
	RequestBody  []byte
	ResponseBody []byte
	Err          error
	MaxSnippet   int
}

// LogOutboundCall emits a single structured log entry containing method, target,
// status, duration_ms, masked headers, and masked/truncated request & response snippets.
func LogOutboundCall(ctx context.Context, logger *slog.Logger, rec CallRecord) {
	if logger == nil {
		logger = slog.Default()
	}
	maxLen := rec.MaxSnippet
	if maxLen <= 0 {
		maxLen = defaultMaxSnippetBytes
	}

	attrs := []slog.Attr{
		slog.String("method", rec.Method),
		slog.String("target", rec.Target),
		slog.Int("status", rec.Status),
		slog.Int64("duration_ms", rec.Duration.Milliseconds()),
	}
	if reqID := xctx.RequestID(ctx); reqID != "" {
		attrs = append(attrs, slog.String("request_id", reqID))
	}
	if traceID := xctx.TraceID(ctx); traceID != "" {
		attrs = append(attrs, slog.String("trace_id", traceID))
	}
	if len(rec.Headers) > 0 {
		attrs = append(attrs, slog.Any("headers", MaskHeaders(rec.Headers)))
	}
	if len(rec.RequestBody) > 0 {
		attrs = append(attrs, slog.String("req_snippet", truncate(MaskPayload(rec.RequestBody), maxLen)))
	}
	if len(rec.ResponseBody) > 0 {
		attrs = append(attrs, slog.String("resp_snippet", truncate(MaskPayload(rec.ResponseBody), maxLen)))
	}
	if rec.Err != nil {
		attrs = append(attrs, slog.String("err", rec.Err.Error()))
	}

	level := slog.LevelInfo
	if rec.Err != nil || rec.Status >= 500 {
		level = slog.LevelError
	} else if rec.Status >= 400 {
		level = slog.LevelWarn
	}
	logger.LogAttrs(ctx, level, "outbound_call", attrs...)
}

// MaskHeaders returns a copy of headers with sensitive header values redacted.
func MaskHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if isSensitiveKey(k) {
			out[k] = redactedValue
		} else {
			out[k] = v
		}
	}
	return out
}

// MaskPayload redacts sensitive keys when payload is valid JSON; otherwise returns it as-is.
func MaskPayload(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return ""
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return trimmed
	}
	masked := maskValue(parsed)
	b, err := json.Marshal(masked)
	if err != nil {
		return trimmed
	}
	return string(b)
}

func maskValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if isSensitiveKey(k) {
				out[k] = redactedValue
			} else {
				out[k] = maskValue(item)
			}
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = maskValue(item)
		}
		return out
	default:
		return v
	}
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "authorization", "proxy-authorization", "token", "access_token", "refresh_token",
		"secret", "client_secret", "password", "passwd", "api_key", "apikey", "x-api-key",
		"cookie", "set-cookie", "private_key":
		return true
	}
	return strings.Contains(k, "secret") || strings.Contains(k, "password") || strings.Contains(k, "token")
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}
