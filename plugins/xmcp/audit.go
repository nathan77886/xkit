package xmcp

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nathan77886/xkit/xasync"
)

// AuditOutcome classifies the final disposition of an MCP request.
type AuditOutcome string

const (
	OutcomeAllow         AuditOutcome = "allow"
	OutcomeDenyDisabled  AuditOutcome = "deny_disabled"
	OutcomeDenyIP        AuditOutcome = "deny_ip"
	OutcomeDenyAuth      AuditOutcome = "deny_auth"
	OutcomeDenyRate      AuditOutcome = "deny_rate"
	OutcomeDenyToolACL   AuditOutcome = "deny_tool_acl"
	OutcomeDenySQLGuard  AuditOutcome = "deny_sql_guard"
	OutcomeErrorTimeout  AuditOutcome = "error_timeout"
	OutcomeErrorExec     AuditOutcome = "error_exec"
	OutcomeErrorProtocol AuditOutcome = "error_protocol"
)

// AuditEvent captures the structured, desensitized audit record of an MCP call.
type AuditEvent struct {
	Timestamp        time.Time    `json:"timestamp"`
	RequestID        string       `json:"request_id"`
	TokenID          string       `json:"token_id,omitempty"`
	TokenPrefix      string       `json:"token_prefix,omitempty"`
	SubjectID        string       `json:"subject_id,omitempty"`
	TenantID         string       `json:"tenant_id,omitempty"`
	ClientIP         string       `json:"client_ip,omitempty"`
	MCPMethod        string       `json:"mcp_method,omitempty"`
	ToolName         string       `json:"tool_name,omitempty"`
	ArgumentsSummary string       `json:"arguments_summary,omitempty"`
	StatementSummary string       `json:"statement_summary,omitempty"`
	StatementSHA256  string       `json:"statement_sha256,omitempty"`
	ReferencedTables []string     `json:"referenced_tables,omitempty"`
	RedactedColumns  []string     `json:"redacted_columns,omitempty"`
	RowCount         int          `json:"row_count,omitempty"`
	BytesOut         int          `json:"bytes_out,omitempty"`
	Truncated        bool         `json:"truncated,omitempty"`
	DurationMs       int64        `json:"duration_ms"`
	Outcome          AuditOutcome `json:"outcome"`
	ErrorCode        string       `json:"error_code,omitempty"`
}

// AuditSink persists or emits structured MCP audit events.
type AuditSink interface {
	Record(ctx context.Context, event AuditEvent) error
}

// SlogAuditSink emits structured audit events through log/slog.
type SlogAuditSink struct {
	logger *slog.Logger
}

// NewSlogAuditSink creates a SlogAuditSink using logger (or slog.Default()).
func NewSlogAuditSink(logger *slog.Logger) *SlogAuditSink {
	if logger == nil {
		logger = slog.Default()
	}
	return &SlogAuditSink{logger: logger}
}

// Record logs event as a single structured record.
func (s *SlogAuditSink) Record(ctx context.Context, event AuditEvent) error {
	logger := slog.Default()
	if s != nil && s.logger != nil {
		logger = s.logger
	}
	level := slog.LevelInfo
	if event.Outcome != OutcomeAllow {
		level = slog.LevelWarn
	}
	logger.Log(ctx, level, "xmcp.audit",
		slog.Time("timestamp", event.Timestamp),
		slog.String("request_id", event.RequestID),
		slog.String("token_id", event.TokenID),
		slog.String("token_prefix", event.TokenPrefix),
		slog.String("subject_id", event.SubjectID),
		slog.String("tenant_id", event.TenantID),
		slog.String("client_ip", event.ClientIP),
		slog.String("mcp_method", event.MCPMethod),
		slog.String("tool_name", event.ToolName),
		slog.String("arguments_summary", event.ArgumentsSummary),
		slog.String("statement_summary", event.StatementSummary),
		slog.String("statement_sha256", event.StatementSHA256),
		slog.Any("referenced_tables", event.ReferencedTables),
		slog.Any("redacted_columns", event.RedactedColumns),
		slog.Int("row_count", event.RowCount),
		slog.Int("bytes_out", event.BytesOut),
		slog.Bool("truncated", event.Truncated),
		slog.Int64("duration_ms", event.DurationMs),
		slog.String("outcome", string(event.Outcome)),
		slog.String("error_code", event.ErrorCode),
	)
	return nil
}

const (
	defaultAuditQueueSize    = 1024
	defaultAuditWriteTimeout = 5 * time.Second
)

// AsyncAuditConfig configures AsyncAuditSink.
type AsyncAuditConfig struct {
	QueueSize    int
	WriteTimeout time.Duration
	FallbackLog  *slog.Logger
}

// AsyncAuditSink wraps a downstream AuditSink with a bounded queue processed on
// xasync.Runner. When the queue is full or closed, it degrades to structured
// slog warnings and increments the dropped counter instead of blocking queries.
type AsyncAuditSink struct {
	downstream   AuditSink
	fallback     *SlogAuditSink
	logger       *slog.Logger
	writeTimeout time.Duration

	runner *xasync.Runner
	ch     chan AuditEvent

	mu      sync.RWMutex
	closed  bool
	dropped atomic.Int64
}

// NewAsyncAuditSink starts a bounded async audit sink backed by xasync.Runner.
func NewAsyncAuditSink(downstream AuditSink, cfg AsyncAuditConfig) (*AsyncAuditSink, error) {
	logger := cfg.FallbackLog
	if logger == nil {
		logger = slog.Default()
	}
	qsize := cfg.QueueSize
	if qsize <= 0 {
		qsize = defaultAuditQueueSize
	}
	wtimeout := cfg.WriteTimeout
	if wtimeout <= 0 {
		wtimeout = defaultAuditWriteTimeout
	}
	if downstream == nil {
		downstream = NewSlogAuditSink(logger)
	}

	s := &AsyncAuditSink{
		downstream:   downstream,
		fallback:     NewSlogAuditSink(logger),
		logger:       logger,
		writeTimeout: wtimeout,
		runner:       xasync.New(xasync.WithConcurrency(1), xasync.WithLogger(logger)),
		ch:           make(chan AuditEvent, qsize),
	}
	if err := s.runner.Go(context.Background(), s.loop); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *AsyncAuditSink) loop(_ context.Context) {
	for ev := range s.ch {
		s.recordOneSafely(ev)
	}
}

func (s *AsyncAuditSink) recordOneSafely(ev AuditEvent) {
	wctx, cancel := context.WithTimeout(context.Background(), s.writeTimeout)
	defer cancel()
	defer func() {
		if rec := recover(); rec != nil {
			s.logger.Error("xmcp.audit downstream panicked; falling back to slog",
				slog.String("request_id", ev.RequestID),
				slog.Any("panic", rec),
			)
			_ = s.fallback.Record(wctx, ev)
		}
	}()
	if err := s.downstream.Record(wctx, ev); err != nil {
		s.logger.Warn("xmcp.audit downstream write failed; falling back to slog",
			slog.String("request_id", ev.RequestID),
			slog.String("error", err.Error()),
		)
		_ = s.fallback.Record(wctx, ev)
	}
}

// Record enqueues event without blocking. If the queue is full or closed, it
// logs a degraded fallback warning and increments Dropped().
func (s *AsyncAuditSink) Record(ctx context.Context, event AuditEvent) error {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		s.dropped.Add(1)
		s.logger.Warn("xmcp.audit sink closed; emitting fallback log",
			slog.String("request_id", event.RequestID),
			slog.String("outcome", string(event.Outcome)),
		)
		return s.fallback.Record(ctx, event)
	}
	select {
	case s.ch <- event:
		s.mu.RUnlock()
		return nil
	default:
		s.mu.RUnlock()
		s.dropped.Add(1)
		s.logger.Warn("xmcp.audit queue full; emitting fallback log",
			slog.String("request_id", event.RequestID),
			slog.String("outcome", string(event.Outcome)),
		)
		return s.fallback.Record(ctx, event)
	}
}

// Dropped returns the number of events that bypassed the queue due to overflow
// or shutdown.
func (s *AsyncAuditSink) Dropped() int64 {
	return s.dropped.Load()
}

// Close closes the queue and waits for queued events to drain until ctx expires.
func (s *AsyncAuditSink) Close(ctx context.Context) error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
	return s.runner.Close(ctx)
}

// auditCollector allows tools (such as sql_query_readonly) to report SQL and
// row statistics back to Server for the single authoritative AuditEvent.
type ctxKeyAuditCollector struct{}

type auditCollector struct {
	mu               sync.Mutex
	statementSummary string
	statementSHA256  string
	referencedTables []string
	redactedColumns  []string
	rowCount         int
	bytesOut         int
	truncated        bool
}

func withAuditCollector(ctx context.Context, c *auditCollector) context.Context {
	return context.WithValue(ctx, ctxKeyAuditCollector{}, c)
}

func auditCollectorFrom(ctx context.Context) *auditCollector {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(ctxKeyAuditCollector{}).(*auditCollector)
	return c
}

func (c *auditCollector) setSQL(summary, sha string, tables []string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.statementSummary = summary
	c.statementSHA256 = sha
	c.referencedTables = append([]string(nil), tables...)
	c.mu.Unlock()
}

func (c *auditCollector) setResult(rows, bytesOut int, truncated bool, redacted []string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.rowCount = rows
	c.bytesOut = bytesOut
	c.truncated = truncated
	c.redactedColumns = append([]string(nil), redacted...)
	c.mu.Unlock()
}
