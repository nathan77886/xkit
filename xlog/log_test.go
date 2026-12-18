package xlog

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nathan77886/xkit/xctx"
)

func TestLogOutboundCallSingleLineAndMasking(t *testing.T) {
	var buf bytes.Buffer
	logger := New(Config{
		Level:  slog.LevelInfo,
		Format: "json",
		Writer: &buf,
	})

	ctx := xctx.WithRequestID(context.Background(), "req-99")
	LogOutboundCall(ctx, logger, CallRecord{
		Method:   "POST",
		Target:   "https://api.example.com/v1/items",
		Status:   200,
		Duration: 42 * time.Millisecond,
		Headers: map[string]string{
			"Authorization": "Bearer super-secret-jwt",
			"X-Request-ID":  "req-99",
		},
		RequestBody:  []byte(`{"user":"alice","password":"p1","nested":{"api_key":"k1"}}`),
		ResponseBody: []byte(`{"ok":true,"access_token":"tok-123"}`),
	})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected single log line, got %d: %s", len(lines), buf.String())
	}

	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("invalid json log: %v", err)
	}
	if entry["msg"] != "outbound_call" || entry["request_id"] != "req-99" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	rawLine := lines[0]
	for _, secret := range []string{"super-secret-jwt", "p1", "k1", "tok-123"} {
		if strings.Contains(rawLine, secret) {
			t.Fatalf("secret %q leaked in log: %s", secret, rawLine)
		}
	}
}
