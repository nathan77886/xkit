package archtest

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

// Encoded forbidden tokens for public open-source repository desensitization.
var encodedDesensitizeTokens = []string{
	"dW5pZnVu",
	"bmF0aGFuLWNsdWI=",
	"bmF0aGFuY2x1Yg==",
	"dGd3cw==",
	"dGdzYWZl",
	"dGdnYW1l",
	"aHgtZ2FtZQ==",
	"aHgtYml6",
	"angtZ2FtZQ==",
	"d2FuZ2h1",
	"YmFvd2FuZw==",
	"bml4aWFuZw==",
	"eXlwYXk=",
	"a2twYXk=",
	"b2twYXk=",
	"YW5vbnk=",
	"Y2FzaGllcg==",
	"aG9uZ2Jhbw==",
	"cmVkcGFja2V0",
	"dHJvbnRyYW5zZmVy",
	"dG9udHJhbnNmZXI=",
	"dXNkdA==",
	"dHJ4",
}

func decodeForbidden(t *testing.T) []string {
	t.Helper()
	out := make([]string, 0, len(encodedDesensitizeTokens))
	for _, enc := range encodedDesensitizeTokens {
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			t.Fatalf("decode token: %v", err)
		}
		out = append(out, string(raw))
	}
	return out
}

func TestRepoSelfComplianceAndDesensitization(t *testing.T) {
	cfg := DefaultConfig("..")
	cfg.ForbiddenTokens = decodeForbidden(t)
	Check(t, cfg)
}

func TestRulesAndRatchetBaseline(t *testing.T) {
	dir := t.TempDir()
	sample := `package demo

import "time"

var globalCache = map[string]string{}

func init() {}

func bad(tx *gorm.DB) {
	_ = time.FixedZone("X", 3600)
	go func() {}()
	_ = tx.Transaction(nil)
}
`
	file := filepath.Join(dir, "bad.go")
	if err := os.WriteFile(file, []byte(sample), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	cfg := DefaultConfig(dir)
	cfg.AllowBareGo = nil
	cfg.AllowBareTx = nil
	violations, err := Run(cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(violations) < 6 {
		t.Fatalf("expected >= 6 violations, got %d: %v", len(violations), violations)
	}

	// Ratchet baseline freezes current violations -> 0 excess.
	basePath := filepath.Join(dir, "baseline.json")
	if err := WriteBaseline(basePath, BuildBaseline(violations)); err != nil {
		t.Fatalf("WriteBaseline: %v", err)
	}
	cfg.BaselinePath = basePath
	excess, err := Run(cfg)
	if err != nil {
		t.Fatalf("Run with baseline: %v", err)
	}
	if len(excess) != 0 {
		t.Fatalf("expected 0 excess violations with baseline, got %d", len(excess))
	}
}
