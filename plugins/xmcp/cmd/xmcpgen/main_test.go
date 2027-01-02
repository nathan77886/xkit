package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_GenerateAndCheck(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "catalog_gen.go")

	modelSrc := `package demo

type LedgerEntry struct {
	ID          int64  ` + "`gorm:\"primaryKey\"`" + `
	ReferenceID string ` + "`gorm:\"uniqueIndex\"`" + `
	Status      string ` + "`xmcp:\"enum=posted|reversed\"`" + `
}

func (LedgerEntry) TableName() string { return "ledger_entries" }
`
	modelFile := filepath.Join(dir, "ledger.go")
	if err := os.WriteFile(modelFile, []byte(modelSrc), 0o644); err != nil {
		t.Fatalf("write model: %v", err)
	}

	if err := run([]string{
		"-models", dir,
		"-out", outFile,
		"-pkg", "demo",
		"-schema", "public",
		"-strict-allowlist",
	}); err != nil {
		t.Fatalf("run generate: %v", err)
	}

	if err := run([]string{
		"-models", dir,
		"-out", outFile,
		"-pkg", "demo",
		"-schema", "public",
		"-strict-allowlist",
		"-check",
	}); err != nil {
		t.Fatalf("run -check in-sync: %v", err)
	}

	// Introduce drift and verify -check fails.
	drifted := strings.Replace(modelSrc, "posted|reversed", "posted|void", 1)
	if err := os.WriteFile(modelFile, []byte(drifted), 0o644); err != nil {
		t.Fatalf("write drifted model: %v", err)
	}
	if err := run([]string{
		"-models", dir,
		"-out", outFile,
		"-pkg", "demo",
		"-schema", "public",
		"-strict-allowlist",
		"-check",
	}); err == nil {
		t.Fatal("expected -check to fail on drift")
	}
}
