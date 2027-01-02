package xmcpgen

import (
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nathan77886/xkit/plugins/xmcp"
)

func TestGenerateAndVerify_HandwrittenModelsAndSensitiveGate(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "zz_xmcp_catalog_gen.go")

	// First write models with unlabeled sensitive columns -> must fail StrictSensitiveCheck.
	unsafeModel := `package models

import "time"

const tableNameOrders = "orders"

type BaseModel struct {
	ID        int64     ` + "`gorm:\"primaryKey\"`" + `
	CreatedAt time.Time ` + "`gorm:\"not null\"`" + `
}

// Customer order records.
type Order struct {
	BaseModel
	UserID          int64   ` + "`gorm:\"index:idx_user_status;not null\"`" + `
	Status          string  ` + "`gorm:\"type:varchar(32);index:idx_user_status;not null\" xmcp:\"enum=pending|paid|canceled;desc=Order status\"`" + `
	ClientIP        string  ` + "`gorm:\"type:varchar(64)\"`" + `
	CallbackURL     string  ` + "`gorm:\"type:text\"`" + `
	HTTPStatus      int     ` + "`gorm:\"not null\"`" + `
	RawJSON         *string ` + "`gorm:\"type:jsonb\"`" + `
	TokenSymbol     string  ` + "`gorm:\"type:varchar(16)\"`" + `
	APISecret       string  ` + "`gorm:\"type:text\"`" + `
	VerifyToken     string  ` + "`gorm:\"type:text\"`" + `
	CallbackRawBody string  ` + "`gorm:\"type:text\"`" + `
	TxHex           string  ` + "`gorm:\"type:text\"`" + `
	PasswordHash    string  ` + "`gorm:\"type:text\"`" + `
	IgnoredField    string  ` + "`gorm:\"-\"`" + `
}

func (Order) TableName() string { return tableNameOrders }

// xmcp:table deny desc="Internal credential store"
type APISecretStore struct {
	ID         int64  ` + "`gorm:\"primaryKey\"`" + `
	SecretData string ` + "`gorm:\"type:text\"`" + `
}

func (APISecretStore) TableName() string { return "api_secrets" }
`
	modelPath := filepath.Join(dir, "models.go")
	if err := os.WriteFile(modelPath, []byte(unsafeModel), 0o644); err != nil {
		t.Fatalf("write unsafe model: %v", err)
	}

	cfg := Config{
		ModelDirs:       []string{dir},
		OutFile:         outFile,
		PackageName:     "models",
		DefaultSchema:   "public",
		StrictAllowlist: true,
	}

	err := Generate(cfg)
	var sensErr *SensitiveCheckError
	if !errors.As(err, &sensErr) {
		t.Fatalf("expected SensitiveCheckError, got %v", err)
	}
	msg := sensErr.Error()
	for _, want := range []string{
		"orders.api_secret",
		"orders.verify_token",
		"orders.callback_raw_body",
		"orders.tx_hex",
		"orders.password_hash",
		"orders.token_symbol",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected violation %q in error:\n%s", want, msg)
		}
	}
	// Denied table columns should NOT trigger sensitive check errors.
	if strings.Contains(msg, "api_secrets.secret_data") {
		t.Fatalf("denied table column should not trigger sensitive violation:\n%s", msg)
	}

	// Now explicitly label all sensitive columns and exempt token_symbol with xmcp:"allow".
	safeModel := strings.NewReplacer(
		"TokenSymbol     string  `gorm:\"type:varchar(16)\"`",
		"TokenSymbol     string  `gorm:\"type:varchar(16)\" xmcp:\"allow\"`",
		"APISecret       string  `gorm:\"type:text\"`",
		"APISecret       string  `gorm:\"type:text\" xmcp:\"deny\"`",
		"VerifyToken     string  `gorm:\"type:text\"`",
		"VerifyToken     string  `gorm:\"type:text\" xmcp:\"deny\"`",
		"CallbackRawBody string  `gorm:\"type:text\"`",
		"CallbackRawBody string  `gorm:\"type:text\" xmcp:\"redact\"`",
		"TxHex           string  `gorm:\"type:text\"`",
		"TxHex           string  `gorm:\"type:text\" xmcp:\"redact\"`",
		"PasswordHash    string  `gorm:\"type:text\"`",
		"PasswordHash    string  `gorm:\"type:text\" xmcp:\"deny\"`",
	).Replace(unsafeModel)
	if err := os.WriteFile(modelPath, []byte(safeModel), 0o644); err != nil {
		t.Fatalf("write safe model: %v", err)
	}

	if err := Generate(cfg); err != nil {
		t.Fatalf("Generate safe model: %v", err)
	}
	firstBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}

	// Verify generated file is valid Go syntax and compiles against plugins/xmcp.
	if _, err := parser.ParseFile(token.NewFileSet(), outFile, firstBytes, parser.ParseComments); err != nil {
		t.Fatalf("generated Go syntax invalid: %v\n%s", err, string(firstBytes))
	}
	assertGeneratedFileCompiles(t, firstBytes)

	// Re-running Generate with OutFile inside ModelDirs must be byte-for-byte idempotent.
	if err := Generate(cfg); err != nil {
		t.Fatalf("second Generate: %v", err)
	}
	secondBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read second generated file: %v", err)
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Fatalf("non-deterministic generation:\n--- first ---\n%s\n--- second ---\n%s", firstBytes, secondBytes)
	}

	// Verify passes when in sync.
	if err := Verify(cfg); err != nil {
		t.Fatalf("Verify in-sync: %v", err)
	}

	// Check parsed catalog details (snake_case acronyms, indexes, ignored field, nullable).
	cat, err := Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(cat.Tables) != 2 {
		t.Fatalf("got %d tables, want 2", len(cat.Tables))
	}
	if cat.Tables[0].Name != "api_secrets" || cat.Tables[0].Access != xmcp.TableAccessDeny {
		t.Fatalf("unexpected first table (sorted): %+v", cat.Tables[0])
	}
	orders := cat.Tables[1]
	if orders.Name != "orders" || orders.Access != xmcp.TableAccessAllow || orders.Description != "Customer order records." {
		t.Fatalf("unexpected orders table: %+v", orders)
	}
	colMap := make(map[string]xmcp.ColumnMeta, len(orders.Columns))
	for _, c := range orders.Columns {
		colMap[c.Name] = c
	}
	for _, expected := range []string{"id", "user_id", "client_ip", "callback_url", "http_status", "raw_json", "token_symbol"} {
		if _, ok := colMap[expected]; !ok {
			t.Fatalf("missing expected column %q in %+v", expected, orders.Columns)
		}
	}
	if _, ok := colMap["ignored_field"]; ok {
		t.Fatal("gorm:\"-\" field should be skipped")
	}
	if !colMap["raw_json"].Nullable || colMap["user_id"].Nullable {
		t.Fatalf("unexpected nullable flags: raw_json=%v user_id=%v", colMap["raw_json"].Nullable, colMap["user_id"].Nullable)
	}
	if colMap["status"].Enum != "pending|paid|canceled" {
		t.Fatalf("unexpected status enum: %+v", colMap["status"])
	}

	// Modify model without regenerating -> Verify must report ErrCatalogDrift.
	drifted := strings.Replace(safeModel, "HTTPStatus", "HTTPCode", 1)
	if err := os.WriteFile(modelPath, []byte(drifted), 0o644); err != nil {
		t.Fatalf("write drifted model: %v", err)
	}
	if err := Verify(cfg); !errors.Is(err, ErrCatalogDrift) {
		t.Fatalf("expected ErrCatalogDrift, got %v", err)
	}
}

func TestGenerate_GormGenSidecarPolicyAndFailClosedPriority(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "catalog_gen.go")
	policyPath := filepath.Join(dir, "xmcp_policy.json")

	// Simulate gorm.io/gen output (*.gen.go) with no inline xmcp tags.
	genModel := `package model

import "gorm.io/gorm"

type Account struct {
	gorm.Model
	TenantID    string ` + "`gorm:\"column:tenant_id;uniqueIndex:uniq_tenant_ext;not null\"`" + `
	ExternalID  string ` + "`gorm:\"column:external_id;uniqueIndex:uniq_tenant_ext;not null\"`" + `
	State       string ` + "`gorm:\"column:state;type:varchar(16);not null\"`" + `
	TokenSymbol string ` + "`gorm:\"column:token_symbol;type:varchar(16)\"`" + `
	SaltValue   string ` + "`gorm:\"column:salt_value;type:text\" xmcp:\"redact\"`" + `
	CustomBlob  string ` + "`gorm:\"column:custom_blob;type:text\"`" + `
}

func (Account) TableName() string { return "accounts" }

type AuditLog struct {
	ID      int64  ` + "`gorm:\"column:id;primaryKey\"`" + `
	Payload string ` + "`gorm:\"column:payload;type:jsonb\"`" + `
}

func (AuditLog) TableName() string { return "audit_logs" }
`
	if err := os.WriteFile(filepath.Join(dir, "accounts.gen.go"), []byte(genModel), 0o644); err != nil {
		t.Fatalf("write gen model: %v", err)
	}

	sidecar := `{
  "default_schema": "public",
  "strict_allowlist": true,
  "deny_tables": ["audit_logs"],
  "table_descriptions": {
    "accounts": "Tenant account directory"
  },
  "column_policies": {
    "accounts.token_symbol": "allow",
    "accounts.salt_value": "deny"
  },
  "column_enums": {
    "accounts.state": "active|frozen|closed"
  },
  "extra_sensitive_patterns": ["*custom_blob*"]
}`
	if err := os.WriteFile(policyPath, []byte(sidecar), 0o644); err != nil {
		t.Fatalf("write sidecar policy: %v", err)
	}

	// ExtraSensitivePatterns catches unlabeled custom_blob.
	cfg := Config{
		ModelDirs:   []string{dir},
		OutFile:     outFile,
		PackageName: "model",
		PolicyFile:  policyPath,
	}
	var sensErr *SensitiveCheckError
	if err := Generate(cfg); !errors.As(err, &sensErr) || !strings.Contains(sensErr.Error(), "accounts.custom_blob") {
		t.Fatalf("expected SensitiveCheckError for accounts.custom_blob, got %v", err)
	}

	// Add Config-level ColumnPolicies for custom_blob and verify fail-closed merge:
	// inline tag was "redact", sidecar was "deny", Config says "allow" -> "deny" MUST win!
	cfg.ColumnPolicies = map[string]xmcp.ColumnAccess{
		"accounts.custom_blob": xmcp.ColumnAccessRedact,
		"accounts.salt_value":  xmcp.ColumnAccessAllow,
	}
	cat, err := Build(cfg)
	if err != nil {
		t.Fatalf("Build with sidecar + config: %v", err)
	}
	if len(cat.Tables) != 2 {
		t.Fatalf("got %d tables, want 2", len(cat.Tables))
	}
	acc := cat.Tables[0]
	if acc.Name != "accounts" || acc.Description != "Tenant account directory" {
		t.Fatalf("unexpected accounts table: %+v", acc)
	}
	if cat.Tables[1].Name != "audit_logs" || cat.Tables[1].Access != xmcp.TableAccessDeny {
		t.Fatalf("expected audit_logs denied by sidecar: %+v", cat.Tables[1])
	}

	colAccess := make(map[string]xmcp.ColumnAccess)
	for _, c := range acc.Columns {
		colAccess[c.Name] = c.Access
	}
	if colAccess["salt_value"] != xmcp.ColumnAccessDeny {
		t.Fatalf("expected fail-closed deny to override allow/redact for salt_value, got %q", colAccess["salt_value"])
	}
	if colAccess["token_symbol"] != xmcp.ColumnAccessAllow {
		t.Fatalf("expected token_symbol allowed via sidecar, got %q", colAccess["token_symbol"])
	}
	if colAccess["custom_blob"] != xmcp.ColumnAccessRedact {
		t.Fatalf("expected custom_blob redacted, got %q", colAccess["custom_blob"])
	}
	// Verify gorm.Model expansion added id, created_at, updated_at, deleted_at.
	for _, gm := range []string{"id", "created_at", "updated_at", "deleted_at"} {
		if _, ok := colAccess[gm]; !ok {
			t.Fatalf("expected gorm.Model column %q expanded", gm)
		}
	}
}

func assertGeneratedFileCompiles(t *testing.T, generated []byte) {
	t.Helper()
	xmcpDir, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("abs plugins/xmcp: %v", err)
	}
	rootDir, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("abs xkit root: %v", err)
	}

	buildDir := t.TempDir()
	goMod := "module example.com/catcheck\n\ngo 1.24.0\n\n" +
		"require (\n" +
		"\tgithub.com/nathan77886/xkit/plugins/xmcp v0.4.0\n" +
		"\tgithub.com/nathan77886/xkit v0.4.0 // indirect\n" +
		")\n\n" +
		"replace github.com/nathan77886/xkit/plugins/xmcp => " + xmcpDir + "\n" +
		"replace github.com/nathan77886/xkit => " + rootDir + "\n"
	if err := os.WriteFile(filepath.Join(buildDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write temp go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(buildDir, "catalog_gen.go"), generated, 0o644); err != nil {
		t.Fatalf("write temp catalog_gen.go: %v", err)
	}
	cmd := exec.Command("go", "build", "-mod=readonly", "./...")
	cmd.Dir = buildDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated catalog failed to compile: %v\n%s", err, string(out))
	}
}

func TestEmbeddedPrefixIgnoredEmbedAndGenericReceivers(t *testing.T) {
	dir := t.TempDir()
	src := `package models

type IgnoredEmbed struct {
	DebugSecret string
}

type InnerCred struct {
	Token string ` + "`gorm:\"type:text\"`" + `
}

type PayAuth struct {
	Secret string ` + "`gorm:\"type:text\" xmcp:\"deny\"`" + `
	Ref    string ` + "`gorm:\"index\"`" + `
}

type OuterMeta struct {
	Inner InnerCred ` + "`gorm:\"embedded;embeddedPrefix:inner_\"`" + `
}

type EmbeddedOrder struct {
	ID      int64        ` + "`gorm:\"primaryKey\"`" + `
	PayAuth              ` + "`gorm:\"embeddedPrefix:pay_\"`" + `
	Auth    PayAuth      ` + "`gorm:\"embedded;embeddedPrefix:auth_\"`" + `
	Meta    OuterMeta    ` + "`gorm:\"embedded;embeddedPrefix:outer_\"`" + `
	IgnoredEmbed         ` + "`gorm:\"-\"`" + `
}

func (EmbeddedOrder) TableName() string { return "embedded_orders" }

type GenericRecord[T any] struct {
	ID   int64  ` + "`gorm:\"primaryKey\"`" + `
	Code string ` + "`gorm:\"not null\"`" + `
}

func (*GenericRecord[T]) TableName() string { return "generic_records" }

type PairRecord[K comparable, V any] struct {
	ID int64 ` + "`gorm:\"primaryKey\"`" + `
}

func (*PairRecord[K, V]) TableName() string { return "pair_records" }
`
	if err := os.WriteFile(filepath.Join(dir, "embed.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write embed.go: %v", err)
	}

	// Unlabeled outer_inner_token must trigger StrictSensitiveCheck with full prefixed name!
	var sensErr *SensitiveCheckError
	_, err := Build(Config{ModelDirs: []string{dir}})
	if !errors.As(err, &sensErr) || !strings.Contains(sensErr.Error(), "embedded_orders.outer_inner_token") {
		t.Fatalf("expected SensitiveCheckError for embedded_orders.outer_inner_token, got %v", err)
	}

	cat, err := Build(Config{
		ModelDirs: []string{dir},
		ColumnPolicies: map[string]xmcp.ColumnAccess{
			"embedded_orders.outer_inner_token": xmcp.ColumnAccessDeny,
		},
	})
	if err != nil {
		t.Fatalf("Build with embedded prefix policy: %v", err)
	}
	if len(cat.Tables) != 3 {
		t.Fatalf("expected 3 tables (including 2 generic models), got %d: %+v", len(cat.Tables), cat.Tables)
	}

	var emb xmcp.TableMeta
	for _, tbl := range cat.Tables {
		if tbl.Name == "embedded_orders" {
			emb = tbl
		}
	}
	colAccess := make(map[string]xmcp.ColumnAccess)
	for _, c := range emb.Columns {
		colAccess[c.Name] = c.Access
	}
	for _, want := range []string{"pay_secret", "pay_ref", "auth_secret", "auth_ref", "outer_inner_token"} {
		if _, ok := colAccess[want]; !ok {
			t.Fatalf("missing expected embedded column %q in %+v", want, emb.Columns)
		}
	}
	if colAccess["pay_secret"] != xmcp.ColumnAccessDeny || colAccess["auth_secret"] != xmcp.ColumnAccessDeny {
		t.Fatalf("expected pay_secret and auth_secret denied, got %+v", colAccess)
	}
	if _, leaked := colAccess["debug_secret"]; leaked {
		t.Fatal("unnamed embedded struct with gorm:\"-\" must be skipped")
	}
}

func TestUnknownXMCPTagsAndInvalidIdentifiersFailClosed(t *testing.T) {
	dir := t.TempDir()
	badField := `package models
type Item struct {
	ID   int64  ` + "`gorm:\"primaryKey\"`" + `
	Note string ` + "`xmcp:\"denyy\"`" + `
}
func (Item) TableName() string { return "items" }
`
	if err := os.WriteFile(filepath.Join(dir, "bad_field.go"), []byte(badField), 0o644); err != nil {
		t.Fatalf("write bad_field.go: %v", err)
	}
	if _, err := Build(Config{ModelDirs: []string{dir}}); err == nil || !strings.Contains(err.Error(), "unknown xmcp tag directive") {
		t.Fatalf("expected error on unknown xmcp tag directive, got %v", err)
	}

	dir2 := t.TempDir()
	badTable := `package models
// xmcp:table bogus
type Item struct {
	ID int64 ` + "`gorm:\"primaryKey\"`" + `
}
func (Item) TableName() string { return "items" }
`
	if err := os.WriteFile(filepath.Join(dir2, "bad_table.go"), []byte(badTable), 0o644); err != nil {
		t.Fatalf("write bad_table.go: %v", err)
	}
	if _, err := Build(Config{ModelDirs: []string{dir2}}); err == nil || !strings.Contains(err.Error(), "unknown xmcp:table directive") {
		t.Fatalf("expected error on unknown xmcp:table directive, got %v", err)
	}

	dir3 := t.TempDir()
	okModel := `package models
type Item struct {
	ID int64 ` + "`gorm:\"primaryKey\"`" + `
}
func (Item) TableName() string { return "items" }
`
	if err := os.WriteFile(filepath.Join(dir3, "ok.go"), []byte(okModel), 0o644); err != nil {
		t.Fatalf("write ok.go: %v", err)
	}
	for _, badPkg := range []string{"", "123pkg", "func", "a-b"} {
		if _, err := Render(Config{ModelDirs: []string{dir3}, PackageName: badPkg}); err == nil {
			t.Fatalf("expected Render to reject invalid PackageName %q", badPkg)
		}
	}
	for _, badVar := range []string{"var", "123Catalog", "a-b"} {
		if _, err := Render(Config{ModelDirs: []string{dir3}, PackageName: "models", VarName: badVar}); err == nil {
			t.Fatalf("expected Render to reject invalid VarName %q", badVar)
		}
	}
}
