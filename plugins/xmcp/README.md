# plugins/xmcp

Lightweight, zero-CGO, zero-third-party-dependency Model Context Protocol (MCP) Streamable HTTP server micro-plugin for Go 1.24+.

## Highlights

- **Standard `http.Handler`**: Mount on `/mcp` in standard `net/http` or any Go web router without dependency conflicts.
- **Fail-Closed Layered Security**:
  1. Master `Enabled` switch (`503 Service Unavailable` when off).
  2. Trusted-proxy real client IP extraction (`TrustedSingleHeader` / right-to-left `X-Forwarded-For`) and global IP/CIDR allowlist (`/0` rejected, IPv4-mapped IPv6 normalized).
  3. Constant-time SHA-256 API token authentication (`Authorization: Bearer` or `X-MCP-Token`) with disabled/revoked/expiry checks and per-principal IP allowlists.
  4. Sliding-window rate limiter + lease-owned concurrency slots (unique `slotID` prevents late release races) + periodic expired-bucket sweeping.
  5. Per-principal `AllowedTools` RBAC.
  6. Mandatory structured auditing (`SlogAuditSink` / bounded `AsyncAuditSink` on `xasync.Runner`) using cancel-detached context.
- **Typed Semantic Tools**: Generic `RegisterTool[In, Out]` with strict JSON decoding, optional `Validator`, deep recursive sensitive-key redaction (including nested structs, typed maps/slices, and `json.RawMessage`), and response size limits.
- **Read-Only SQL Guard & Fenced Tools**: Dialect-aware SQL lexer, recursive-descent `FROM`/`JOIN`/`TABLE` parser with scoped CTE tracking, write/DDL/lock/function/schema/table guards, Postgres/MySQL `READ ONLY` transaction fencing with session verification, startup `VerifyDatabaseReadOnly` pool probe, row/byte clamping, error sanitization, and static `SchemaCatalog` zero-DB metadata tools (`sql_list_tables` / `sql_describe_table`).
- **AST Catalog Generator (`xmcpgen` & `cmd/xmcpgen`)**: Pure-stdlib `go/ast` scanner for both hand-written GORM models and `gorm.io/gen` (`*.gen.go` + sidecar JSON policy) with compile-time/CI sensitive-column labeling gates and drift verification (`-check`).

## Quickstart

```go
package main

import (
	"database/sql"
	"log"
	"net/http"

	"github.com/nathan77886/xkit/plugins/xmcp"
)

func mountMCP(mux *http.ServeMux, db *sql.DB, tokenSHA256 string) error {
	auth, err := xmcp.NewStaticTokenAuthenticator([]xmcp.StaticTokenEntry{
		{
			SHA256Hex: tokenSHA256,
			Principal: xmcp.Principal{
				TokenID:     "ops-ro-1",
				TokenPrefix: "xmcp_ops",
				SubjectID:   "ops-agent",
			},
		},
	})
	if err != nil {
		return err
	}

	srv := xmcp.NewServer(xmcp.ServerConfig{
		Enabled:       true,
		ServerName:    "acme-readonly-mcp",
		Authenticator: auth,
	})
	if err := xmcp.RegisterSQLTools(srv, xmcp.SQLToolConfig{
		DB:                  db,
		Dialect:             xmcp.DialectPostgres,
		EnableMetadataTools: true,
		Policy: xmcp.SQLPolicy{
			DefaultSchema:  "public",
			BlockedSchemas: []string{"vault"},
			BlockedTables:  []string{"vault_keys"},
		},
	}); err != nil {
		return err
	}

	mux.Handle("/mcp", srv)
	log.Println("mounted /mcp")
	return nil
}
```
