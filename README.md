# xkit

Lightweight, AI-native Go micro-kernel and modular plugin toolkit.

## Design Philosophy

- **Zero-Magic Micro-Kernel**: Root module (`github.com/nathan77886/xkit`) depends only on the Go standard library and `gopkg.in/yaml.v3`. No Web framework lock-in, no reflection routing, no DI containers, no `func init()`, and zero CGO.
- **Multi-`go.mod` Plugin Isolation**: Every infrastructure adapter lives in `plugins/<name>` with its own `go.mod`, so downstream services import only what they actually use.
- **Explicit & AI-Native**: Short files (`<= 500` LOC), focused functions (`<= 150` LOC), explicit generic registration, and a built-in static architecture guard (`cmd/archguard` & `archtest`) with Ratchet baseline support.
- **Unified Wire Contract**: Standard `code=0` JSON envelope (`xresp`), structured errors (`xerr`), bounded pagination (`xpage`, `1..200`), and `int64` minor-unit money math (`xmoney`).

## Modules

### Root Micro-Kernel (`github.com/nathan77886/xkit`)

| Package | Responsibility |
| :--- | :--- |
| `xapp` | Explicit `Module` lifecycle, signal handling, strict reverse-order graceful shutdown, `/livez` & `/readyz` |
| `xasync` | Zero-value usable bounded concurrency `Runner` with panic recovery and drain close |
| `xconfig` | Generic `Load[T]` for YAML + `<PREFIX>_*` env overrides + `Validator` hook |
| `xctx` | Typed context helpers for `RequestID`, `TraceID`, and `Identity` |
| `xlog` | `log/slog` builder + single-line masked outbound HTTP/RPC call logger |
| `xerr` / `xresp` / `xpage` | Structured errors, explicit `code=0` JSON envelope, `1..200` clamped pagination |
| `xcrypto` / `xmoney` | Constant-time HMAC-SHA256, rotatable AES-256-GCM `KeyRing`, overflow-safe `int64` minor-unit math & BPS rounding |
| `xnet/ipguard` | Zero-dependency trusted-proxy real client IP extraction (`TrustedSingleHeader` / right-to-left `X-Forwarded-For`), `/0`-free CIDR allowlist, and fail-closed HTTP `Guard` middleware |
| `mq` | Provider-neutral `Broadcast` and bounded-delivery `Queue` contracts |
| `archtest` / `cmd/archguard` | Pure-stdlib AST architectural linter with Ratchet JSON baselines |

### Opt-In Plugins (`github.com/nathan77886/xkit/plugins/*`)

| Plugin | Responsibility |
| :--- | :--- |
| `plugins/xgorm` | ConnPool-keyed context transactions, `ExecCAS`, `InChunks`, lock-free `xschema` migration & startup fingerprint verification |
| `plugins/xkv` | Mandatory `{namespace}:{env}:` prefix + positive TTL, `WithLock` (independent release budget), `WithLease`, `NonceStore`, Cache-Aside `GetOrLoad`, `CachedDocStore`, `kvtest` |
| `plugins/xnats` | Core NATS `Broadcast`, JetStream bounded-`MaxDeliver` `Queue`, deterministic `SubjectForKey`, generic `natsrpc` & `DrainGroup` |
| `plugins/xoutbox` | DB-agnostic transactional outbox `Store`, single-active `Relay` worker with exponential backoff, permanent error short-circuit (`Permanent`, `IsPermanentHTTPStatus`), and optional `DeadLetterStore` replay (`RequeueDead`) |
| `plugins/xrealtime` | Lightweight realtime `Hub` + `Session` (backpressure eviction, epoch kick, 3-phase reconnect barrier, marshal-free `NewRawFrame` & zero-copy `NewPreparedFrame` fan-out), generic `Router`, single-active `Actor`, pure `StateEngine`, `GenerationTimer`, `BoundarySink` |
| `plugins/xhttp` | Pure `net/http` generic `Registry` with Go-struct OpenAPI 3.0.3 YAML/JSON export, fail-closed `GuardChain`, `xadmin` (HS256 JWT, RBAC, RFC 6238 TOTP, async batch audit writer) |
| `plugins/xtg` | Constant-time Mini App `initData` & webhook secret verification, 64-byte budget `CallbackCodec` + `ValidateRoutes`, `EditInPlace`, hot-reloadable `BotPool` |
| `plugins/xoss` | S3 / Cloudflare R2 / MinIO object storage wrapper (`Put`, `Get`, `Delete`, `PresignPut`, `PresignGet`) |
| `plugins/xmcp` | Zero-dependency stateless MCP Streamable HTTP (`net/http`) server with trusted-proxy IP allowlist, SHA-256 API token auth, lease-owned rate/concurrency limiter, read-only SQL guard & fenced `*sql.DB` tools, static `SchemaCatalog` + `xmcpgen` AST catalog generator, startup read-only pool probe, automatic sensitive-column redaction, and structured audit sinks |

## Quickstart

```go
app := xapp.New()
app.MustRegister(myModule)
if err := app.Run(ctx); err != nil {
    log.Fatal(err)
}
```

## Development & Verification

```bash
make check
```
