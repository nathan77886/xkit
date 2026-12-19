# AGENTS.md — xkit Coding & Architecture Rules

This guide governs AI agents and contributors working in `xkit` or downstream Go services built on `xkit`.

## Hard Gates (Enforced by `cmd/archguard` & CI)

1. **File & Function Size**: Keep non-test `.go` files `<= 500` lines and functions `<= 150` lines. Split by cohesive responsibility rather than creating monoliths.
2. **No `func init()`**: Register modules, routes, commands, and handlers explicitly during startup. Duplicate registrations must fail immediately.
3. **No Bare `go` Statements**: Outside `xasync`, never spawn unmanaged goroutines. Run background loops and async workers via `xasync.Runner` with graceful `Close(ctx)`.
4. **Zero CGO**: Every module must build and test cleanly with `CGO_ENABLED=0`. Never add CGO dependencies.
5. **No Package-Level Mutable Maps**: Never declare package-level `var ... = map[...]` or `sync.Map` in production code. Use `xkv` for shared state/cache/locks.
6. **No Hardcoded Timezones**: Never call `time.FixedZone`; rely on UTC / server-database timezone conventions.

## Database & Transaction Idioms (`plugins/xgorm`)

- Never pass `tx *gorm.DB` in function signatures or call `db.Transaction(...)` directly outside `xgorm`. Use `xgorm.Transaction(ctx, db, fn)` and retrieve the active handle with `xgorm.DB(ctx, db)`.
- Never use row locks (`FOR UPDATE`, `SKIP LOCKED`, `pg_advisory_lock`), `gorm.Save`, `gorm:"default:`, or physical `FOREIGN KEY` constraints.
- Use conditional atomic updates verified with `xgorm.ExecCAS`, batch reads with `xgorm.InChunks`, and lock-free `xschema.Verify` at service boot.
- Keep HTTP/RPC, Redis, and NATS calls outside DB transactions; persist reliable side effects via `plugins/xoutbox`.

## KV, Cache-Aside & Locks (`plugins/xkv`)

- Always enforce a `{namespace}:{env}:` prefix and strictly positive TTLs (`ttl > 0`).
- Use `xkv.WithLock` (releases with an independent bounded `releaseBudget`) and `xkv.WithLease` (cancels `leaseCtx` on ownership loss).
- Cache-Aside: read hits return immediately; unmarshal failures count as misses; only misses with non-error loaders write back; writes only `Delete` affected keys after DB commit.

## HTTP, Realtime & Messaging Idioms

- **HTTP (`plugins/xhttp`)**: Register routes with `xhttp.Register[Req, Resp]` on standard `net/http` so OpenAPI 3.0.3 stays generated from Go structs. Always return `xresp` with explicit `"code":0` on success. Keep `GuardChain` fail-closed.
- **Realtime (`plugins/xrealtime`)**: Keep `StateEngine` pure in-memory with zero I/O; use `Actor` + `GenerationTimer` + 3-phase `SubscribePending -> BuildSnapshot -> Activate` reconnect barrier; evict slow consumers immediately; use `NewRawFrame` (marshal-free) / `NewPreparedFrame` (zero-copy) for high-frequency WebSocket fan-out.
- **Messaging & Outbox (`plugins/xnats`, `plugins/xoutbox`)**: Always configure `mq.WithMaxDeliver(n)` (`n > 0`) on JetStream queues. Classify non-retryable outbox errors via `xoutbox.Permanent` / `xoutbox.IsPermanentHTTPStatus` (and optional `Config.IsPermanent`) to dead-letter immediately, and replay via `Relay.RequeueDead` when backed by `DeadLetterStore`.

## Verification Checklist Before Pushing

```bash
make check   # runs CGO_ENABLED=0 tests, -race tests across all modules, and archguard
```
