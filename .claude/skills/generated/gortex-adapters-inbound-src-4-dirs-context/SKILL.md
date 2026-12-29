---
name: gortex-adapters-inbound-src-4-dirs-context
description: "Work in the adapters-inbound/src +4 dirs · context area — 411 symbols across 13 files (77% cohesion)"
---

# adapters-inbound/src +4 dirs · context

411 symbols | 13 files | 77% cohesion

## When to Use

Use this skill when working on files in:
- `apps/bff/src/session_store.rs`
- `apps/server/src/config.rs`
- `apps/server/src/main.rs`
- `apps/server/src/state.rs`
- `crates/adapters-inbound/src/error.rs`
- `crates/adapters-inbound/src/extractors.rs`
- `crates/adapters-inbound/src/handlers/admin.rs`
- `crates/adapters-inbound/src/handlers/health.rs`
- `crates/adapters-inbound/src/handlers/registration.rs`
- `crates/adapters-inbound/src/router.rs`
- `crates/adapters-inbound/src/security.rs`
- `crates/adapters-inbound/src/templates.rs`
- `crates/application/src/admin.rs`

## Key Files

| File | Symbols |
|------|---------|
| `apps/bff/src/session_store.rs` | health_check |
| `apps/server/src/config.rs` | load, effective_master_key |
| `apps/server/src/main.rs` | url, dirs_spec, state, connect_with_retry, init_tracing, ... |
| `apps/server/src/state.rs` | FromRef |
| `crates/adapters-inbound/src/error.rs` | AppError, from, value, 0 |
| `crates/adapters-inbound/src/extractors.rs` | Rejection |
| `crates/adapters-inbound/src/handlers/admin.rs` | Json, Json, email, tags, PathParams, ... |
| `crates/adapters-inbound/src/handlers/health.rs` | readyz, State |
| `crates/adapters-inbound/src/handlers/registration.rs` | TrustedClientIp, Json, message, register_page, State, ... |
| `crates/adapters-inbound/src/router.rs` | audit_publisher, rapidoc_ui, set_user_groups, group_ids, tenant_id, ... |
| `crates/adapters-inbound/src/security.rs` | extract_auth_from_headers, SecuritySpec, state, principal, parts, ... |
| `crates/adapters-inbound/src/templates.rs` | tenant_slug, new, default, override_dir, ctx, ... |
| `crates/application/src/admin.rs` | token_contract, allowed_grants, secret_rotation_webhook_url, allowed_scopes, redirect_uris, ... |

## Entry Points

- `apps/server/src/main.rs::main`

## Connected Communities

- **application/src +20 dirs** (36 cross-edges)
- **src/postgres +8 dirs** (5 cross-edges)
- **application/src +21 dirs** (5 cross-edges)
- **adapters-inbound/src +5 dirs** (5 cross-edges)
- **application/src · builtin_flow** (3 cross-edges)
- **application/src +3 dirs · run_scheduled_sweep** (3 cross-edges)
- **application/src +3 dirs · AuditPublisher** (2 cross-edges)
- **src/postgres +11 dirs** (2 cross-edges)
- **src/models · evaluate** (2 cross-edges)
- **application/src +2 dirs** (1 cross-edges)
- **server/src** (1 cross-edges)
- **src/ports +1 dirs** (1 cross-edges)
- **server/src +2 dirs** (1 cross-edges)
- **src/workers +1 dirs** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-54")
explore(operation:"context", task:"understand adapters-inbound/src +4 dirs · context", format:"gcx")
relations(operation:"usages", target:{symbol:"apps/server/src/main.rs::main"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
