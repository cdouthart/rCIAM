---
name: gortex-application-src-4-dirs-type-check
description: "Work in the application/src +4 dirs · type_check area — 229 symbols across 7 files (91% cohesion)"
---

# application/src +4 dirs · type_check

229 symbols | 7 files | 91% cohesion

## When to Use

Use this skill when working on files in:
- `crates/adapters-outbound/src/crypto/mod.rs`
- `crates/adapters-outbound/src/federation/xmldsig.rs`
- `crates/application/src/cel.rs`
- `crates/application/src/contracts.rs`
- `crates/application/src/grants/assertion.rs`
- `crates/application/src/registration.rs`
- `crates/domain/src/models/token_contract.rs`

## Key Files

| File | Symbols |
|------|---------|
| `crates/adapters-outbound/src/crypto/mod.rs` | normalize_htu, raw |
| `crates/adapters-outbound/src/federation/xmldsig.rs` | s, normalize_line_endings |
| `crates/application/src/cel.rs` | ctx, op, check_string_cap, op, expected, ... |
| `crates/application/src/contracts.rs` | val, matches_claim_type, expected |
| `crates/application/src/grants/assertion.rs` | jwks, expected_issuers, verify_jwt_assertion_with_issuers, assertion, _expected_audience |
| `crates/application/src/registration.rs` | verify_token, input, verify, token, check_captcha, ... |
| `crates/domain/src/models/token_contract.rs` | Json, String, Int, ClaimType, Bool, ... |

## Connected Communities

- **application/src +20 dirs** (23 cross-edges)
- **application/src · resolve_path** (2 cross-edges)
- **src/postgres +8 dirs** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-85")
explore(operation:"context", task:"understand application/src +4 dirs · type_check", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
