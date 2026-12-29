---
name: gortex-src-federation-2-dirs
description: "Work in the src/federation +2 dirs area — 284 symbols across 4 files (87% cohesion)"
---

# src/federation +2 dirs

284 symbols | 4 files | 87% cohesion

## When to Use

Use this skill when working on files in:
- `crates/adapters-outbound/src/federation/mod.rs`
- `crates/adapters-outbound/src/federation/xmldsig.rs`
- `crates/domain/src/models/federation.rs`
- `crates/domain/src/ports/federation.rs`

## Key Files

| File | Symbols |
|------|---------|
| `crates/adapters-outbound/src/federation/mod.rs` | expected_audiences, saml2_sp_builds_authn_request_and_parses_signed_attributes, sp_entity_id, subject_el, idp, ... |
| `crates/adapters-outbound/src/federation/xmldsig.rs` | ns, verify_saml_assertion, der_bit_string, default_sig_alg, sample_response_xml, ... |
| `crates/domain/src/models/federation.rs` | raw_response, sso_url, description, error_uri, idp_certificate_pem, ... |
| `crates/domain/src/ports/federation.rs` | assertion_id, replay_scope, SamlResponseValidationContext, expected_audiences, details, ... |

## Entry Points

- `crates/adapters-outbound/src/federation/mod.rs::saml2_sp_rejects_security_violations_fail_closed`

## Connected Communities

- **adapters-inbound/src +5 dirs** (7 cross-edges)
- **application/src +4 dirs · type_check** (4 cross-edges)
- **application/src +20 dirs** (3 cross-edges)
- **src/federation · c14n_write_element** (3 cross-edges)
- **src/postgres +8 dirs** (3 cross-edges)
- **src/federation · parse_element** (2 cross-edges)
- **src/federation · check_and_record** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-65")
explore(operation:"context", task:"understand src/federation +2 dirs", format:"gcx")
relations(operation:"usages", target:{symbol:"crates/adapters-outbound/src/federation/mod.rs::saml2_sp_rejects_security_violations_fail_closed"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
