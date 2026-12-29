---
name: gortex-3-dirs
description: "Work in the . +3 dirs area — 203 symbols across 11 files (100% cohesion)"
---

# . +3 dirs

203 symbols | 11 files | 100% cohesion

## When to Use

Use this skill when working on files in:
- ``
- `examples/audit-consumers/python_siem_consumer.py`
- `external-call::stdlib:fnmatch`
- `external-call::stdlib:httpx`
- `external-call::stdlib:requests`
- `external-call::stdlib:valkey`
- `tests/conformance/.work/conformance-suite/scripts/checkwhitespace.py`
- `tests/conformance/.work/conformance-suite/scripts/compare-results.py`
- `tests/conformance/.work/conformance-suite/scripts/conformance.py`
- `tests/conformance/.work/conformance-suite/scripts/run-test-plan.py`
- `tests/conformance/collect_failures.py`

## Key Files

| File | Symbols |
|------|---------|
| `` | replace, endswith, keys, setdefault, format, ... |
| `examples/audit-consumers/python_siem_consumer.py` | ensure_consumer_group, event, client, main, forward_to_siem |
| `external-call::stdlib:fnmatch` | fnmatch |
| `external-call::stdlib:httpx` | httpx |
| `external-call::stdlib:requests` | requests |
| `external-call::stdlib:valkey` | valkey |
| `tests/conformance/.work/conformance-suite/scripts/checkwhitespace.py` | ignore_filename, filename |
| `tests/conformance/.work/conformance-suite/scripts/compare-results.py` | color, text, log, green, text, ... |
| `tests/conformance/.work/conformance-suite/scripts/conformance.py` | variant, create_test_from_plan_with_variant, Conformance, __init__, create_test, ... |
| `tests/conformance/.work/conformance-suite/scripts/run-test-plan.py` | tab_format, plan_result, text, timestamp_filter, expected_failure, ... |
| `tests/conformance/collect_failures.py` | base, slug, main, s, path, ... |

## How to Explore

```
analyze(operation:"communities", id:"community-199")
explore(operation:"context", task:"understand . +3 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
