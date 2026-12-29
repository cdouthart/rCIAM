---
name: gortex-impeccable-scripts-2-dirs
description: "Work in the impeccable/scripts +2 dirs area — 513 symbols across 5 files (91% cohesion)"
---

# impeccable/scripts +2 dirs

513 symbols | 5 files | 91% cohesion

## When to Use

Use this skill when working on files in:
- ``
- `.github/skills/impeccable/scripts/live-browser-dom.js`
- `.github/skills/impeccable/scripts/live-browser-session.js`
- `.github/skills/impeccable/scripts/live-browser.js`
- `ui/js/views/users-groups.js`

## Key Files

| File | Symbols |
|------|---------|
| `` | insertBefore, isFinite, warn, log, then, ... |
| `.github/skills/impeccable/scripts/live-browser-dom.js` | makeFrozenAnchor, defangOutsideHandlers, cloneWithoutChrome, stop, rectIsUsableAnchor, ... |
| `.github/skills/impeccable/scripts/live-browser-session.js` | mutate, saveSession, nextSteerCheckpointRevision, loadSession, clearScrollY, ... |
| `.github/skills/impeccable/scripts/live-browser.js` | hideConfigureBarTooltip, initHighlight, ensureRemovedElementStyle, showTrashTooltip, stopAgentStatusPoll, ... |
| `ui/js/views/users-groups.js` | onGroupDetailSearchInput, onClientAssignmentsSearchInput |

## Connected Communities

- **js +8 dirs** (228 cross-edges)
- **impeccable/scripts · handleManualEditActivity** (15 cross-edges)
- **impeccable/scripts · claimAndActOnAgentTarget** (11 cross-edges)
- **impeccable/scripts · ensureAcceptedDomClean** (5 cross-edges)
- **. +2 dirs** (5 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-15")
explore(operation:"context", task:"understand impeccable/scripts +2 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
