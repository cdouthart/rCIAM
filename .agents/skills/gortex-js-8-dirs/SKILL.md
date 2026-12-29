---
name: gortex-js-8-dirs
description: "Work in the js +8 dirs area — 647 symbols across 31 files (95% cohesion)"
---

# js +8 dirs

647 symbols | 31 files | 95% cohesion

## When to Use

Use this skill when working on files in:
- ``
- `.github/skills/impeccable/scripts/live-browser-dom.js`
- `.github/skills/impeccable/scripts/live-browser-ignores.js`
- `.github/skills/impeccable/scripts/live-browser-session.js`
- `.github/skills/impeccable/scripts/live-browser.js`
- `tests/functional/lib/browser.mjs`
- `tests/functional/lib/callbacks.mjs`
- `tests/functional/lib/config.mjs`
- `tests/functional/lib/crypto.mjs`
- `tests/functional/lib/mailpit.mjs`
- `tests/functional/suites/02-admin-ui.test.mjs`
- `tests/functional/suites/03-interactive-local-and-mfa.test.mjs`
- `tests/functional/suites/04-interactive-federation.test.mjs`
- `tests/functional/suites/05-nhi-flows.test.mjs`
- `tests/functional/suites/06-live-session.test.mjs`
- `tests/performance/load.mjs`
- `tests/ui/console-phase5.test.mjs`
- `tests/ui/styles.test.mjs`
- `tests/ui/ux-improvements.test.mjs`
- `tests/ui/xss.test.mjs`
- `ui/app.js`
- `ui/duration.js`
- `ui/js/api.js`
- `ui/js/dom.js`
- `ui/js/modal.js`
- `ui/js/nav.js`
- `ui/js/state.js`
- `ui/js/validation.js`
- `ui/js/views/auth-flows.js`
- `ui/js/views/policy.js`
- `ui/js/views/users-groups.js`

## Key Files

| File | Symbols |
|------|---------|
| `` | parseInt, from, some, split, pop, ... |
| `.github/skills/impeccable/scripts/live-browser-dom.js` | desc, syncTopLayerHost, copyTextViaSelection, hasFrameworkHmrOwnership, pickable, ... |
| `.github/skills/impeccable/scripts/live-browser-ignores.js` | globToRegex, resolveDetectIgnores, asArray, normalizeIgnoreRule, pageCandidates, ... |
| `.github/skills/impeccable/scripts/live-browser-session.js` | markHandled, safeRead, readHandledIds, readScrollY, clearHandled, ... |
| `.github/skills/impeccable/scripts/live-browser.js` | collectTextNodes, stripSvelteBlockRegions, buildTypographyModels, findProseDescription, rememberSavedParamValues, ... |
| `tests/functional/lib/browser.mjs` | close, submitLocalLogin, loginAdminBff, switchAdminTenant |
| `tests/functional/lib/callbacks.mjs` | close, startOAuthCallbackServer, escapeHtml, closeServer, listenServer, ... |
| `tests/functional/lib/config.mjs` | idpTenantUrl |
| `tests/functional/lib/crypto.mjs` | computeJwkThumbprint, encodeSamlAssertionBase64Url, base64UrlEncode, base64UrlDecode, verifyJwtWithJwks, ... |
| `tests/functional/lib/mailpit.mjs` | mailpitFetch, waitForMessage, extractEmailOtpCode, extractVerificationLink, clearMessages, ... |
| `tests/functional/suites/02-admin-ui.test.mjs` | switchConsoleView |
| `tests/functional/suites/03-interactive-local-and-mfa.test.mjs` | buildAuthorizeUrl |
| `tests/functional/suites/04-interactive-federation.test.mjs` | buildAuthorizeUrl |
| `tests/functional/suites/05-nhi-flows.test.mjs` | basicAuthHeader, postForm |
| `tests/functional/suites/06-live-session.test.mjs` | openPage |
| `tests/performance/load.mjs` | positiveInteger, request, percentile, worker, readJsonFixture, ... |
| `tests/ui/console-phase5.test.mjs` | fetchHandler, defaultFetch, appendChild, classList.contains, classList.add, ... |
| `tests/ui/styles.test.mjs` | linearize, getMediaBlock, getRuleBody, contrastRatio, relativeLuminance, ... |
| `tests/ui/ux-improvements.test.mjs` | classList.add, documentObj.createElement, classList.remove, history.pushState, classList.contains, ... |
| `tests/ui/xss.test.mjs` | windowObj.addEventListener, stripEsModuleSyntax, classList.contains, classList.remove, assertEscaped, ... |
| `ui/app.js` | populateClientSecretRotationModal, saveHooks, updateHookStageDots, toggleOidcAuthFields, discoverOidcMetadata, ... |
| `ui/duration.js` | formatDurationSecs, formatParts, parseCldrDurationToMs, parseDurationMs, parseDurationSecs, ... |
| `ui/js/api.js` | dismissErrorBanner, apiWithMeta, resolveApiUrl, api, showErrorBanner, ... |
| `ui/js/dom.js` | showTenantAttributesError, formatRelativeTime, toast, renderTableSkeleton, renderEmptyStateRow, ... |
| `ui/js/modal.js` | syncAppShellInert, runConfirmedAction, toggleMobileNavigation, registerModalCloseHook, openModal, ... |
| `ui/js/nav.js` | buildHashForView, isViewAllowedInMode, parseHashRoute, updateHashForView, switchView |
| `ui/js/state.js` | detectConsoleContext, resetTenantContextState |
| `ui/js/validation.js` | hexToPickerValue, formatSessionTs, syncWebhookSecretClearState, isValidHexColor, validateWebhookSecretRequiresUrl, ... |
| `ui/js/views/auth-flows.js` | updateFlowLiveSummary, updateStepMfaEnforcement, renderFlowBuilderStages, summarizeFlowStages, saveTenantDefaultAuthFlow, ... |
| `ui/js/views/policy.js` | cloneBaseSettings, fmtBool, opt, toggleApiAuthFields, clearAllBrandColors, ... |
| `ui/js/views/users-groups.js` | openUserDetail, clearUserSelection, openCurrentUserTags, searchClientAssignmentUsers, openGroupModal, ... |

## Connected Communities

- **impeccable/scripts +2 dirs** (59 cross-edges)
- **functional** (2 cross-edges)
- **impeccable/scripts · ensureAcceptedDomClean** (2 cross-edges)
- **. +2 dirs** (1 cross-edges)
- **js · getDurationApi** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-388")
explore(operation:"context", task:"understand js +8 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
