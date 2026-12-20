# Admin console UX implementation plan

Source: [admin app critique](../.impeccable/critique/2026-12-19T21-29-31Z__ui-index-html.md), dated 2026-12-19. Its 14 findings cover seven P1 and seven P2 issues; it identified no P0 or P3 issues.

## Goal and boundaries

Make common tenant-administration tasks understandable without identity expertise while retaining advanced controls, current permissions, tenant isolation, and existing configuration behavior. Preserve the current visual identity; this is a refinement, not a redesign. Use progressive disclosure rather than removing professional functionality. Do not silently change security defaults or claim a setting is recommended without verifying its behavior and consequences.

The critique was based on source and static previews, not an authenticated user study. Start by reproducing findings against an isolated, authenticated test instance with representative global and tenant administrators. Adjust the plan if that evidence disproves a finding.

## Phase 0: baseline and test safety

**Command:** `/impeccable audit`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), and [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs) for inspection; the test suite may be extended in later phases.

1. Capture the sign-in, dashboard, client creation, token policy, keys, and users views in global and tenant modes. Record keyboard behavior, screen-reader labels, normal and hover contrast, and desktop and 390-by-844 viewport behavior.
2. Record current client and policy defaults, submission payloads, and key-rotation behavior before changing the interface. Check the existing user guide and actual implementation before writing security-impact explanations.
3. Use a disposable test stack, test tenants, and test credentials only. The existing [`tests/functional/run.sh`](../tests/functional/run.sh) runs `docker compose down -v`; never run it against a shared or valuable Compose project. Verify an isolated project, ports, and disposable volumes before using it. Never rotate real tenant keys for testing.
4. Identify existing API operations and permissions before planning F13 batch actions. Do not assume a bulk endpoint exists.

**Gate:** Baseline observations and test environment are recorded; no real data or shared volumes are at risk. If authenticated testing cannot be set up, record the blocker rather than treating static previews as equivalent.

## P0: blocking issues

No P0 findings were reported. If baseline verification discovers a true task-blocking issue, stop and triage it before proceeding; do not reclassify the critique's P1 findings without evidence.

## P1: major issues

### 1. Accessible forms, dialogs, and primary actions (F7, F8, F14)

**Command:** `/impeccable audit`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs).

1. Associate each affected form label with its control and audit other shared modal forms for the same pattern.
2. Implement shared accessible dialog semantics, initial focus, focus containment, Escape dismissal where safe, and focus restoration. Preserve cancellation and any existing form state.
3. Adjust primary-button foreground and background colors, including hover and focus states, while preserving the existing visual character.

**Verify before task 2:** Navigate client creation by keyboard alone; verify accessible names and dialog focus/return with a screen reader or accessibility tree. Test each modified modal's open, cancel, save, and error paths. Measure normal text contrast at least 4.5:1 in default and hover states, and verify visible keyboard focus.

### 2. Safer signing-key rotation (F9)

**Command:** `/impeccable harden`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs), [`docs/user-guide/05-security-keys-and-federation.md`](user-guide/05-security-keys-and-federation.md).

1. Before rotation, show the selected tenant and accurately describe the actual key-retirement and JWKS grace behavior, based on the implementation and configured policy.
2. Require an explicit confirmation; cancel, Escape, and dismiss must not submit a request. Handle an operation failure without implying success.
3. Update the key-management guide to match the verified behavior and new confirmation.

**Verify before task 3:** In an isolated test tenant or with an intercepted request, assert zero rotation requests on cancel and exactly one on confirmation; verify tenant identity, failure feedback, success feedback, and keyboard focus. Do not use real signing keys.

### 3. Plain-language sign-in (F2)

**Command:** `/impeccable clarify`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`docs/user-guide/01-getting-started.md`](user-guide/01-getting-started.md), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs).

1. Replace implementation-first login copy with a clear administration task for both global and tenant modes.
2. Retain accurate protocol detail in optional help or existing documentation, without making new security claims.

**Verify before task 4:** Check both entry routes, tenant-specific text, accessible sign-in button name, login error and reauthentication states, and unchanged BFF sign-in behavior.

### 4. Guided client creation with full expert control (F4)

**Commands:** `/impeccable shape`, then `/impeccable onboard`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs), [`docs/user-guide/03-applications-and-clients.md`](user-guide/03-applications-and-clients.md).

1. Map the existing create and edit fields, dependencies, defaults, and save payloads. Design a short common path with accessible, clearly labeled advanced sections.
2. Explain unfamiliar choices in context; retain every existing field and preserve conditional behavior, validation, and editability.
3. Update the guide and existing authenticated client-creation test to reflect the new interaction.

**Verify before task 5:** Create and edit both a basic client and a client using advanced options; compare submitted values with the baseline, including unchanged defaults and hidden fields. Test validation, cancellation, keyboard operation, narrow viewport, and persisted values after reload.

### 5. Comprehensible token policy (F5)

**Commands:** `/impeccable clarify`, then `/impeccable harden`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs), [`docs/user-guide/08-tokens-scopes-and-resources.md`](user-guide/08-tokens-scopes-and-resources.md).

1. Group settings by administrator goal and add accurate, concise explanations. Place advanced protocols behind accessible disclosure without changing their values.
2. Add a review step that shows pending changes and their relevant effects; preserve editing and cancellation.
3. Document the revised workflow and existing defaults, verifying any recommendations against actual behavior.

**P1 phase gate:** Test an unchanged save and a changed save, cancel the review, verify advanced values survive, and reload to confirm persistence. Run the authenticated admin UI regression suite on the isolated stack. Recheck keyboard operation, labels, contrast, login, and key-rotation cancellation before starting P2.

## P2: usability and efficiency

### 6. Task-oriented navigation and contextual help (F1, F11)

**Commands:** `/impeccable distill`, then `/impeccable clarify`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`docs/user-guide/README.md`](user-guide/README.md), relevant pages under [`docs/user-guide/`](user-guide/), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs).

1. Group common tasks and advanced configuration with familiar labels while retaining all destinations and global-only visibility rules.
2. Add concise inline help and links to the relevant user-guide tasks; retain developer references.

**Verify before task 7:** Navigate to every existing destination in both console modes, check active state and global-only restrictions, validate help links, and confirm keyboard access.

### 7. Accurate tenant dashboard and list states (F3, F10)

**Commands:** `/impeccable clarify`, then `/impeccable harden`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`docs/user-guide/01-getting-started.md`](user-guide/01-getting-started.md), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs).

1. Show an appropriate tenant-specific heading and remove or replace the misleading tenant count in tenant mode; preserve global metrics.
2. Distinguish loading, empty, filtered-empty, error, and populated list states with appropriate next actions; do not disguise failed requests as empty data.

**Verify before task 8:** Exercise both console modes and each list state with controlled responses; verify retry/error behavior, accessible status announcements, and unchanged populated results.

### 8. Responsive console (F6)

**Command:** `/impeccable adapt`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/styles.css`](../ui/styles.css), [`ui/app.js`](../ui/app.js) if navigation behavior changes, [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs).

1. Adapt navigation, top bar, forms, dialogs, and wide data tables to narrow viewports without hiding essential actions.
2. Keep tenant context and a usable keyboard-accessible navigation control visible.

**Verify before task 9:** At 390 by 844, 375 by 812, and desktop widths, check navigation, client form, policy, keys, and users. Ensure the page shell does not overflow horizontally; any necessary table scrolling must be contained and usable. Check 200% zoom, touch targets, focus, and tenant context.

### 9. Actionable tenant-attribute errors (F12)

**Command:** `/impeccable harden`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs).

1. Show malformed JSON and non-object errors beside the tenant-attributes field; associate error text with the field and focus it.
2. Preserve entered values and allow correction without reopening the form.

**Verify before task 10:** Submit invalid syntax, valid non-object JSON, and a valid object; verify inline feedback and no request for invalid input, then confirm successful correction and preserved data.

### 10. Efficient multi-user actions (F13)

**Commands:** `/impeccable shape`, then `/impeccable harden`

**Targets:** [`ui/index.html`](../ui/index.html), [`ui/app.js`](../ui/app.js), [`ui/styles.css`](../ui/styles.css), [`tests/functional/suites/02-admin-ui.test.mjs`](../tests/functional/suites/02-admin-ui.test.mjs), [`docs/user-guide/04-users-groups-and-sessions.md`](user-guide/04-users-groups-and-sessions.md). Backend API and authorization files are conditional targets to identify only if existing operations cannot safely support the chosen action.

1. Inspect available operations and select a genuinely supported common group or tag action; define per-user permissions, selection scope, partial-failure handling, and safe retry behavior.
2. Add optional selection and a review before execution. Preserve individual actions and provide per-user outcomes; never report complete success when only some updates succeeded.
3. If safe batch behavior requires an API change, specify and implement the necessary endpoint and authorization tests separately rather than assuming atomicity or bypassing existing checks.

**P2 phase gate:** Test multiple users, no selection, cancellation, permissions, partial failure, safe retry, and refresh. Re-run the admin UI regression suite in the isolated stack and recheck all P1 gates.

## P3: polish

No P3 findings were reported. Do not invent extra work; once P1 and P2 gates pass, use `/impeccable polish` for a final consistency pass without broadening the agreed scope.

**Targets:** Only the UI, tests, and guide files changed above.

**Final verification:** Run `/impeccable audit` and `/impeccable critique` against the authenticated app; compare all F1-F14 findings against this plan and record fixed, partial, or remaining issues. Run the focused existing suite with `node --test --test-concurrency=1 tests/functional/suites/02-admin-ui.test.mjs` only against the verified isolated stack and its configured test credentials. Confirm documentation matches the shipped UI, review the final diff, and report any unavailable browser, screen-reader, or environment checks explicitly.
