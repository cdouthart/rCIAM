# rCIAM UX & UI Improvement Plan

> **Audit Mode:** Read-only design & architecture review (no application code modified).  
> **Evaluation Standards:** `impeccable` (`critique`, `distill`, `layout` lenses) & `refactoring-ui`, aligned with [PRODUCT.md](PRODUCT.md) and [DESIGN.md](DESIGN.md) ("The Control Room" aesthetic — flat, bordered dark hierarchy in dependency-free vanilla HTML/CSS/JS).  
> **Date:** 2026-12-28

---

## Executive Summary: Top 5 Systemic Usability Bottlenecks

Since the previous critique snapshot (`.impeccable/critique/2026-12-19T21-29-31Z__ui-index-html.md`, scored **19/40**), the console has addressed several critical items: primary button contrast (`#c2410c`), focus-managed dialogs (`ui/js/modal.js` with `inert`, Escape handling, and focus trap), explicit key rotation confirmation (`#keyRotationModal`), tenant-mode dashboard scoping, and a responsive mobile drawer.

However, five **systemic** usability bottlenecks still drag down efficiency, learnability, and visual craft across the Admin Console and hosted auth pages:

1. **Navigation Overload, Protocol-First IA & Missing URL/History State (`P1`):**  
   The sidebar exposes **19 flat top-level destinations** (8 in *Identity & Access*, 6 in *Customization* — `ui/index.html:32-59`), exceeding working-memory limits (`≤4–5` items per group) and mixing high-frequency entities (*Users*, *Clients*) with low-frequency RFC policy pages (*DCR*, *CIMD*, *RFC 8707*). Meanwhile, `switchView()` (`ui/js/nav.js:14-27`) only toggles `style.display` in memory without updating `location.hash` or history — breaking Back/Forward navigation, deep-linking, refresh persistence, and clearing all `.active` nav indicators on `view-user-detail` and `view-group-detail`.

2. **Monolithic Policy & Overstuffed Modal Forms (`P1`):**  
   `#view-policies` (*Tenant Settings*) stacks **9 distinct configuration domains** inside one `<div class="card">` separated by `<hr>` dividers with a single Save button at the bottom (`ui/index.html:991-1215`). Its review modal (`openTokenPolicyReview()` in `ui/js/views/policy.js:465-527`) shows a static 14-row list that omits Token Exchange, DPoP, PAR, Grants, and Custom Attributes. Similarly, `#userModal` exposes 12 optional OIDC `profile` inputs inline before submission; `#contractModal` crams 7 unlabeled columns into a single row grid that truncates selects (`access_tol`); and `#clientModal` places the multi-tool `private_key_jwt` keygen/import block outside `<details>` inside a `560px` modal.

3. **Table Horizontal-Overflow Traps, Missing Loading/Empty States & Action Inconsistency (`P1`):**  
   `#view-clients` renders **11 columns** that overflow even at `1440px`, hiding status flags and row actions behind a horizontal scrollbar (`docs/user-guide/assets/03-clients-list.png`). Row action buttons in `renderClients()` (`ui/app.js`) are concatenated with zero gap (`Access`, `Secret Rotation`, `Edit`). None of the tables display loading skeletons during the 14-request `refreshAll()` fan-out; several tables (`tenants`, `clients`, `groups`, `keys`) render a completely blank `<tbody>` when empty; `#view-resources` styles `Delete` as `.btn-secondary` instead of `.btn-danger`; `insertHookTemplate()` uses native `window.confirm()` (`ui/app.js:1158`); and no policy/branding/hook form tracks or warns about unsaved changes.

4. **Style System Fragmentation & Inline-Style Sprawl (`P2`):**  
   There are **451 inline `style="..."` attributes** across the console (`ui/index.html`: 333, `ui/app.js`: 77, `ui/js/views/auth-flows.js`: 29, `ui/js/views/policy.js`: 6, `ui/js/views/users-groups.js`: 6) hardcoding off-scale spacing, ad-hoc font sizes (`0.72rem`–`0.95rem`), and raw hex colors (`#fbbf24`, `#fde68a`, `#93c5fd`). Three duplicate 2-column grid classes (`.row-2`, `.grid-2`, `.form-grid`) coexist with inline CSS grids; `h2` and KPI figures inherit `line-height: 1.5` without `tabular-nums`; checkbox labels wrap awkwardly around inline `<code>` tags (`docs/user-guide/assets/08-token-policy.png`); and modal close buttons inconsistently render `"X"` vs `"✕"` inside full bordered `.btn-secondary` boxes.

5. **Hosted End-User Auth UX Gaps & Branding Preview Drift (`P1`):**  
   In `crates/adapters-inbound/src/templates.rs`, `login.html` calls native `alert()` for passkey errors (lines 772, 779, 787); `mfa.html` exposes a raw editable `<input id="method" value="totp" />` field to end users; `register.html` leaks OIDC claim identifiers in labels (`First Name (given_name) *`, `Last Name (family_name) *`, `Full Name (name)`) and disables the Submit button without `aria-live` feedback. Critically, `BRANDING_PRESET_DEFAULTS` in `ui/js/state.js:90-93` (`modern.light.primary = #f97316`) **contradicts** `BASE_HTML` in `templates.rs:28-30` (`--rciam-primary: #2563eb`), so the Admin Console's Live Sign-In Preview does not match the actual hosted pages.

---

## Application Discovery & Baseline

### Surfaces Audited

| Surface | Files | Routes / Scope |
|---|---|---|
| **Admin Console SPA** | `ui/index.html` (2,426 lines), `ui/styles.css` (1,157 lines), `ui/app.js` (4,214 lines), `ui/duration.js` (292 lines), `ui/js/{api,dom,modal,nav,state,validation}.js`, `ui/js/views/{auth-flows,policy,users-groups}.js` | Served by `apps/bff/src/main.rs` at `/console`, `/t/{slug}/console`; proxied via `/bff/api/*` |
| **Hosted End-User Templates** | `crates/adapters-inbound/src/templates.rs` (1,698 lines) | 12 screens extending `base.html`: `login.html`, `identifier.html`, `register.html`, `verify_email.html`, `mfa.html`, `mfa_enroll.html`, `custom_step.html`, `consent.html`, `device.html`, `account_security.html`, `account_password.html`, `federation_dry_run_complete.html` |
| **Visual Evidence Inspected** | `docs/user-guide/assets/` | `01-dashboard-overview.png`, `03-clients-list.png`, `03-client-modal-basic.png`, `06-auth-flow-builder.png`, `07-branding-dark-split.png`, `08-token-policy.png`, `09-contract-editor-modal.png`, `09-hooks-and-apis.png` |

### Complete View & Modal Inventory (Admin Console)

- **Views (21 `.view` sections + `#loginGate`):**
  - Gate: `#loginGate`
  - Overview: `view-dashboard`
  - Identity & Access (8): `view-tenants` *(global-only)*, `view-clients`, `view-dcr`, `view-cimd`, `view-users`, `view-sessions`, `view-registration`, `view-groups`
  - Security & Federation (3): `view-keys`, `view-idps`, `view-auth-flows`
  - Customization (6): `view-branding`, `view-policies`, `view-scopes`, `view-resources`, `view-contracts`, `view-hooks`
  - Platform (1): `view-server-settings` *(global-only)*
  - Detail Sub-Views (2, hidden from nav): `view-user-detail`, `view-group-detail`
- **Modals (20 `.modal-backdrop` dialogs):**  
  `keyRotationModal`, `tokenPolicyReviewModal`, `tenantModal`, `configImportModal`, `resourceModal`, `clientModal`, `userModal`, `groupModal`, `userGroupsModal`, `clientAssignmentsModal`, `clientSecretRotationModal`, `userTagsModal`, `batchUserTagsModal`, `apiModal`, `idpModal`, `idpDryRunModal`, `contractModal`, `contractTestModal`, `authFlowModal`, `confirmActionModal`
- **Shared UI Primitives:**  
  `.sidebar`, `.topbar`, `.error-banner`, `.card`, `.kpi-grid`, `.table-wrap` / `.actions-col`, `.btn` (primary / secondary / danger / sm / `.link-btn`), `.badge` (green / amber / blue / red / slate), `.chip-item`, `.tabs` / `.tab-btn`, `.modal` / `.modal-lg`, `.toast`, `.advanced-settings`, `.review-list`, `.branding-workspace` / `.branding-preview-stage`, `.flow-card` / `.flow-stage-card`, `.dryrun-*`.

### Core User Personas & Primary Workflows

| Persona | Context | Primary Workflows | Current Friction Points |
|---|---|---|---|
| **Tenant Admin ("Jordan")** | First-time setup & day-to-day config | Create OAuth client, configure branding, enable self-registration, add external IdP | 19-item protocol-heavy nav, unguided `#view-policies` wall, branding preview mismatch |
| **Platform / Security Operator ("Alex")** | Power user managing multiple tenants | Switch tenants, rotate keys/secrets, revoke sessions, dry-run IdPs, author CEL contracts & JS hooks, import/export manifests | No URL deep-linking, 11-col client table overflow, truncated contract rule grid, no bulk-select header |
| **Accessibility-Dependent Admin ("Sam")** | Keyboard & screen-reader user | Linear Tab traversal, modal focus trap, reading inline validation errors, navigating detail views | Missing `aria-current` on detail sub-views, inline errors inconsistent (`toast()` vs `.field-error`), disabled submit without explanation |
| **End-User Identity Consumer ("Casey")** | Mobile & desktop sign-in | Password/passkey/IdP login, registration, email verification, MFA challenge/enroll, OAuth consent, device approval | Native `alert()` on passkey failure, editable `method` input on MFA, OIDC claim jargon in registration labels |

### Impeccable Heuristic Baseline (Updated Estimate)

> *Note:* Reflects code and screenshot inspection only (no live authenticated browser run in this read-only audit; deterministic `impeccable detect` binary was unavailable offline in the sandbox).

| # | Heuristic | Prior (12-19) | Current Est. | Key Remaining Gaps |
|---|---|---:|---:|---|
| 1 | Visibility of System Status | 2 | **2** | No table loading skeletons during 14-call `refreshAll()`; no unsaved-changes dirty indicator; blank empty tables |
| 2 | Match System / Real World | 1 | **2** | Protocol RFC labels in primary nav (`DCR`, `CIMD`, `RFC 8707`); `given_name`/`family_name` in end-user registration |
| 3 | User Control and Freedom | 2 | **2** | No URL hash routing / Back-Forward support; native `confirm()` in hooks; no Discard changes action |
| 4 | Consistency and Standards | 3 | **3** | Mixed `"X"`/`"✕"` modal close buttons; `btn-secondary` for Resources `Delete`; 3 duplicate 2-col grid classes |
| 5 | Error Prevention | 2 | **3** | Policy review modal only shows 14 static rows; `mfa.html` exposes editable `method` field; no dirty-form guard |
| 6 | Recognition Rather Than Recall | 2 | **2** | 19-item flat sidebar; parent nav unhighlighted on detail sub-views; `#contractModal` has unlabeled columns |
| 7 | Flexibility and Efficiency | 2 | **2** | No click-to-copy on endpoints/`kid`/ACS URLs; no Select-All on Users; no clickable KPI drill-downs |
| 8 | Aesthetic and Minimalist Design | 2 | **2** | 451 inline `style` attributes; 11-col client table noise; cramped `#contractModal` and `#userModal` |
| 9 | Error Recovery | 2 | **3** | `login.html` passkey uses `alert()`; `#userModal` & `#clientModal` validate via ephemeral `toast()` instead of inline |
| 10 | Help and Documentation | 1 | **2** | No contextual user-guide links; topbar promotes raw OpenAPI/Discovery over operator help |
| **Total** | | **19/40** | **23/40** | **Acceptable** — solid foundation, ready for systematic IA + token + flow refinement |

---

## Global Style & Token Spec (`refactoring-ui` + `DESIGN.md`)

Keep the **Control Room** identity (`#0b1120` → `#111827` → `#1e293b` dark flat/bordered surfaces, `#c2410c` Rust Ember primary, `#93c5fd` Sky Focus ring, zero external fonts/frameworks, strict isolation of `--prev-*` branding preview variables). Replace ad-hoc values with the following canonical tokens in `ui/styles.css`.

### 1. Canonical `:root` Design Tokens

```css
:root {
  /* Neutrals & Surfaces (4-step stepped depth) */
  --bg-canvas: #0b1120;      /* page ground, input wells, inset panels */
  --bg-surface: #111827;     /* sidebar, topbar, cards, modals, sticky cols */
  --bg-elevated: #1e293b;    /* secondary buttons, chips, code, toasts */
  --bg-hover: #293548;       /* hover state for elevated controls */

  /* Borders (2-step hairline hierarchy) */
  --border-subtle: #1e293b;  /* inner dividers, table row rules */
  --border-default: #263248; /* primary card/input/modal frame */
  --border-strong: #334155;  /* emphasized interactive dividers */

  /* Text Hierarchy (3-step contrast ladder, all WCAG AA on #111827) */
  --text-primary: #f1f5f9;   /* headings, values, primary copy */
  --text-secondary: #cbd5e1; /* form labels, secondary table values */
  --text-muted: #94a3b8;     /* helper copy, headers, placeholders */

  /* Brand Accent (Forge Palette) */
  --accent: #c2410c;
  --accent-hover: #9a3412;
  --accent-text: #fb923c;
  --accent-subtle: rgba(249, 115, 22, 0.14);

  /* Focus Ring (always distinct from brand orange) */
  --focus-ring: #93c5fd;

  /* Semantic Status Triplets (replaces hardcoded hex/rgba in HTML & JS) */
  --info-bg: rgba(59, 130, 246, 0.12);
  --info-border: rgba(59, 130, 246, 0.4);
  --info-text: #93c5fd;

  --success-bg: rgba(34, 197, 94, 0.12);
  --success-border: rgba(34, 197, 94, 0.4);
  --success-text: #4ade80;

  --warning-bg: rgba(245, 158, 11, 0.12);
  --warning-border: rgba(245, 158, 11, 0.45);
  --warning-text: #fbbf24;

  --danger-bg: rgba(239, 68, 68, 0.14);
  --danger-border: rgba(239, 68, 68, 0.45);
  --danger-text: #fca5a5;
  --danger-solid: #dc2626;
  --danger-toast-bg: #2b1419;

  /* Typography Scale (8-step constrained scale, replacing 15+ ad-hoc sizes) */
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;

  --text-2xs: 0.75rem;    /* 12px — eyebrows, badges, table headers */
  --text-xs: 0.8125rem;   /* 13px — helper text, meta, btn-sm, inline code */
  --text-sm: 0.875rem;    /* 14px — body, table cells, inputs, buttons */
  --text-base: 0.9375rem; /* 15px — nav items, section subtitles */
  --text-lg: 1.0625rem;   /* 17px — card & modal titles */
  --text-xl: 1.375rem;    /* 22px — page view titles (h2) */
  --text-2xl: 1.875rem;   /* 30px — KPI figures (tabular-nums) */

  /* 4px-Base Spacing Scale */
  --space-1: 0.25rem;  /* 4px */
  --space-2: 0.5rem;   /* 8px */
  --space-3: 0.75rem;  /* 12px */
  --space-4: 1rem;     /* 16px */
  --space-5: 1.25rem;  /* 20px */
  --space-6: 1.5rem;   /* 24px */
  --space-7: 1.75rem;  /* 28px */
  --space-8: 2rem;     /* 32px */
  --space-10: 2.5rem;  /* 40px */

  /* Control Sizing */
  --control-height: 2.375rem;    /* 38px */
  --control-height-sm: 1.875rem; /* 30px */

  /* Radii (consolidated from 7 values to 4 + pill) */
  --radius-sm: 4px;     /* inline code, inner toggles */
  --radius-md: 6px;     /* inputs, buttons, nav items */
  --radius-lg: 8px;     /* cards, callouts, flow cards, toasts */
  --radius-xl: 12px;    /* modals, login gate */
  --radius-pill: 999px; /* badges, chips */

  /* Elevation (Flat & Bordered — shadows strictly functional) */
  --shadow-sticky-col: -8px 0 12px -8px rgba(0, 0, 0, 0.5);
  --shadow-modal: 0 20px 50px rgba(0, 0, 0, 0.55), inset 0 1px 0 rgba(255, 255, 255, 0.04);
  --scrim-modal: rgba(0, 0, 0, 0.65);
  --scrim-drawer: rgba(0, 0, 0, 0.55);
}
```

### 2. Typography & Hierarchy Refinements

- **Heading Tightening:** Set `line-height: 1.2; letter-spacing: -0.015em;` on `h2` / `.view-header h2` (`--text-xl`), `line-height: 1.3` on `h3` (`--text-lg`), and `line-height: 1.1; font-variant-numeric: tabular-nums;` on `.kpi-value` (`--text-2xl`).
- **Label Contrast Boost:** Promote form `label` color from `--text-muted` (`#94a3b8`) to `--text-secondary` (`#cbd5e1`) so labels read crisply against `#111827` cards while helper hints remain `--text-muted`.
- **Checkbox + `<code>` Alignment:** Give `.checkbox-item` `align-items: flex-start; line-height: 1.35;` and wrap text in a `<span>` so labels containing `<code>` badges (e.g., *Require PAR (reject unpushed `/authorize`)*) never wrap mid-badge.
- **Keep Legacy Aliases During Migration:** Map `--bg: var(--bg-canvas)`, `--surface: var(--bg-surface)`, `--surface-2: var(--bg-elevated)`, `--border: var(--border-default)`, `--text: var(--text-primary)`, `--muted: var(--text-muted)`, `--radius: var(--radius-lg)` so Phase 2 can migrate incrementally without regressions.

### 3. Shared UI Primitives to Standardize

| Primitive | Replaces | Specification |
|---|---|---|
| **`.btn-icon`** | Mixed `"X"` / `"✕"` `.btn-secondary.btn-sm` close buttons | `32×32px` ghost button (`background: transparent; border: 0; color: var(--text-muted);`), hover `--bg-elevated` / `--text-primary`, single `✕` glyph with `aria-label` |
| **`.btn-group` / `.actions-group`** | Adjacent unspaced `<button>` siblings in table cells & toolbars | `display: inline-flex; align-items: center; gap: var(--space-2); flex-wrap: nowrap;` |
| **`.callout`** (`.callout-info`, `-warning`, `-danger`, `-success`) | Ad-hoc inline-styled amber/blue/red `div` boxes (`#serverBaseUrlConfigNotice`, `#cGeneratedKeyBox`, `#csrRotateConfirmBox`, etc.) | `padding: var(--space-3) var(--space-4); border-radius: var(--radius-lg); border: 1px solid; border-left-width: 3px; font-size: var(--text-xs);` |
| **`.empty-state`** | Bare `<tr><td>No items.</td></tr>` and blank `<tbody>` tables | Centered container: subtle icon + concise title + 1-line explanation + optional primary CTA button |
| **`.skeleton-row` / `.table-loading`** | Blank/stale tables during `refreshAll()` | Subtle pulsing bar placeholders matching column count; honors `@media (prefers-reduced-motion: reduce)` |
| **`.dirty-bar`** | Duplicate top/bottom Save buttons on Branding & no unsaved warning on Policies/Hooks | Sticky bottom bar appearing only when form state diverges from `state.settings`, showing changed count + *Discard* + *Save Changes* |
| **`.form-grid`** (`.form-grid-3`) | Duplicate `.row-2`, `.grid-2`, `.form-grid` and inline `grid-template-columns` | Unified CSS Grid using `gap: var(--space-4);` collapsing cleanly to 1 column at `<= 720px` |
| **`.sub-tabs`** | Separate top-level nav entries for related policy pages | Compact pill/underline tab bar inside multi-section views (`Clients`, `Policies`, `Scopes & Contracts`, `Account`) |

---

## Navigation & Information Architecture Restructuring

### 1. Sidebar Consolidation (19 → 14 Top-Level Items, `≤4` per Group)

Every existing feature and API endpoint is preserved with **zero removals**. Low-frequency RFC policy views are promoted into contextual sub-tabs alongside their parent resources.

| New Group | New Sidebar Item | Absorbs / Maps From (Current) | Rationale |
|---|---|---|---|
| **Overview** | **Dashboard** | `Dashboard` | Landing overview & tenant health checklist |
| **Directory** *(4)* | **Users** | `Users` (+ `view-user-detail`) | Primary directory entity |
| | **Groups** | `Groups` (+ `view-group-detail`) | Role/membership grouping |
| | **Active Sessions** | `User Sessions` | Operational session inspection/revocation |
| | **Self-Registration** | `User Registration` | Signup & password policy |
| **Applications** *(2)* | **Clients** *(tabs: Directory · DCR · CIMD)* | `Applications / Clients` + `Dynamic Client Reg. (DCR)` + `CIMD Policy` | Removes 2 specialist RFC nav items while keeping 1-click access next to clients |
| | **Protected Resources** | `Resources (RFC 8707)` | Drops RFC number from nav label (shown as subtitle) |
| **Auth & Security** *(4)* | **Authentication Flows** | `Authentication Flows` | Login/MFA/federation orchestration |
| | **Identity Providers** | `Identity Providers` | External OIDC/SAML federation |
| | **Signing Keys** | `Signing Keys (JWKS)` | Token signing lifecycle & client key inventory |
| | **Security & Token Policy** *(tabs)* | `Tenant Settings` | Replaces monolithic 9-section scroll card |
| **Customization** *(3)* | **Branding & Theme** | `Branding & Theme` | Hosted auth visual editor |
| | **Scopes & Contracts** *(tabs: Scopes · Token Contracts)* | `Scope Management` + `Token Contracts` | Both govern issued claims/scopes |
| | **Lifecycle Hooks & APIs** | `JS Lifecycle Hooks` | External APIs + QuickJS hooks |
| **Platform** *(2, Global Admin)* | **Tenants** | `Tenants` | Multi-tenant lifecycle & import/export |
| | **Server Settings** | `Server Settings` | Instance-wide base URL & future platform config |

### 2. URL Hash Routing & Breadcrumb Hierarchy

- **Hash Sync (`ui/js/nav.js`):** Update `switchView(name, params)` to write `#/<view>` (e.g., `#/clients`, `#/clients/dcr`, `#/users/<id>`, `#/groups/<id>`, `#/policies/dpop`). Listen to `hashchange` on init so Back/Forward, page reloads, and shared links restore the exact view (and preserve query/tab state).
- **Parent Nav Highlighting:** When viewing `user-detail` or `group-detail`, keep `Users` or `Groups` `.active` with `aria-current="true"` rather than clearing the sidebar highlight.
- **Breadcrumb Bar:** Replace the ad-hoc `← Back to Users` button on detail views with a compact semantic `<nav aria-label="Breadcrumb">` (`Users / alice@example.com`).

### 3. Topbar Refinement

- Keep **Active Tenant** switcher/badge prominent on the left, paired with a compact **Global / Tenant** mode pill.
- Move `OIDC Discovery` and `OpenAPI 3.1 (RapiDoc)` into a compact **Developer Tools** dropdown/menu so the topbar stops competing with 3 equal-weight buttons on the right.
- Add the signed-in admin identity (from `/bff/me`) and a task-focused **Docs** link (pointing to `docs/user-guide/`) alongside **Sign Out**.

---

## View-by-View Recommendations

### 1. Login Gate (`#loginGate`)
- Add a subtle mode badge (*Global Admin Console* vs *Tenant Console*) and an optional collapsible `<details>` ("How admin sign-in works") for protocol context without crowding the CTA.
- Show a busy/loading state (`Redirecting…`) on `#loginGateBtn` when clicked to prevent double redirects.

### 2. Dashboard (`#view-dashboard`)
- Make each `.kpi-grid` card a clickable `<button>` / `<a href="#/...">` that drills directly into its corresponding view.
- Add `font-variant-numeric: tabular-nums` to `.kpi-value`.
- In **Quick Endpoints**, prepend the effective server base URL (when configured) and add a click-to-copy button per row with toast confirmation.
- Add a compact **Tenant Readiness** checklist card (active signing key present, at least 1 client configured, IdP/MFA status, branding customized) to guide first-time tenant setup.

### 3. Tenants (`#view-tenants` + `#tenantModal`, `#configImportModal`)
- Remove raw JSON `Attributes` column from the table (replace with an attribute-count badge, full JSON in Edit modal).
- Add sticky `.actions-col` with `.btn-group` gap and a direct **Switch** button to activate the tenant immediately.
- Consolidate **Export JSON** / **Export YAML** into a compact menu/split control and add an `.empty-state` fallback.

### 4. Applications / Clients (`#view-clients` + `#clientModal`, `#clientAssignmentsModal`, `#clientSecretRotationModal`)
- **Table Distill (11 → 6 scannable columns):**
  1. `Application` (Display name + mono `client_id` subtext)
  2. `Type & Auth` (Kind badge + auth method + key count / rotation date subtext)
  3. `Grants & Flow` (compact pills)
  4. `Resources` (policy mode badge + count)
  5. `Status` (`Enabled`/`Disabled` + `DPoP`/`No Consent`/`OBO` flags)
  6. `Actions` (sticky `.actions-col` using `.btn-group` so `Access`, `Secret Rotation`, and `Edit` have consistent spacing)
  - Move full `Scopes` and `Redirect URIs` lists out of the table into the edit modal / expandable row summary so the table fits comfortably at `1280px`–`1440px` without horizontal scroll clipping.
- **Client Modal (`#clientModal`):** Widen to `.modal-lg` (`760px`) and split into **3 tabs**: *General & Redirects*, *Credentials & Keys* (holds secret rotation & `private_key_jwt` keygen/import), and *Advanced OAuth & OBO* (resource policy, token contract, grants, DPoP, consent, OBO). Validate required fields inline before submit.
- **Secret Rotation Modal (`#clientSecretRotationModal`):** Add a warning badge when `next_rotation_at` is overdue or within 7 days. Require a confirmation checkbox ("I have copied this secret") before dismissing while `#csrRotatedSecretBox` is visible.

### 5. DCR (`#view-dcr`) & CIMD (`#view-cimd`)
- Surface as sub-tabs under **Clients**.
- Add **conditional disclosure**: when the master *Enabled* checkbox is unchecked, visually dim/collapse dependent policy fields behind a `<fieldset disabled>` or collapsible wrapper so disabled policies don't present a wall of 12 inactive controls.
- Replace space-separated free-text inputs for *Allowed Auth Methods* and *Allowed Grants* in `#view-dcr` with checkbox grids (matching `#polCimdGrantsGrid`).

### 6. Users (`#view-users`), Detail Views, Groups (`#view-groups`), & User Modal (`#userModal`)
- Add a **"Select all on page"** checkbox in the `#view-users` table header.
- Replace the permanently visible `Apply Tags to Selected` toolbar button with a **contextual bulk-action bar** that appears only when `selectedUserIds.size > 0` (showing selected count, *Apply Tags*, and *Clear Selection*).
- Truncate `User ID` UUIDs with click-to-copy (or move to `view-user-detail`) and add sticky `.actions-col`.
- In `#userModal`, move the 12 optional OIDC `profile` claim inputs into a collapsed `<details>` (*OIDC Profile Claims (optional)*) so creating a local user presents only Email, Name, Password, and Status flags by default. Move JSON/email validation from `toast()` to inline `.field-error`.
- Add loading states while `openGroupDetail()` fetches `/groups/{id}/members`.

### 7. Active User Sessions (`#view-sessions`)
- Move or pair the `Extend +1h` duration selector directly next to the row action (or inside a small extend popover) so operators don't overlook the top-right global `<select>`.
- Display relative timestamps (`5m ago`, `in 11h 40m`) with full locale/ISO timestamp in `title` tooltip.
- Add filtered count feedback (e.g., `Showing 4 of 12 sessions`).

### 8. User Registration (`#view-registration`)
- Split the single card into two focused cards: **Self-Registration & Abuse Protection** and **Password Complexity Policy**.
- Hide external CAPTCHA `Site Key` / `Secret Key` inputs when `CAPTCHA` is unchecked or provider is `builtin`.
- Dim registration restriction fields when *Self-Registration Enabled* is off.

### 9. Signing Keys (`#view-keys` + `#keyRotationModal`)
- Add `.empty-state` when zero keys exist and click-to-copy on `kid`.
- Label key status clearly (`Active — signing`, `Grace Period — verifying only`).
- Keep Tenant JWKS visually distinct from Client Credential Public Keys using clear section framing or tabs.

### 10. Identity Providers (`#view-idps` + `#idpModal`, `#idpDryRunModal`)
- Add click-to-copy for Login / ACS URLs in `#idpsTable` and sticky `.actions-col`.
- In `#idpModal`, group logout endpoints and advanced OIDC flags inside a collapsible `<details>` block and show inline `.field-error` for incomplete claim mapping rows.
- In `#idpDryRunModal`, add a visible animated spinner (respecting reduced motion) while polling is active and keep Outcome / Advice visually prioritized above raw decoded JSON/XML.

### 11. Authentication Flows (`#view-auth-flows` + `#authFlowModal`)
- Render `.flow-card-summary` as structured stage chips (`Stage 1: Password / Passkey` → `Stage 2: MFA`) instead of a single concatenated sentence.
- Make the modal header, `#afLiveSummary`, and footer sticky inside `#authFlowModal` so the live plain-English summary remains visible while scrolling through multi-stage builders.
- Show inline validation when a stage has zero active steps.

### 12. Branding & Theme (`#view-branding`)
- **Fix Preset Palette Drift:** Align `BRANDING_PRESET_DEFAULTS` in `ui/js/state.js` with `BASE_HTML` in `crates/adapters-inbound/src/templates.rs` (e.g., `modern.light.primary`: `#2563eb` vs `#f97316`, `corporate`, `minimal`) — or export a single canonical source so preview matches production.
- Remove the duplicate top + bottom Save/Reset button rows in favor of a single sticky `.dirty-bar` when edits exist.
- Add an inline **WCAG contrast ratio readout** for Primary Button (`#fff` on `primary_color`) and Body (`text_color` on `surface_color`).

### 13. Tenant Settings (`#view-policies` + `#tokenPolicyReviewModal`)
- Split the single monolithic `<div class="card">` into **5 focused in-page tabs** (or vertical sub-nav):
  1. `Tokens & Sessions` (TTLs, PKCE, groups claims, default signing/encryption algs, default contract)
  2. `Grants & Security` (OAuth grant checkboxes, DPoP RFC 9449, PAR RFC 9126)
  3. `Token Exchange (OBO)` (RFC 8693)
  4. `Secret Rotation` (tenant defaults & fallback webhook)
  5. `Custom Attributes` (JSON editor)
- **Diff-Based Review Modal:** Upgrade `openTokenPolicyReview()` to compare current form values against `state.settings` and display **only changed fields (`before → after`)** across *all* policy sections (not just a hardcoded 14-row list).
- Fix `.checkbox-item` wrapping around inline `<code>` tags.

### 14. Scopes, Resources, Token Contracts, & Lifecycle Hooks
- **Resources (`#view-resources`):** Change `Delete` button from `.btn-secondary` to `.btn-danger` (`ui/app.js:3225`); add `.btn-group` spacing and inline identifier validation.
- **Token Contracts (`#view-contracts` + `#contractModal`):** Replace the cramped 7-column unlabeled `.tc-rule-row` grid with a **labeled 2-row compact rule card**:
  - *Row 1:* Claim Name · Target · Type · Required Scope (opt) · Required checkbox
  - *Row 2:* Source Kind (`path` / `cel` / `static`) · Full-width monospace source expression · Remove `.btn-icon`
  - Make the **Attribute Mapping Assistant** collapsible (`<details>`) so the rule builder gets vertical breathing room.
- **Lifecycle Hooks (`#view-hooks` + `#apiModal`):** Replace native `confirm()` in `insertHookTemplate()` (`ui/app.js:1158`) with `confirmDestructiveAction()`. Add status dots on stage tabs (`pre_auth`, `post_auth`, `pre_token_issue`) indicating which stages have an active JS script or REST webhook, plus unsaved-changes tracking across tab switches.

### 15. Server Settings (`#view-server-settings`)
- Validate `#serverBaseUrlInput` inline (reject paths, query strings, trailing slashes) before submit.
- Render a live preview of the resulting issuer URL pattern (e.g., `https://auth.example.com/t/{slug}`).

### 16. Hosted End-User Auth & Account Templates (`crates/adapters-inbound/src/templates.rs`)
- **`login.html`:** Replace all 3 native `alert()` calls in `signInWithPasskey()` (lines 772, 779, 787) with an inline `role="alert"` error banner matching server-rendered form errors. Add a loading/disabled state during WebAuthn ceremony.
- **`mfa.html`:** Replace the raw editable `<input id="method" value="totp" />` field with `<input type="hidden">` (or a `<select>` when multiple methods are valid for the flow).
- **`register.html`:** Strip OIDC claim names from user-facing labels (`First Name (given_name) *` → `First name *`, `Last Name (family_name) *` → `Last name *`, `Full Name (name)` → `Full name (optional)`). Add `aria-live="polite"` status text explaining why the Submit button is disabled when password rules are unmet (or allow submit with inline validation focus).
- **`account_security.html` & `account_password.html`:** Add a consistent Account sub-navigation header (*Security & MFA* | *Password*) and display whether TOTP is currently enrolled.

---

## Phased Execution Roadmap

> **Test Compatibility Note:** Before renaming IDs or restructuring DOM containers in Phases 2–3, check selectors referenced by `make test-ui` and `tests/functional/suites/02-admin-ui.test.mjs` and update those tests in the same commit per `AGENTS.md`.

### Phase 1: High-Impact Quick Wins *(Low effort · Immediate clarity & safety)*

| Task | Effort | Impact | Target Files |
|---|---|---|---|
| Fix `.btn-group` gap between row action buttons (`Clients`, `Tenants`, `Groups`, `Resources`, `Sessions`, `IdPs`) | S | High | `ui/app.js`, `ui/styles.css` |
| Change Resources `Delete` button from `.btn-secondary` to `.btn-danger` | S | High | `ui/app.js` |
| Unify all modal close buttons to `.btn-icon` with `✕` and `aria-label` | S | Medium | `ui/index.html`, `ui/styles.css` |
| Replace native `confirm()` in `insertHookTemplate()` with `confirmDestructiveAction()` | S | High | `ui/app.js` |
| Replace native `alert()` in `login.html` passkey flow with inline `role="alert"` error box | S | High | `crates/adapters-inbound/src/templates.rs` |
| Replace editable `<input id="method">` in `mfa.html` with hidden input / select | S | High | `crates/adapters-inbound/src/templates.rs` |
| Clean up OIDC jargon in `register.html` labels + add `aria-live` password rule summary | S | High | `crates/adapters-inbound/src/templates.rs` |
| Sync `BRANDING_PRESET_DEFAULTS` in `ui/js/state.js` with `BASE_HTML` in `templates.rs` | S | High | `ui/js/state.js`, `crates/adapters-inbound/src/templates.rs` |
| Add contextual empty states to `tenants`, `clients`, `groups`, `keys` tables | S | Medium | `ui/app.js`, `ui/js/views/users-groups.js` |
| Add `tabular-nums` to `.kpi-value`, tighten `h2`/`h3` line-height, fix `.checkbox-item` + `<code>` wrap | S | Medium | `ui/styles.css` |
| Make Dashboard KPI cards clickable drill-downs + add click-to-copy for Quick Endpoints | S | Medium | `ui/index.html`, `ui/app.js` |

### Phase 2: Global Style & Component System *(Medium effort · Consistency & maintainability)*

| Task | Effort | Impact | Target Files |
|---|---|---|---|
| Implement canonical `:root` token system in `ui/styles.css` (with legacy aliases) | M | High | `ui/styles.css`, `DESIGN.md` |
| Add shared primitives: `.callout`, `.empty-state`, `.skeleton-row`, `.dirty-bar`, `.btn-group`, `.sub-tabs` | M | High | `ui/styles.css` |
| Consolidate `.row-2`, `.grid-2`, `.form-grid` into unified `.form-grid` | S | Medium | `ui/styles.css`, `ui/index.html` |
| Audit and migrate the 451 inline `style="..."` attributes to semantic utility/component classes | L | High | `ui/index.html`, `ui/app.js`, `ui/js/views/*.js` |
| Add table loading skeletons for `refreshAll()` and `loadGroupMembers()` | M | High | `ui/app.js`, `ui/js/views/users-groups.js` |
| Add dirty-state tracking + `.dirty-bar` for `Branding`, `Policies`, `Registration`, `DCR`, `CIMD`, and `Hooks` | M | High | `ui/js/views/policy.js`, `ui/js/state.js`, `ui/app.js` |
| Upgrade validation errors in `#userModal`, `#clientModal`, `#idpModal`, `#server-settings` to inline `.field-error` | M | Medium | `ui/index.html`, `ui/app.js`, `ui/js/views/users-groups.js` |

### Phase 3: Flow & Layout Refactors *(Higher effort · Structural UX transformation)*

| Task | Effort | Impact | Target Files |
|---|---|---|---|
| Consolidate sidebar IA (19 → 14 top-level items, `≤4`/group) with in-page sub-tabs for `DCR`/`CIMD` and `Scopes`/`Contracts` | L | High | `ui/index.html`, `ui/js/nav.js`, `ui/app.js` |
| Implement URL hash routing (`#/<view>/<id>`), `hashchange` handling, parent nav highlighting & breadcrumbs | M | High | `ui/js/nav.js`, `ui/app.js`, `ui/index.html` |
| Refactor `#view-policies` into 5 focused tabs + diff-based (`before → after`) review modal | L | High | `ui/index.html`, `ui/js/views/policy.js` |
| Distill `#view-clients` table (11 → 6 columns) & convert `#clientModal` to 3-tab `.modal-lg` | L | High | `ui/index.html`, `ui/app.js` |
| Add Select-All checkbox + contextual bulk-action bar on `#view-users`; collapse 12 OIDC profile fields in `#userModal` | M | High | `ui/index.html`, `ui/js/views/users-groups.js` |
| Refactor `#contractModal` rule rows to labeled 2-row cards + collapsible Attribute Assistant | M | High | `ui/index.html`, `ui/app.js` |
| Add conditional disclosure on `DCR`, `CIMD`, and `User Registration` (mute/collapse sub-fields when disabled) | M | Medium | `ui/index.html`, `ui/js/views/policy.js` |
| Add sticky summary header/footer & stage pill cards in `Authentication Flows` | M | Medium | `ui/index.html`, `ui/js/views/auth-flows.js`, `ui/styles.css` |
| Topbar refinement: `Developer Tools` dropdown + admin identity pill + User Guide docs link | M | Medium | `ui/index.html`, `ui/app.js` |
| Add live WCAG contrast checker to `#view-branding` | S | Medium | `ui/js/views/policy.js`, `ui/index.html` |
| Unify hosted Account sub-navigation (`account_security.html` ↔ `account_password.html`) | S | Medium | `crates/adapters-inbound/src/templates.rs` |
| Add "Copied" guard before closing secret reveal box in `#clientSecretRotationModal` | S | Medium | `ui/index.html`, `ui/app.js` |
