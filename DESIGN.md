---
name: rCIAM Admin Console
description: High-precision dark operational console for multi-tenant OAuth 2.0 and OIDC administration.
colors:
  rust-ember: "#c2410c"
  kiln-rust: "#9a3412"
  signal-copper: "#fb923c"
  abyssal-slate: "#0b1120"
  midnight-hull: "#111827"
  slate-deck: "#1e293b"
  slate-hover: "#293548"
  steel-seam: "#263248"
  frost-white: "#f1f5f9"
  pewter-mist: "#94a3b8"
  cobalt-telemetry: "#3b82f6"
  sky-focus: "#93c5fd"
  emerald-pass: "#22c55e"
  emerald-text: "#4ade80"
  amber-caution: "#f59e0b"
  amber-text: "#fbbf24"
  crimson-alert: "#ef4444"
  crimson-hover: "#dc2626"
  crimson-text: "#fca5a5"
  crimson-inline: "#fecaca"
  toast-error-bg: "#2b1419"
  pure-white: "#ffffff"
typography:
  page-title:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "1.35rem"
    fontWeight: 700
    lineHeight: 1.5
  kpi-figure:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "1.85rem"
    fontWeight: 700
    lineHeight: 1.5
  brand-title:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "1.05rem"
    fontWeight: 700
    lineHeight: 1.5
    letterSpacing: "0.02em"
  card-title:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "1rem"
    fontWeight: 700
    lineHeight: 1.5
  body:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "0.9rem"
    fontWeight: 400
    lineHeight: 1.5
  table-header:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "0.78rem"
    fontWeight: 600
    lineHeight: 1.5
    letterSpacing: "0.04em"
  nav-section:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "0.7rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0.08em"
  badge:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 600
    lineHeight: 1.5
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "0.82rem"
    fontWeight: 400
    lineHeight: 1.45
rounded:
  code: "4px"
  control: "6px"
  brand: "7px"
  card: "8px"
  modal: "10px"
  gate: "12px"
  pill: "999px"
spacing:
  xs: "0.35rem"
  sm: "0.55rem"
  md: "0.85rem"
  lg: "1.25rem"
  xl: "1.75rem"
components:
  button-primary:
    backgroundColor: "{colors.rust-ember}"
    textColor: "{colors.pure-white}"
    rounded: "{rounded.control}"
    padding: "0.52rem 0.95rem"
  button-primary-hover:
    backgroundColor: "{colors.kiln-rust}"
  button-secondary:
    backgroundColor: "{colors.slate-deck}"
    textColor: "{colors.frost-white}"
    rounded: "{rounded.control}"
    padding: "0.52rem 0.95rem"
  button-secondary-hover:
    backgroundColor: "{colors.slate-hover}"
  button-danger:
    backgroundColor: "rgba(239, 68, 68, 0.16)"
    textColor: "{colors.crimson-text}"
    rounded: "{rounded.control}"
    padding: "0.52rem 0.95rem"
  button-danger-hover:
    backgroundColor: "{colors.crimson-hover}"
    textColor: "{colors.pure-white}"
  button-sm:
    rounded: "{rounded.control}"
    padding: "0.35rem 0.65rem"
  card:
    backgroundColor: "{colors.midnight-hull}"
    rounded: "{rounded.card}"
    padding: "1.25rem"
  input:
    backgroundColor: "{colors.abyssal-slate}"
    textColor: "{colors.frost-white}"
    rounded: "{rounded.control}"
    padding: "0.55rem 0.7rem"
  nav-item:
    textColor: "{colors.pewter-mist}"
    rounded: "{rounded.control}"
    padding: "0.55rem 0.75rem"
  nav-item-active:
    backgroundColor: "rgba(249, 115, 22, 0.14)"
    textColor: "{colors.signal-copper}"
    rounded: "{rounded.control}"
    padding: "0.55rem 0.75rem"
  badge-green:
    backgroundColor: "rgba(34, 197, 94, 0.16)"
    textColor: "{colors.emerald-text}"
    rounded: "{rounded.pill}"
    padding: "0.18rem 0.55rem"
  badge-amber:
    backgroundColor: "rgba(245, 158, 11, 0.16)"
    textColor: "{colors.amber-text}"
    rounded: "{rounded.pill}"
    padding: "0.18rem 0.55rem"
  badge-blue:
    backgroundColor: "rgba(59, 130, 246, 0.16)"
    textColor: "#60a5fa"
    rounded: "{rounded.pill}"
    padding: "0.18rem 0.55rem"
  badge-red:
    backgroundColor: "rgba(239, 68, 68, 0.16)"
    textColor: "#f87171"
    rounded: "{rounded.pill}"
    padding: "0.18rem 0.55rem"
  badge-slate:
    backgroundColor: "{colors.slate-deck}"
    textColor: "{colors.pewter-mist}"
    rounded: "{rounded.pill}"
    padding: "0.18rem 0.55rem"
---

# Design System: rCIAM Admin Console

## Overview

**Creative North Star: "The Control Room"**

The rCIAM Admin Console is designed as a calm, high-precision operational environment for tenant administrators managing security-critical OAuth 2.0 and OpenID Connect configuration. It favors scanability, predictable layout geometry, and explicit state separation over decorative flourish. Every panel reads like an instrument bay: low-glare dark surfaces carry crisp hairline rules, tabular data stays anchored inside bordered containers, and semantic color is reserved strictly for primary actions, active navigation, focus rings, and operational status.

This system intentionally stays flat, lightweight, and dependency-free in vanilla HTML, CSS, and JavaScript (`ui/styles.css`, `ui/index.html`). Visual restraint keeps dense administrative workflows—signing keys, federation dry-runs, token contracts, and authentication flows—legible during long troubleshooting sessions.

**Key Characteristics:**
- Dark three-step tonal hierarchy (`#0b1120` ground, `#111827` surface, `#1e293b` elevated surface) with `1px` steel-seam borders (`#263248`).
- Warm burnt-rust primary accent (`#c2410c`) paired with high-contrast copper text (`#fb923c`) for active navigation and links.
- System sans-serif UI typography paired with native monospace for claim keys, URLs, hex codes, and diagnostic payloads.
- Dedicated high-visibility sky-blue keyboard focus ring (`3px solid #93c5fd`, `2px` offset) across all interactive controls.
- Full `prefers-reduced-motion` support collapsing animations and transitions.

## Colors

The Forge Palette anchors the console in deep cool slate neutrals while using burnt rust for brand authority and muted status hues for operational signaling.

### Primary
- **Rust Ember** (`#c2410c`): Primary button fill and the brand monogram badge background (`brand-badge`).
- **Kiln Rust** (`#9a3412`): Hover fill for enabled primary buttons.
- **Signal Copper** (`#fb923c`): Active navigation label, active tab underline and text, link-button text, and flow stage pills.

### Neutral
- **Abyssal Slate** (`#0b1120`): Global page canvas, form input wells, flow summary insets, and dry-run diagnostic sections.
- **Midnight Hull** (`#111827`): Primary panel surface for the sidebar, topbar, cards, modals, login gate, and sticky table action column.
- **Slate Deck** (`#1e293b`): Secondary buttons, inactive-neutral chips, inline code fills, hovered table action cells, and toasts.
- **Slate Hover** (`#293548`): Hover state for secondary buttons.
- **Steel Seam** (`#263248`): Default `1px` structural border for cards, drawers, tables, inputs, modals, and dividers.
- **Frost White** (`#f1f5f9`): Primary body, heading, KPI figure, and input text.
- **Pewter Mist** (`#94a3b8`): Secondary labels, nav section eyebrows, table headers, subtitles, placeholders, and pagination text.
- **Pure White** (`#ffffff`): High-contrast text on solid primary and hovered danger buttons.

### Semantic & Telemetry
- **Cobalt Telemetry** (`#3b82f6`): Active tenant badge tint, informational flow summary boxes, and pending dry-run banners.
- **Sky Focus** (`#93c5fd`): Keyboard `:focus-visible` outline (`3px solid #93c5fd`) and skip-link border.
- **Emerald Pass** (`#22c55e`) / **Emerald Text** (`#4ade80`): Valid, active, and successful dry-run badges and banners.
- **Amber Caution** (`#f59e0b`) / **Amber Text** (`#fbbf24`): Warning badges and caution dry-run diagnostic banners.
- **Crimson Alert** (`#ef4444`) / **Crimson Hover** (`#dc2626`) / **Crimson Text** (`#fca5a5`) / **Crimson Inline** (`#fecaca`): Destructive actions, invalid field borders (`aria-invalid="true"`), inline field errors, error banners, and `#2b1419` error toasts.

### Named Rules
**The Forge Accent Rule.** Reserve Rust Ember (`#c2410c`) and Signal Copper (`#fb923c`) for the brand badge, primary CTAs, active navigation/tab state, and inline links; never use them for passive card fills or error states.

**The Focus-Ring Separation Rule.** Keyboard focus always renders in Sky Focus (`#93c5fd`, `3px` solid, `2px` offset) so focus remains unmistakable against both Rust Ember primary buttons and Midnight Hull dark surfaces.

## Typography

**Body / UI Font:** `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif` — native system stack for instant rendering, zero external font fetches, and crisp legibility at dense administrative sizes.

**Mono Font:** `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace` — used for inline `<code>` tags, color hex inputs, IdP attribute mapping rows, and dry-run diagnostic JSON/text blocks.

### Hierarchy
- **KPI Figure** (`700`, `1.85rem`, `1.5` line-height): Numeric dashboard summary counts inside `.kpi-grid` cards.
- **Page Title** (`700`, `1.35rem`, `1.5` line-height): View header `h2` at the top of each admin workspace.
- **Brand Title** (`700`, `1.05rem`, `0.02em` tracking): Sidebar and login gate title (`rCIAM Admin` / `Global Admin Console`).
- **Card / Flow Title** (`700`, `1rem`, `1.5` line-height): Section headings inside cards, modals, and authentication flow cards.
- **Body / Controls** (`400`–`600`, `0.875rem`–`0.9rem`, `1.5` line-height): Navigation items, form inputs, buttons, and table cells.
- **Table Header** (`600`, `0.78rem`, `0.04em` tracking, uppercase): Column headers and dry-run key-value labels.
- **Badge / Chip** (`600`, `0.75rem`): Pill status indicators and flow stage counters.
- **Nav Section Eyebrow** (`400`, `0.7rem`, `0.08em` tracking, uppercase): Sidebar group headings (`Overview`, `Identity & Access`, `Security & Federation`, `Customization`, `Platform`).
- **Mono Code** (`400`, `0.79rem`–`0.84rem`, `1.45` line-height): Technical identifiers, hex inputs, and scrollable dry-run code blocks (`max-height: 270px`).

## Layout

The console uses a fixed-width sidebar + fluid main shell (`display: flex; min-height: 100vh`) with a single-row sticky topbar and centered workspace container.

- **Sidebar:** `250px` fixed width on desktop, `padding: 1.25rem 0.75rem`, separated by a `1px` right border (`#263248`). Below `900px`, it transitions into an off-canvas slide-over drawer (`width: min(290px, 86vw)`) with a dimmed backdrop (`rgba(0, 0, 0, 0.55)`).
- **Topbar:** `60px` height on desktop, `padding: 0 1.75rem`, holding the mobile menu toggle, active tenant badge/switcher, and global documentation/logout actions.
- **Main Content:** Centered fluid container (`max-width: 1200px`, `width: 100%`, `padding: 1.75rem` desktop / `1rem` mobile).
- **Responsive Grid Patterns:**
  - `.kpi-grid`: `repeat(auto-fit, minmax(190px, 1fr))` (`1rem` gap); drops to 2 columns at `<= 520px`.
  - `.flow-cards-grid`: `repeat(auto-fill, minmax(340px, 1fr))` (`1rem` gap).
  - `.branding-workspace`: `minmax(0, 1.15fr) minmax(350px, 0.85fr)` (`1.25rem` gap) with a sticky preview column; stacks to 1 column at `<= 1080px`.
  - `.row-2`, `.grid-2`, `.form-grid`: 2 equal columns (`0.85rem` gap); `.row-3`: 3 equal columns; collapse to 1 column at `<= 720px` (and inside `<= 900px` mobile shell).
- **Breakpoints:** `1080px` (branding workspace stack), `900px` (mobile drawer & compact headers), `720px` (form grid stack), `640px` (IdP claim mapping row stack), `520px` (compact KPI grid, hidden secondary topbar links, bottom-sheet modal).

## Elevation & Depth

This is a **Flat & Bordered** console. Depth is established primarily through three stepped dark surfaces (`#0b1120` → `#111827` → `#1e293b`) and crisp `1px solid #263248` hairline borders rather than ambient drop shadows.

### Shadow Vocabulary
- **Sticky Action Column Edge:** `-8px 0 12px -8px rgba(0, 0, 0, 0.45)` — separates pinned right-hand table action buttons (`.actions-col`) from horizontally scrolled content.
- **Branding Preview Card:** `0 10px 25px -5px rgba(15, 23, 42, 0.1)` (overridable via `--prev-shadow`) — lifts the simulated tenant login card inside the isolated light/dark branding preview stage only.
- **Modal & Drawer Backdrops:** Flat scrim overlays (`rgba(0, 0, 0, 0.65)` for modals, `rgba(0, 0, 0, 0.55)` for mobile navigation drawer) without blur filters.

### Named Rules
**The Border-Before-Shadow Rule.** Structural separation on cards, inputs, tables, and sidebars uses `1px solid #263248` and surface stepping; reserve `box-shadow` solely for overlapping sticky columns and the isolated branding preview card.

## Shapes

Corners stay restrained and geometric to reinforce precision tooling.

- **Inline Code (`4px`):** Tight rounding on `code` snippets and inner preview mode buttons.
- **Interactive Controls (`6px`):** Standard radius for buttons, inputs, selects, textareas, nav items, skip link, inner summary boxes, and flow steps.
- **Brand Monogram (`7px`):** Square `30px × 30px` orange badge housing the lowercase `r` mark.
- **Cards & Panels (`8px`):** `--radius` token for primary cards, flow cards, dry-run sections, toasts, and disclosures.
- **Modals & Preview Stage (`10px`):** Slightly softer framing for centered dialogs and the branding preview viewport.
- **Login Gate & Bottom-Sheet Modals (`12px`):** Outer standalone authentication panel and top corners of mobile bottom-sheet modals (`<= 520px`).
- **Status Pills & Chips (`999px`):** Fully rounded capsules for semantic badges, stage numbers, and removable group/member chips.

## Components

### Buttons
Solid, compact operational triggers with crisp disabled (`opacity: 0.58`) and busy (`[aria-busy="true"]`) feedback.
- **Primary (`.btn`):** Rust Ember (`#c2410c`) fill, Pure White text, `6px` radius, `0.52rem 0.95rem` padding, weight `600`. Hover: Kiln Rust (`#9a3412`).
- **Secondary (`.btn-secondary`):** Slate Deck (`#1e293b`) fill, Frost White text, `1px solid #263248` border. Hover: `#293548`.
- **Danger (`.btn-danger`):** Translucent red fill (`rgba(239, 68, 68, 0.16)`), Crimson Text (`#fca5a5`), `1px solid rgba(239, 68, 68, 0.45)`. Hover: solid `#dc2626` with Pure White text.
- **Small (`.btn-sm`):** `0.35rem 0.65rem` padding, `0.8rem` font size; used in topbars, toolbars, and table action columns.
- **Link Button (`.link-btn`):** Borderless transparent button in Signal Copper (`#fb923c`), bold, underlined on hover.

### Navigation
Vertical left rail grouping administrative views into five semantic sections.
- **Nav Item (`.nav-item`):** Full-width left-aligned button, Pewter Mist text, `0.55rem 0.75rem` padding, `6px` radius. Hover: Slate Deck fill with Frost White text. Active (`.active`): `rgba(249, 115, 22, 0.14)` fill, Signal Copper (`#fb923c`) text, weight `600`.

### Cards & KPIs
Bordered Midnight Hull containers holding forms, tables, and summary counts.
- **Standard Card (`.card`):** `#111827` background, `1px solid #263248`, `8px` radius, `1.25rem` padding, `1.25rem` bottom margin.
- **KPI Card:** Pairs uppercase `0.8rem` Pewter Mist label with `1.85rem` bold Frost White figure.

### Inputs & Forms
Low-contrast recessed wells set directly in Abyssal Slate so fields read distinctly against Midnight Hull cards.
- **Text / Select / Textarea:** `#0b1120` background, `#f1f5f9` text, `1px solid #263248` border, `6px` radius, `0.55rem 0.7rem` padding.
- **Error State (`[aria-invalid="true"]`):** Border switches to Crimson Alert (`#ef4444`); `.field-error` renders inline in `#fecaca` (`0.82rem`, weight `600`).
- **Search Input (`.search-input`):** Capped at `260px` wide on desktop with zero top margin.

### Tables & Sticky Actions
Scrollable horizontal wrappers (`.table-wrap`) with crisp single-axis row dividers.
- **Header & Cells:** `0.75rem 0.85rem` padding, `1px solid #263248` bottom border. Headers are uppercase `0.78rem` Pewter Mist. Row hover adds subtle `rgba(255, 255, 255, 0.02)` tint.
- **Sticky Action Column (`.actions-col`):** Pinned right on Midnight Hull with `-8px 0 12px -8px rgba(0, 0, 0, 0.45)` edge shadow; switches to Slate Deck on row hover.

### Badges & Chips
Compact pill indicators conveying status and removable relationships.
- **Status Badge (`.badge`):** `999px` radius, `0.18rem 0.55rem` padding, `0.75rem` bold. Semantic variants: `green`, `amber`, `blue`, `red`, and neutral `slate`.
- **Removable Chip (`.chip-item`):** Slate Deck pill with `1px solid #263248` border and `.chip-remove` button that shifts to `#f87171` on hover.

### Banners, Toasts & Modals
Direct, unmistakable operational feedback and focused editing dialogs.
- **Error Banner (`.error-banner`):** Full-width top-of-content bar with `rgba(239, 68, 68, 0.12)` background and `1px` crimson bottom border, paired with Re-authenticate, Retry, and Dismiss actions.
- **Toast (`.toast`):** Fixed bottom-right (`1.25rem`), Slate Deck fill, `1px solid #263248`, `8px` radius. Error variant uses `#2b1419` fill, crimson border, and `#fecaca` text.
- **Modal (`.modal`):** Centered dialog (`max-width: 560px`; `.modal-lg`: `min(760px, 95vw)`), `10px` radius, `1.5rem` padding. Becomes a bottom sheet (`12px 12px 0 0`) at `<= 520px`.

### Canonical Tokens & Shared Primitives (Phase 2)
The stylesheet (`ui/styles.css`) defines canonical semantic custom properties alongside legacy hex aliases (`--bg`, `--surface`, `--accent`, `--accent-text`) so new components compose consistently without inline `style="..."` sprawl:
- **Surfaces & Borders:** `--bg-canvas`, `--bg-surface`, `--bg-elevated`, `--bg-hover`, `--border-subtle`, `--border-default`, `--border-strong`.
- **Text & Status:** `--text-primary`, `--text-secondary`, `--text-muted`, `--focus-ring`, plus `--info-*`, `--success-*`, `--warning-*`, and `--danger-*` triplets.
- **Scale:** 4px-base spacing (`--space-1`..`--space-10`), constrained type scale (`--text-2xs`..`--text-2xl`), consolidated radii (`--radius-sm`..`--radius-pill`), and functional elevation (`--shadow-sticky-col`, `--shadow-modal`).
- **Primitives:**
  - `.btn-icon` (`32×32px` ghost icon close button with `✕`) and `.btn-group` / `.actions-group` (`8px` row action spacing).
  - `.callout` (`.callout-info`, `-warning`, `-danger`, `-success`) for inline notices and warnings.
  - `.empty-state` and `.skeleton-bar` (reduced-motion safe) for empty and loading table states.
  - `.bulk-bar` (contextual multi-select actions) and `.dirty-bar` (sticky bottom unsaved-changes bar).
  - `.sub-tabs` / `.sub-tab-btn` (Clients Directory/DCR/CIMD, Scopes/Contracts, Policy tabs, Client modal tabs).
  - `.breadcrumb`, `.dropdown` / `.dropdown-menu`, `.policy-fieldset` (conditional disclosure), `.readiness-list`, `.copy-inline` / `.btn-copy-xs`, `.tc-rule-card` (labeled 2-row contract rule editor), `.flow-stage-chips`, `.contrast-grid`, and `.status-dot`.

### Branding Preview Stage (Signature Component)
Isolated live login preview (`.branding-preview-stage`) inside the Branding & Theme workspace. Uses scoped `--prev-*` CSS custom properties so tenant theme edits (centered vs. split layouts, light/dark toggle, brand logo/monogram, primary/accent colors) preview cleanly without leaking styles into the Admin Console chrome.

## Do's and Don'ts

### Do:
- **Do** use the three-step neutral hierarchy (`#0b1120` → `#111827` → `#1e293b`) with `1px solid #263248` borders to separate layout regions and form wells.
- **Do** preserve the Sky Focus outline (`3px solid #93c5fd`, `outline-offset: 2px`) on every interactive element's `:focus-visible` state.
- **Do** pair `aria-invalid="true"` with inline `.field-error` text (`#fecaca`) rather than relying on border color alone.
- **Do** keep monospace typography on claim keys, URLs, hex color inputs, inline `<code>`, and dry-run diagnostic payloads.
- **Do** isolate tenant branding preview styles inside `--prev-*` custom properties so preview themes never pollute the Admin Console.
- **Do** respect `@media (prefers-reduced-motion: reduce)` for any transition or animation added to the console.

### Don't:
- **Don't** add ambient drop shadows to standard cards, buttons, sidebars, or form fields; stick to the flat, bordered Control Room treatment.
- **Don't** use Rust Ember (`#c2410c`) for error states, destructive confirmations, or broad background fills; reserve red tokens (`#ef4444` / `#fca5a5`) for destructive and invalid states.
- **Don't** introduce external font CDN requests or CSS frameworks when extending the vanilla `ui/styles.css` system.
- **Don't** place unguarded horizontally scrolling tables without `.table-wrap` and sticky `.actions-col` controls for row actions.
- **Don't** drop mobile drawer or `<= 520px` bottom-sheet modal behaviors when modifying layout breakpoints.
