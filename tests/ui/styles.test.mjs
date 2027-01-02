import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cssPath = path.resolve(__dirname, "../../ui/styles.css");
const css = fs.readFileSync(cssPath, "utf8");

function getCustomProperty(source, name) {
  const match = source.match(new RegExp(`${name}\\s*:\\s*(#[0-9a-fA-F]{3,6})\\s*;`));
  assert.ok(match, `Expected custom property ${name} to be defined as a hex color`);
  return match[1];
}

function parseHex(hex) {
  let clean = hex.replace("#", "");
  if (clean.length === 3) {
    clean = clean
      .split("")
      .map((ch) => ch + ch)
      .join("");
  }
  const value = Number.parseInt(clean, 16);
  return {
    r: ((value >> 16) & 255) / 255,
    g: ((value >> 8) & 255) / 255,
    b: (value & 255) / 255,
  };
}

function relativeLuminance(hex) {
  const { r, g, b } = parseHex(hex);
  const linearize = (channel) =>
    channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b);
}

function contrastRatio(hexA, hexB) {
  const lumA = relativeLuminance(hexA);
  const lumB = relativeLuminance(hexB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

function getRuleBody(source, selector) {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = source.match(new RegExp(`(?:^|[}\\s])${escaped}\\s*\\{([^}]*)\\}`, "m"));
  assert.ok(match, `Expected CSS rule for ${selector}`);
  return match[1];
}

function getMediaBlock(source, query) {
  const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const startMatch = source.match(new RegExp(`@media\\s*\\(${escaped}\\)\\s*\\{`));
  assert.ok(startMatch, `Expected @media (${query}) block`);
  let depth = 0;
  const openIndex = startMatch.index + startMatch[0].length - 1;
  for (let i = openIndex; i < source.length; i += 1) {
    if (source[i] === "{") depth += 1;
    else if (source[i] === "}") {
      depth -= 1;
      if (depth === 0) {
        return source.slice(openIndex + 1, i);
      }
    }
  }
  assert.fail(`Unclosed @media (${query}) block`);
}

describe("Admin Console stylesheet contrast & accessibility (UX-02, UX-03)", () => {
  it("defines --accent-text and meets WCAG AA contrast ratios", () => {
    const bg = getCustomProperty(css, "--bg");
    const surface = getCustomProperty(css, "--surface");
    const surface2 = getCustomProperty(css, "--surface-2");
    const bgHover = getCustomProperty(css, "--bg-hover");
    const accent = getCustomProperty(css, "--accent");
    const accentHover = getCustomProperty(css, "--accent-hover");
    const accentText = getCustomProperty(css, "--accent-text");

    assert.equal(bg.toLowerCase(), "#09090b");
    assert.equal(surface.toLowerCase(), "#111113");
    assert.equal(surface2.toLowerCase(), "#18181b");
    assert.equal(bgHover.toLowerCase(), "#27272a");
    assert.equal(accent.toLowerCase(), "#0e7490");
    assert.equal(accentHover.toLowerCase(), "#155e75");
    assert.equal(accentText.toLowerCase(), "#22d3ee");

    assert.ok(
      contrastRatio(accentText, surface) >= 4.5,
      `Expected --accent-text on --surface >= 4.5:1, got ${contrastRatio(accentText, surface).toFixed(2)}:1`,
    );
    assert.ok(
      contrastRatio(accentText, bg) >= 4.5,
      `Expected --accent-text on --bg >= 4.5:1, got ${contrastRatio(accentText, bg).toFixed(2)}:1`,
    );
    assert.ok(
      contrastRatio("#ffffff", accent) >= 4.5,
      `Expected #ffffff on --accent >= 4.5:1, got ${contrastRatio("#ffffff", accent).toFixed(2)}:1`,
    );
    assert.ok(
      contrastRatio("#ffffff", accentHover) >= 4.5,
      `Expected #ffffff on --accent-hover >= 4.5:1, got ${contrastRatio("#ffffff", accentHover).toFixed(2)}:1`,
    );

    for (const legacy of ["#c2410c", "#9a3412", "#fb923c", "rgba(249, 115, 22"]) {
      assert.ok(!css.toLowerCase().includes(legacy), `Expected legacy accent ${legacy} to be removed`);
    }
  });

  it("uses var(--accent-text) for accent foreground text rules", () => {
    for (const selector of [".tab-btn.active", ".flow-stage-num", ".link-btn"]) {
      const body = getRuleBody(css, selector);
      assert.match(body, /color\s*:\s*var\(--accent-text\)/, `${selector} should use color: var(--accent-text)`);
      assert.doesNotMatch(body, /color\s*:\s*var\(--accent\)(?!-)/, `${selector} must not use color: var(--accent)`);
    }
    const activeNav = getRuleBody(css, ".nav-item.active");
    assert.match(activeNav, /background\s*:\s*var\(--bg-elevated\)/, ".nav-item.active should use neutral elevated background");
    assert.match(activeNav, /color\s*:\s*var\(--text-primary\)/, ".nav-item.active should use primary text color");
    assert.doesNotMatch(css, /color\s*:\s*var\(--accent\)(?!-)/, "No foreground color rule should use var(--accent)");
  });

  it("defines required utility, destructive, skip-link, backdrop, and pagination classes", () => {
    for (const selector of [
      ".btn-danger",
      ".btn-danger:hover:not(:disabled)",
      ".subtitle",
      ".skip-link",
      ".sidebar-backdrop",
      ".pagination-bar",
      ".pagination-controls",
      ".topbar-context-label",
      '[aria-busy="true"]',
    ]) {
      assert.match(
        css,
        new RegExp(`${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=[\\s,{:])`),
        `Expected selector ${selector} to be defined`,
      );
    }

    assert.match(css, /\.grid-2[\s\S]*grid-template-columns\s*:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/);
    assert.match(css, /\.form-grid[\s\S]*grid-template-columns\s*:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/);
    assert.match(css, /\.btn:disabled,\s*button:disabled\s*\{[^}]*cursor\s*:\s*not-allowed/);
    assert.match(css, /\.skip-link:focus[\s\S]*left\s*:\s*0\.75rem/);
  });

  it("fixes mobile drawer scrolling, responsive topbar clipping, and reduced motion", () => {
    const mobile900 = getMediaBlock(css, "max-width: 900px");
    assert.match(mobile900, /\.sidebar\s*\{[^}]*overflow-y\s*:\s*auto/);
    assert.match(mobile900, /\.sidebar\s*\{[^}]*overscroll-behavior\s*:\s*contain/);
    assert.match(mobile900, /\.sidebar-backdrop\.open\s*\{[^}]*display\s*:\s*block/);
    assert.match(mobile900, /\.grid-2/);
    assert.match(mobile900, /\.form-grid/);
    assert.doesNotMatch(css, /max-width\s*:\s*44px/);

    const mobile520 = getMediaBlock(css, "max-width: 520px");
    assert.match(mobile520, /\.topbar-context-label\s*\{\s*display\s*:\s*none;\s*\}/);
    assert.doesNotMatch(mobile520, /\.topbar-left\s*>\s*span:first-child/);

    const reducedMotion = getMediaBlock(css, "prefers-reduced-motion: reduce");
    assert.match(reducedMotion, /animation-duration\s*:\s*0\.01ms\s*!important/);
    assert.match(reducedMotion, /transition-duration\s*:\s*0\.01ms\s*!important/);
    assert.match(reducedMotion, /scroll-behavior\s*:\s*auto\s*!important/);
  });

  it("wires 16px inline SVG stroke icons for nav, topbar, KPIs, and Quick Endpoints", () => {
    const iconRule = getRuleBody(css, ".ui-icon");
    assert.match(iconRule, /width\s*:\s*1rem/);
    assert.match(iconRule, /height\s*:\s*1rem/);

    const htmlPath = path.resolve(__dirname, "../../ui/index.html");
    const html = fs.readFileSync(htmlPath, "utf8");
    const navButtons = [...html.matchAll(/<button[^>]*class="nav-item[^"]*"[^>]*>([\s\S]*?)<\/button>/g)];
    assert.equal(navButtons.length, 20, "Expected 20 sidebar nav items");
    for (const [, inner] of navButtons) {
      assert.match(inner, /<svg[^>]*class="ui-icon"[^>]*stroke-width="1\.5"[^>]*aria-hidden="true"/);
    }

    assert.match(
      html,
      /<button[^>]*id="devToolsToggleBtn"[^>]*>[\s\S]*?<svg[^>]*class="ui-icon"[^>]*stroke-width="1\.5"[^>]*aria-hidden="true"/,
    );
    assert.match(
      html,
      /<button[^>]*id="mobileNavToggle"[^>]*>[\s\S]*?<svg[^>]*class="ui-icon"[^>]*stroke-width="1\.5"[^>]*aria-hidden="true"/,
    );
    assert.match(
      html,
      /<button[^>]*data-action="bff-logout"[^>]*>[\s\S]*?<svg[^>]*class="ui-icon"[^>]*stroke-width="1\.5"[^>]*aria-hidden="true"/,
    );

    const kpiLabels = [...html.matchAll(/<div class="kpi-label">([\s\S]*?)<\/div>/g)];
    assert.equal(kpiLabels.length, 5, "Expected 5 KPI metric headers");
    for (const [, inner] of kpiLabels) {
      assert.match(inner, /<svg[^>]*class="ui-icon"[^>]*stroke-width="1\.5"[^>]*aria-hidden="true"/);
    }

    const appJsPath = path.resolve(__dirname, "../../ui/app.js");
    const appJs = fs.readFileSync(appJsPath, "utf8");
    assert.match(
      appJs,
      /data-copy-label="\$\{esc\(label\)\} URL"><svg[^>]*class="ui-icon"[^>]*stroke-width="1\.5"[^>]*aria-hidden="true"/,
    );
  });

  it("enforces No-Nested-Cards on KPI strip and Tenant Readiness", () => {
    const kpiGrid = getRuleBody(css, ".kpi-grid");
    assert.match(kpiGrid, /background\s*:\s*var\(--border\)/);
    assert.match(kpiGrid, /border\s*:\s*1px solid var\(--border\)/);
    assert.match(kpiGrid, /gap\s*:\s*1px\b/);

    const kpiCellMatch = css.match(/^\.kpi-card-btn\s*\{([^}]*)\}/m);
    assert.ok(kpiCellMatch, "Expected base top-level .kpi-card-btn rule");
    const kpiCell = kpiCellMatch[1];
    assert.match(kpiCell, /background\s*:\s*var\(--bg-surface\)/);
    assert.match(kpiCell, /border\s*:\s*0\b/);

    const htmlPath = path.resolve(__dirname, "../../ui/index.html");
    const html = fs.readFileSync(htmlPath, "utf8");
    const kpiButtons = [...html.matchAll(/<button[^>]*kpi-card-btn[^>]*>/g)];
    assert.equal(kpiButtons.length, 5, "Expected 5 KPI cells inside .kpi-grid");
    for (const [tag] of kpiButtons) {
      assert.doesNotMatch(tag, /class="(?:[^"]*\s)?card(?:\s[^"]*)?"/, "KPI cell must not carry .card class");
    }

    const readinessItem = getRuleBody(css, ".readiness-item");
    assert.match(readinessItem, /background\s*:\s*transparent/);
    assert.match(readinessItem, /border\s*:\s*0\b/);
  });

  it("applies tabular numerals, single-axis Quick Endpoints, and tight inline code", () => {
    const kpiValue = getRuleBody(css, ".kpi-value");
    assert.match(kpiValue, /font-variant-numeric\s*:\s*tabular-nums/);

    const tableRule = getRuleBody(css, "table");
    assert.match(tableRule, /font-variant-numeric\s*:\s*tabular-nums/);

    const codeRule = getRuleBody(css, "code");
    assert.match(codeRule, /padding\s*:\s*0\.06rem 0\.3rem/);
    assert.match(codeRule, /font-family\s*:\s*var\(--font-mono\)/);

    const rowMatch = css.match(/^\.quick-endpoint-row\s*\{([^}]*)\}/m);
    assert.ok(rowMatch, "Expected base .quick-endpoint-row rule");
    assert.match(rowMatch[1], /grid-template-columns\s*:\s*5\.5rem minmax\(0,\s*1fr\) auto/);

    const urlRule = getRuleBody(css, ".quick-endpoint-url");
    assert.match(urlRule, /font-family\s*:\s*var\(--font-mono\)/);
  });

  it("maintains Pewter Mist WCAG AA contrast and mobile cascade polish", () => {
    const muted = getCustomProperty(css, "--muted");
    assert.equal(muted.toLowerCase(), "#a1a1aa");
    for (const surfaceToken of ["--bg", "--surface", "--surface-2", "--bg-hover"]) {
      const bg = getCustomProperty(css, surfaceToken);
      const ratio = contrastRatio(muted, bg);
      assert.ok(ratio >= 4.5, `Expected --muted (${muted}) on ${surfaceToken} (${bg}) >= 4.5:1, got ${ratio.toFixed(2)}:1`);
    }

    const placeholderMatch = css.match(/input::placeholder,\s*textarea::placeholder\s*\{([^}]*)\}/);
    assert.ok(placeholderMatch, "Expected placeholder rule");
    const opacityMatch = placeholderMatch[1].match(/opacity\s*:\s*([0-9.]+)/);
    const placeholderAlpha = opacityMatch ? Number(opacityMatch[1]) : 1;
    for (const surfaceToken of ["--bg", "--surface", "--surface-2"]) {
      const bg = getCustomProperty(css, surfaceToken);
      const blend = (fgHex, alpha, bgHex) => {
        const parse = (h) => [0, 2, 4].map((i) => parseInt(h.slice(1 + i, 3 + i), 16));
        const [fr, fg, fb] = parse(fgHex);
        const [br, bgc, bb] = parse(bgHex);
        const ch = (f, b) => Math.round(f * alpha + b * (1 - alpha)).toString(16).padStart(2, "0");
        return `#${ch(fr, br)}${ch(fg, bgc)}${ch(fb, bb)}`;
      };
      const effective = blend(muted, placeholderAlpha, bg);
      const ratio = contrastRatio(effective, bg);
      assert.ok(
        ratio >= 4.5,
        `Expected placeholder (${muted} @ ${placeholderAlpha}) on ${surfaceToken} (${bg}) >= 4.5:1, got ${ratio.toFixed(2)}:1`,
      );
    }

    const baseKpiIndex = css.search(/^\.kpi-card-btn\s*\{/m);
    assert.ok(baseKpiIndex !== -1, "Expected base .kpi-card-btn rule");
    const mobileKpiAfterBase = css.slice(baseKpiIndex);
    assert.match(
      mobileKpiAfterBase,
      /@media\s*\(max-width:\s*520px\)\s*\{[\s\S]*?\.kpi-card-btn\s*\{[^}]*padding\s*:\s*0\.9rem 1rem/,
      "<= 520px .kpi-card-btn override must appear after base rule",
    );

    assert.match(
      css,
      /@media\s*\(max-width:\s*520px\)\s*\{\s*\.modal-lg\s*\{\s*width\s*:\s*100%;\s*\}\s*\}/,
      ".modal-lg should expand to full-width bottom sheet at <= 520px",
    );

    const htmlPath = path.resolve(__dirname, "../../ui/index.html");
    const html = fs.readFileSync(htmlPath, "utf8");
    assert.match(html, /href="\/styles\.css\?v=20270102"/);
    assert.doesNotMatch(html, /var\(--accent,\s*#2563eb\)/);
  });
});
