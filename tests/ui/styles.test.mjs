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
    const accent = getCustomProperty(css, "--accent");
    const accentText = getCustomProperty(css, "--accent-text");

    assert.equal(accentText.toLowerCase(), "#fb923c");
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
  });

  it("uses var(--accent-text) for accent foreground text rules", () => {
    for (const selector of [".nav-item.active", ".tab-btn.active", ".flow-stage-num", ".link-btn"]) {
      const body = getRuleBody(css, selector);
      assert.match(body, /color\s*:\s*var\(--accent-text\)/, `${selector} should use color: var(--accent-text)`);
      assert.doesNotMatch(body, /color\s*:\s*var\(--accent\)(?!-)/, `${selector} must not use color: var(--accent)`);
    }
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
});
