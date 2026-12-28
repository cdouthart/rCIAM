import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const uiDir = path.join(repoRoot, "ui");
const require = createRequire(import.meta.url);
const durationHelpers = require("../../ui/duration.js");

const MODULE_ORDER = [
  "js/state.js",
  "js/dom.js",
  "js/validation.js",
  "js/api.js",
  "js/modal.js",
  "js/nav.js",
  "js/views/users-groups.js",
  "js/views/auth-flows.js",
  "js/views/policy.js",
  "app.js",
];

function stripEsModuleSyntax(source) {
  return source
    .replace(/^\s*import\s+[\s\S]*?\s+from\s+["'][^"']+["'];?\s*$/gm, "")
    .replace(/^\s*import\s+["'][^"']+["'];?\s*$/gm, "")
    .replace(/^export\s+(?=(?:async\s+)?function\b|const\b|let\b|var\b|class\b)/gm, "");
}

function createFakeElement(tagName = "div", id = "") {
  const classes = new Set();
  return {
    tagName: tagName.toUpperCase(),
    id,
    value: "",
    checked: false,
    disabled: false,
    inert: false,
    textContent: "",
    innerHTML: "",
    offsetParent: {},
    style: { display: "", setProperty() {} },
    dataset: {},
    attributes: {},
    classList: {
      add(...names) { names.forEach((n) => classes.add(n)); },
      remove(...names) { names.forEach((n) => classes.delete(n)); },
      toggle(name, force) {
        if (force === undefined) {
          if (classes.has(name)) { classes.delete(name); return false; }
          classes.add(name); return true;
        }
        if (force) classes.add(name);
        else classes.delete(name);
        return Boolean(force);
      },
      contains(name) { return classes.has(name); },
    },
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return this.attributes[k] ?? null; },
    removeAttribute(k) { delete this.attributes[k]; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    addEventListener() {},
    focus() {},
  };
}

function loadContext({ hash = "" } = {}) {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, createFakeElement("div", id));
    return elements.get(id);
  };
  const navItems = ["dashboard", "users", "groups", "clients", "scopes"].map((view) => {
    const el = createFakeElement("button");
    el.dataset.view = view;
    return el;
  });
  const documentObj = {
    body: createFakeElement("body"),
    activeElement: null,
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: (sel) => (sel === ".nav-item" ? navItems : []),
    createElement: (tag) => createFakeElement(tag),
    addEventListener() {},
    removeEventListener() {},
  };
  const windowObj = {
    location: {
      origin: "https://console.example.test",
      pathname: "/",
      search: "",
      hash,
      href: `https://console.example.test/${hash}`,
      reload() {},
    },
    history: {
      replaceState(_s, _t, url) {
        windowObj.location.hash = url.startsWith("#") ? url : "";
      },
    },
    addEventListener() {},
    open() { return null; },
  };
  const ctx = vm.createContext({
    ...durationHelpers,
    rciamDuration: durationHelpers,
    console,
    URL,
    URLSearchParams,
    AbortController,
    Date,
    Math,
    JSON,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Set,
    Map,
    Error,
    RegExp,
    structuredClone,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    requestAnimationFrame: () => {},
    confirm: () => { throw new Error("native confirm() must not be called"); },
    fetch: async () => ({
      ok: false,
      status: 401,
      headers: { get: () => null },
      text: async () => "",
      json: async () => ({ authenticated: false }),
    }),
    window: windowObj,
    document: documentObj,
    navigator: { clipboard: { writeText: async () => {} } },
  });
  ctx.globalThis = ctx;

  for (const rel of MODULE_ORDER) {
    const raw = fs.readFileSync(path.join(uiDir, rel), "utf8");
    vm.runInContext(stripEsModuleSyntax(raw), ctx, { filename: `ui/${rel}` });
  }
  return { ctx, state: vm.runInContext("state", ctx), getEl, navItems, windowObj };
}

describe("UX Improvement Plan regressions & contracts", () => {
  it("syncs URL hash and highlights parent nav items for detail and sub-tab views", () => {
    const { ctx, navItems, windowObj } = loadContext();

    ctx.switchView("dcr");
    assert.equal(windowObj.location.hash, "#/clients/dcr");
    assert.equal(navItems.find((n) => n.dataset.view === "clients").classList.contains("active"), true);

    ctx.switchView("contracts");
    assert.equal(windowObj.location.hash, "#/scopes/contracts");
    assert.equal(navItems.find((n) => n.dataset.view === "scopes").classList.contains("active"), true);

    ctx.switchView("user-detail", { param: "u-123" });
    assert.equal(windowObj.location.hash, "#/users/u-123");
    assert.equal(navItems.find((n) => n.dataset.view === "users").classList.contains("active"), true);
    assert.equal(navItems.find((n) => n.dataset.view === "users").getAttribute("aria-current"), "page");

    const parsed = vm.runInContext("parseHashRoute()", ctx);
    assert.deepEqual({ ...parsed }, { view: "user-detail", param: "u-123" });
  });

  it("BRANDING_PRESET_DEFAULTS matches templates.rs BASE_HTML defaults", () => {
    const { ctx } = loadContext();
    const defaults = vm.runInContext("BRANDING_PRESET_DEFAULTS", ctx);
    assert.equal(defaults.modern.light.primary, "#2563eb");
    assert.equal(defaults.modern.light.accent, "#4f46e5");
    assert.equal(defaults.minimal.light.primary, "#18181b");
    assert.equal(defaults.corporate.light.primary, "#1e40af");
  });

  it("routes insertHookTemplate() through #confirmActionModal instead of window.confirm()", () => {
    const { ctx, state, getEl } = loadContext();
    state.activeHookStage = "pre_token_issue";
    getEl("hookEditor").value = "console.log('existing');";

    ctx.insertHookTemplate();
    assert.equal(getEl("confirmActionModal").classList.contains("open"), true);
    assert.match(getEl("confirmActionTitle").textContent, /Replace Hook Script/);
  });

  it("renders diff-based before -> after summary in openTokenPolicyReview()", () => {
    const { ctx, state, getEl } = loadContext();
    state.settings = {
      access_token_ttl_secs: 900,
      id_token_ttl_secs: 900,
      refresh_token_ttl_secs: 2592000,
      signing_key_grace_secs: 86400,
      session_max_ttl_secs: 43200,
      client_secret_rotation: { policy: "manual", grace_period_secs: 86400 },
    };
    getEl("polAccessTtl").value = "16m";
    getEl("polIdTtl").value = "15m";
    getEl("polRefreshTtl").value = "30d";
    getEl("polKeyGrace").value = "1d";
    getEl("polSessionMaxTtl").value = "12h";
    getEl("polSecRotPolicy").value = "90_days";
    getEl("polSecRotGrace").value = "12h";
    getEl("polRequirePkce").checked = false;
    getEl("polGroupsAccess").checked = true;
    getEl("polGroupsId").checked = true;

    ctx.openTokenPolicyReview();
    const html = getEl("tokenPolicyReviewSummary").innerHTML;
    assert.ok(html.includes("16m"));
    assert.ok(html.includes("Every 90 days"));
    assert.ok(html.includes("12h"));
    assert.ok(html.includes("&rarr;"));
  });

  it("renders contextual empty states for empty tables", () => {
    const { ctx, state, getEl } = loadContext();
    state.tenants = [];
    state.clients = [];
    state.groups = [];
    state.keys = [];
    state.resources = [];

    ctx.renderTenants();
    ctx.renderClients();
    ctx.renderGroups();
    ctx.renderKeys();
    ctx.renderResources();

    for (const id of ["tenantsTable", "clientsTable", "groupsTable", "keysTable", "resourcesTable"]) {
      assert.match(getEl(id).innerHTML, /class="empty-state"/, `expected empty-state in ${id}`);
    }
  });
});
