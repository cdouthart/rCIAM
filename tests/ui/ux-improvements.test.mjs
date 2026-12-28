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
  const historyPushes = [];
  const historyReplaces = [];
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
      pushState(_s, _t, url) {
        historyPushes.push(url);
        windowObj.location.hash = url.startsWith("#") ? url : "";
      },
      replaceState(_s, _t, url) {
        historyReplaces.push(url);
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
  return { ctx, state: vm.runInContext("state", ctx), getEl, navItems, windowObj, historyPushes, historyReplaces };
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

  it("updates state.hooks.<stage>_rest and stage dots on #restHookUrl input without throwing", () => {
    const { ctx, state, getEl } = loadContext();
    state.activeHookStage = "pre_auth";
    state.hooks.pre_auth = "";
    state.hooks.pre_auth_rest = null;

    const restInput = getEl("restHookUrl");
    restInput.value = "https://hooks.example.test/pre-auth";
    restInput.closest = (sel) => (sel === "#view-hooks" ? {} : null);

    ctx.markDirtyBarForElement(restInput);
    assert.equal(state.hooks.pre_auth_rest.url, "https://hooks.example.test/pre-auth");
    assert.equal(getEl("dot-pre_auth").classList.contains("status-dot-active"), true);
    assert.equal(getEl("hooksDirtyBar").classList.contains("open"), true);

    restInput.value = "   ";
    ctx.markDirtyBarForElement(restInput);
    assert.equal(state.hooks.pre_auth_rest, null);
    assert.equal(getEl("dot-pre_auth").classList.contains("status-dot-active"), false);
  });

  it("removes .hidden when showing client secret rotation confirmation box", () => {
    const { ctx, getEl } = loadContext();
    const box = getEl("csrRotateConfirmBox");
    const btn = getEl("csrStartRotateBtn");

    ctx.hideRotateClientSecretConfirm();
    assert.equal(box.classList.contains("hidden"), true);
    assert.equal(box.style.display, "none");

    ctx.showRotateClientSecretConfirm();
    assert.equal(box.classList.contains("hidden"), false);
    assert.equal(box.style.display, "block");
    assert.equal(btn.style.display, "none");
  });

  it("restores saved hooks and clears dirty bar when discarding hooks section", () => {
    const { ctx, state, getEl } = loadContext();
    state.settings = {
      hooks: {
        pre_auth: "console.log('saved');",
        pre_auth_rest: { url: "https://saved.example.test/hook", api_name: null, timeout_ms: 2000, fail_open: false },
      },
    };
    state.activeHookStage = "pre_auth";
    state.hooks.pre_auth = "console.log('dirty');";
    state.hooks.pre_auth_rest = { url: "https://dirty.example.test/hook", api_name: null, timeout_ms: 1000, fail_open: true };
    getEl("hookEditor").value = "console.log('dirty');";
    getEl("restHookUrl").value = "https://dirty.example.test/hook";
    getEl("hooksDirtyBar").classList.add("open");

    const discardBtn = createFakeElement("button");
    discardBtn.dataset.action = "discard-policy-section";
    discardBtn.dataset.section = "hooks";
    ctx.handleDelegatedClick({ target: { closest: (sel) => (sel === "[data-action]" ? discardBtn : null) } });

    assert.equal(state.hooks.pre_auth, "console.log('saved');");
    assert.equal(state.hooks.pre_auth_rest.url, "https://saved.example.test/hook");
    assert.equal(getEl("hookEditor").value, "console.log('saved');");
    assert.equal(getEl("restHookUrl").value, "https://saved.example.test/hook");
    assert.equal(getEl("dot-pre_auth").classList.contains("status-dot-active"), true);
    assert.equal(getEl("hooksDirtyBar").classList.contains("open"), false);
  });

  it("guards clientSecretRotationModal close buttons and closeModal() until secret copied is checked", () => {
    const { ctx, getEl } = loadContext();
    const modal = getEl("clientSecretRotationModal");
    const box = getEl("csrRotatedSecretBox");
    const check = getEl("csrSecretCopiedCheck");
    const closeBtn = getEl("csrCloseBtn");
    const headerCloseBtn = getEl("csrHeaderCloseBtn");

    modal.classList.add("open");
    box.classList.remove("hidden");
    box.style.display = "block";
    check.checked = false;

    ctx.toggleCsrCloseGuard();
    assert.equal(closeBtn.disabled, true);
    assert.equal(headerCloseBtn.disabled, true);
    assert.equal(ctx.closeModal("clientSecretRotationModal"), false);
    assert.equal(modal.classList.contains("open"), true);

    check.checked = true;
    ctx.toggleCsrCloseGuard();
    assert.equal(closeBtn.disabled, false);
    assert.equal(headerCloseBtn.disabled, false);
    assert.equal(ctx.closeModal("clientSecretRotationModal"), true);
    assert.equal(modal.classList.contains("open"), false);
  });

  it("uses pushState, syncs policy tab hashes, and guards global-only views in tenant mode", () => {
    const { ctx, state, windowObj, historyPushes, historyReplaces } = loadContext();

    ctx.switchView("clients");
    ctx.switchView("users");
    assert.deepEqual(historyPushes, ["#/clients", "#/users"]);

    const tabBtn = createFakeElement("button");
    tabBtn.dataset.action = "select-policy-tab";
    tabBtn.dataset.policyTab = "rotation";
    ctx.handleDelegatedClick({ target: { closest: (sel) => (sel === "[data-action]" ? tabBtn : null) } });
    assert.equal(windowObj.location.hash, "#/policies/rotation");

    state.consoleMode = "tenant";
    windowObj.location.hash = "#/tenants";
    ctx.applyHashRoute();
    assert.equal(state.activeView, "dashboard");
    assert.equal(windowObj.location.hash, "#/dashboard");
    assert.equal(historyReplaces.at(-1), "#/dashboard");

    windowObj.location.hash = "#/server-settings";
    ctx.applyHashRoute();
    assert.equal(state.activeView, "dashboard");
    assert.equal(windowObj.location.hash, "#/dashboard");
  });

  it("includes redacted webhook signing secret changes in openTokenPolicyReview()", () => {
    const { ctx, state, getEl } = loadContext();
    const secretValue = "super-secret-hmac-value-12345";
    state.settings = {
      access_token_ttl_secs: 900,
      id_token_ttl_secs: 900,
      refresh_token_ttl_secs: 2592000,
      signing_key_grace_secs: 86400,
      session_max_ttl_secs: 43200,
      dpop: { enabled: true, proof_max_age_secs: 60 },
      par: { enabled: true, request_uri_ttl_secs: 90 },
      token_exchange: { enabled: true, require_scope_downscoping: true, max_delegation_depth: 3, max_ttl_secs: 300 },
      client_secret_rotation: { policy: "manual", grace_period_secs: 86400, default_webhook_has_secret: false },
    };
    getEl("polAccessTtl").value = "15m";
    getEl("polIdTtl").value = "15m";
    getEl("polRefreshTtl").value = "30d";
    getEl("polKeyGrace").value = "1d";
    getEl("polSessionMaxTtl").value = "12h";
    getEl("polSecRotPolicy").value = "manual";
    getEl("polSecRotGrace").value = "1d";
    getEl("polTeMaxTtl").value = "5m";
    getEl("polDpopMaxAge").value = "1m";
    getEl("polParTtl").value = "1m 30s";
    getEl("polDpopEnabled").checked = true;
    getEl("polParEnabled").checked = true;
    getEl("polTeEnabled").checked = true;
    getEl("polTeDownscope").checked = true;
    getEl("polGroupsAccess").checked = true;
    getEl("polGroupsId").checked = true;
    getEl("polSecRotWebhookUrl").value = "https://hooks.example.test/rotate";
    getEl("polSecRotWebhookSecret").value = secretValue;
    getEl("polSecRotClearSecret").checked = false;

    ctx.openTokenPolicyReview();
    let html = getEl("tokenPolicyReviewSummary").innerHTML;
    assert.ok(html.includes("Fallback webhook signing secret"));
    assert.ok(html.includes("Updated (redacted)"));
    assert.equal(html.includes(secretValue), false);

    state.settings.client_secret_rotation.default_webhook_has_secret = true;
    getEl("polSecRotWebhookSecret").value = "";
    getEl("polSecRotClearSecret").checked = true;
    ctx.openTokenPolicyReview();
    html = getEl("tokenPolicyReviewSummary").innerHTML;
    assert.ok(html.includes("Cleared"));
  });
});
