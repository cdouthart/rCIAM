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
const appJsPath = path.join(uiDir, "app.js");
const indexHtmlPath = path.join(uiDir, "index.html");
const appJsSource = fs.readFileSync(appJsPath, "utf8");
const indexHtmlSource = fs.readFileSync(indexHtmlPath, "utf8");

const require = createRequire(import.meta.url);
const durationHelpers = require("../../ui/duration.js");

function collectModuleFiles(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectModuleFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      results.push(full);
    }
  }
  return results;
}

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
  const el = {
    tagName: tagName.toUpperCase(),
    id,
    value: "",
    checked: false,
    disabled: false,
    placeholder: "",
    href: "",
    textContent: "",
    innerHTML: "",
    offsetParent: {},
    style: { setProperty() {} },
    dataset: {},
    attributes: {},
    children: [],
    focused: false,
    focus() { this.focused = true; },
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
    appendChild(child) { this.children.push(child); return child; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    addEventListener() {},
    remove() {},
  };
  return el;
}

function loadAppContext({ search = "", pathname = "/" } = {}) {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, createFakeElement("div", id));
    }
    return elements.get(id);
  };

  const windowListeners = new Map();
  const documentListeners = new Map();
  const fetchCalls = [];

  const documentObj = {
    body: createFakeElement("body"),
    activeElement: null,
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => createFakeElement(tag),
    addEventListener(type, fn) {
      if (!documentListeners.has(type)) documentListeners.set(type, []);
      documentListeners.get(type).push(fn);
    },
    removeEventListener() {},
  };

  const windowObj = {
    location: {
      origin: "https://console.example.test",
      pathname,
      search,
      href: `https://console.example.test${pathname}${search}`,
      reload() {},
    },
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    open() { return null; },
  };

  const fetchMock = async (url, options = {}) => {
    fetchCalls.push({ url, options });
    if (url === "/bff/me") {
      return {
        ok: false,
        status: 401,
        headers: { get: () => null },
        text: async () => "",
        json: async () => ({ authenticated: false }),
      };
    }
    if (url.endsWith("/tenant/settings")) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => JSON.stringify({ settings: { hooks: {} } }),
        json: async () => ({ settings: { hooks: {} } }),
      };
    }
    if (/\/(tenants|clients|resources|users|sessions|groups|keys|idps|auth-flows|scopes\/global|contracts|global-contracts)(\?.*)?$/.test(url)) {
      return {
        ok: true,
        status: 200,
        headers: { get: (k) => (k === "X-Total-Count" ? "0" : null) },
        text: async () => "[]",
        json: async () => [],
      };
    }
    return {
      ok: true,
      status: 200,
      headers: { get: () => null },
      text: async () => "{}",
      json: async () => ({}),
    };
  };

  const context = vm.createContext({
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
    confirm: () => true,
    fetch: fetchMock,
    window: windowObj,
    document: documentObj,
    navigator: { clipboard: { writeText: async () => {} } },
  });
  context.globalThis = context;

  for (const rel of MODULE_ORDER) {
    const filePath = path.join(uiDir, rel);
    const raw = fs.readFileSync(filePath, "utf8");
    const stripped = stripEsModuleSyntax(raw);
    vm.runInContext(stripped, context, { filename: `ui/${rel}` });
  }
  const appState = vm.runInContext("state", context);

  return {
    ctx: context,
    state: appState,
    elements,
    getEl,
    windowListeners,
    documentListeners,
    fetchCalls,
  };
}

describe("CAR-08: XSS escaping and static hardening", () => {
  it("esc() escapes &, <, >, \", ', and backticks including XSS payloads", () => {
    const { ctx } = loadAppContext();
    assert.equal(ctx.esc("&<>\"'`"), "&amp;&lt;&gt;&quot;&#39;&#96;");
    assert.equal(ctx.esc(null), "");
    assert.equal(ctx.esc(undefined), "");
    assert.equal(ctx.esc(42), "42");

    const imgPayload = "<img src=x onerror=alert(1)>";
    const escapedImg = ctx.esc(imgPayload);
    assert.equal(escapedImg, "&lt;img src=x onerror=alert(1)&gt;");
    assert.ok(!escapedImg.includes("<"));
    assert.ok(!escapedImg.includes(">"));

    const jsBreakout = "' + alert(1) + '";
    const escapedBreakout = ctx.esc(jsBreakout);
    assert.equal(escapedBreakout, "&#39; + alert(1) + &#39;");
    assert.ok(!escapedBreakout.includes("'"));
  });

  it("ui/index.html, ui/app.js, and ui/js/**/*.js contain zero inline event handlers or inline scripts", () => {
    const anyInlineHandlerRe = /\bon(click|change|input|submit|keydown|keyup|error|load|blur)=/gi;
    assert.deepEqual(indexHtmlSource.match(anyInlineHandlerRe) || [], []);

    const inlineScripts = indexHtmlSource.match(/<script(?![^>]*\bsrc=)[^>]*>/gi) || [];
    assert.deepEqual(inlineScripts, []);

    const allJsFiles = [appJsPath, ...collectModuleFiles(path.join(uiDir, "js"))];
    for (const file of allJsFiles) {
      const src = fs.readFileSync(file, "utf8");
      const matches = src.match(anyInlineHandlerRe) || [];
      assert.deepEqual(matches, [], `inline event handler found in ${path.relative(repoRoot, file)}`);
    }
  });

  it("window message listener validates event.origin === window.location.origin", () => {
    const msgIdx = appJsSource.indexOf('window.addEventListener("message"');
    assert.notEqual(msgIdx, -1);
    const snippet = appJsSource.slice(msgIdx, msgIdx + 260);
    assert.match(snippet, /event\.origin\s*!==\s*window\.location\.origin/);
  });

  it("window message listener ignores cross-origin messages at runtime", () => {
    const { state, windowListeners, getEl, fetchCalls } = loadAppContext();
    const handlers = windowListeners.get("message") || [];
    assert.equal(handlers.length, 1);

    const modalEl = getEl("idpDryRunModal");
    modalEl.classList.contains = (cls) => cls === "open";
    state.activeIdpDryRun = { dry_run_id: "dr-1", idp_slug: "corp-oidc", status: "pending" };

    const callsBefore = fetchCalls.length;
    handlers[0]({
      origin: "https://evil.example.com",
      data: { type: "rciam:idp-dry-run-complete", dry_run_id: "dr-1" },
    });
    assert.equal(fetchCalls.length, callsBefore);

    handlers[0]({
      origin: "https://console.example.test",
      data: { type: "rciam:idp-dry-run-complete", dry_run_id: "dr-1" },
    });
    assert.equal(fetchCalls.length, callsBefore + 1);
  });

  it("escapes XSS payloads across dynamic innerHTML renderers", () => {
    const { ctx, state, getEl } = loadAppContext();
    const xss = `<img src=x onerror=alert(1)>' + alert(1) + '`;
    const escapedXss = ctx.esc(xss);

    const assertEscaped = (html, contextLabel) => {
      assert.ok(!html.includes("<img "), `${contextLabel} leaked raw <img tag`);
      assert.ok(html.includes(escapedXss), `${contextLabel} did not include escaped payload`);
    };

    state.tenant = xss;
    ctx.renderDashboard();
    assertEscaped(getEl("quickEndpoints").innerHTML, "renderDashboard");

    state.tenants = [{ slug: xss, display_name: xss, issuer: xss, enabled: true, settings: { attributes: { k: xss } } }];
    ctx.renderTenants();
    assertEscaped(getEl("tenantsTable").innerHTML, "renderTenants");

    state.clients = [{
      id: xss,
      name: xss,
      kind: "confidential",
      auth_method: "private_key_jwt",
      allowed_grants: ["authorization_code"],
      allowed_scopes: xss,
      redirect_uris: [xss],
      enabled: true,
      resource_policy: { mode: "allow_list", rules: [{ resource_identifier: xss }] },
      jwks: { keys: [{ kid: xss, alg: xss }] },
      jwks_uri: xss,
    }];
    ctx.renderClients();
    assertEscaped(getEl("clientsTable").innerHTML, "renderClients");

    state.keys = [{ id: xss, algorithm: xss, key_use: "sig", status: "active", created_at: "2026-01-01T00:00:00Z" }];
    ctx.renderKeys();
    assertEscaped(getEl("keysTable").innerHTML, "renderKeys(keysTable)");
    assertEscaped(getEl("clientCredentialKeysTable").innerHTML, "renderKeys(clientCredentialKeysTable)");

    state.users = [{ id: "u1", email: "a@b.test", group_ids: [] }];
    state.groups = [{ id: xss, name: xss }];
    ctx.openUserGroupsModal("u1");
    assertEscaped(getEl("ugList").innerHTML, "openUserGroupsModal");

    state.globalScopes = [{ name: xss, description: xss, standard: false }];
    state.settings = {
      supported_scopes: [{ name: `${xss}-tenant`, description: xss }],
      external_apis: [{ name: xss, base_url: xss, auth: { type: xss }, timeout_ms: 5000 }],
    };
    ctx.renderScopes();
    assertEscaped(getEl("globalScopesTable").innerHTML, "renderScopes(global)");
    assertEscaped(getEl("scopesTable").innerHTML, "renderScopes(tenant)");

    ctx.renderExternalApis();
    assertEscaped(getEl("externalApisTable").innerHTML, "renderExternalApis(table)");
    assertEscaped(getEl("restHookApi").innerHTML, "renderExternalApis(select)");

    getEl("cJwks").value = JSON.stringify({ keys: [{ kid: xss, kty: "EC", alg: xss }] });
    ctx.renderClientJwksList();
    assertEscaped(getEl("cJwksList").innerHTML, "renderClientJwksList");

    state.resources = [{ id: xss, identifier: xss, name: xss, allowed_scopes: xss, token_contract: xss, enabled: true }];
    ctx.renderResources();
    assertEscaped(getEl("resourcesTable").innerHTML, "renderResources");

    state.contracts = [{ slug: xss }];
    state.globalContracts = [{ slug: xss }];
    ctx.populateResourceContractDropdown();
    assertEscaped(getEl("rTokenContract").innerHTML, "populateResourceContractDropdown");

    ctx.addClientResourceRuleRow({ resource_identifier: xss, allowed_scopes: [xss], allowed_grants: [xss] });
    const addedRow = getEl("cResourceRulesContainer").children[0];
    assert.ok(addedRow, "addClientResourceRuleRow should append a row");
    assertEscaped(addedRow.innerHTML, "addClientResourceRuleRow");
  });
});

describe("SEC-08 (UI): CSRF header & safe auth_error display", () => {
  it("sends X-Requested-With: rciam-console on api(), bffLogout(), and config import", async () => {
    const { ctx, state, fetchCalls, getEl } = loadAppContext();
    state.tenant = "dev";

    await ctx.api("/clients", { method: "POST", body: "{}" });
    const apiCall = fetchCalls.find((c) => c.url.includes("/clients"));
    assert.equal(apiCall.options.headers["X-Requested-With"], "rciam-console");

    await ctx.bffLogout();
    const logoutCall = fetchCalls.find((c) => c.url === "/bff/logout");
    assert.equal(logoutCall.options.headers["X-Requested-With"], "rciam-console");

    getEl("impPayload").value = "{}";
    getEl("impFormat").value = "json";
    await ctx.submitConfigImport();
    const importCall = fetchCalls.find((c) => c.url.includes("/admin/config/import"));
    assert.equal(importCall.options.headers["X-Requested-With"], "rciam-console");
  });

  it("renders auth_error query parameter safely via textContent in #loginError", () => {
    const xssPayload = "<img src=x onerror=alert(1)> OAuth failed";
    const { getEl } = loadAppContext({
      search: `?auth_error=${encodeURIComponent(xssPayload)}`,
    });
    const loginErrorEl = getEl("loginError");
    assert.equal(loginErrorEl.textContent, xssPayload);
    assert.equal(loginErrorEl.innerHTML, "");
    assert.equal(loginErrorEl.style.display, "block");
  });
});

describe("CAR-06 (UI): Redacted captcha & external API secret handling", () => {
  it("never populates redacted captcha.secret_key or external_apis secrets into inputs", () => {
    const { ctx, state, getEl } = loadAppContext();
    state.settings = {
      require_pkce_for_public_clients: true,
      self_registration: {
        captcha: {
          enabled: true,
          provider: "turnstile",
          site_key: "site-123",
          secret_key: null,
          secret_key_configured: true,
        },
      },
      external_apis: [
        {
          name: "basic-api",
          base_url: "https://api.example.com",
          timeout_ms: 5000,
          auth: {
            type: "basic",
            username: "svc",
            password: "",
            password_configured: true,
          },
        },
        {
          name: "key-api",
          base_url: "https://api.example.com",
          timeout_ms: 5000,
          auth: {
            type: "api_key",
            header_name: "X-API-Key",
            prefix: "Bearer",
            api_key: "",
            api_key_configured: true,
          },
        },
      ],
    };

    ctx.renderPolicy();
    const captchaSecretEl = getEl("polRegCaptchaSecretKey");
    assert.equal(captchaSecretEl.value, "");
    assert.match(captchaSecretEl.placeholder, /Configured/i);
    assert.equal(getEl("polRegCaptchaSecretKeyBadge").style.display, "inline-block");

    ctx.openApiModal("basic-api");
    const basicPassEl = getEl("apiBasicPass");
    assert.equal(basicPassEl.value, "");
    assert.match(basicPassEl.placeholder, /Configured/i);
    assert.equal(getEl("apiBasicPassBadge").style.display, "inline-block");

    ctx.openApiModal("key-api");
    const apiKeyEl = getEl("apiKeyValue");
    assert.equal(apiKeyEl.value, "");
    assert.match(apiKeyEl.placeholder, /Configured/i);
    assert.equal(getEl("apiKeyValueBadge").style.display, "inline-block");
  });

  it("includes configured badges in ui/index.html for captcha and external API secrets", () => {
    assert.ok(indexHtmlSource.includes('id="polRegCaptchaSecretKeyBadge"'));
    assert.ok(indexHtmlSource.includes('id="apiBasicPassBadge"'));
    assert.ok(indexHtmlSource.includes('id="apiKeyValueBadge"'));
  });

  it("dispatches delegated data-action click and change events without inline handlers", () => {
    const { state, documentListeners, getEl } = loadAppContext();
    state.tenants = [{ slug: "acme", display_name: "Acme", issuer: "https://acme.test", enabled: true, settings: {} }];

    const clickHandlers = documentListeners.get("click") || [];
    const changeHandlers = documentListeners.get("change") || [];
    assert.equal(clickHandlers.length, 1);
    assert.equal(changeHandlers.length, 1);

    const editBtn = {
      dataset: { action: "edit-tenant", slug: "acme" },
      closest(sel) { return sel === "[data-action]" ? this : null; },
    };
    clickHandlers[0]({ target: editBtn, preventDefault() {} });
    assert.equal(getEl("tenantModalTitle").textContent, "Edit Tenant: acme");

    const userCheckbox = {
      checked: true,
      dataset: { action: "toggle-selected-user", userId: "u-42" },
      closest(sel) { return sel === "[data-action]" ? this : null; },
    };
    changeHandlers[0]({ target: userCheckbox });
    assert.equal(state.selectedUserIds.has("u-42"), true);
  });

  it("preserves existing secrets when saving blank inputs with *_configured=true", async () => {
    const { ctx, state, fetchCalls } = loadAppContext();
    state.tenant = "dev";
    state.settings = {
      require_pkce_for_public_clients: true,
      external_apis: [
        {
          name: "basic-api",
          base_url: "https://api.example.com",
          timeout_ms: 5000,
          auth: { type: "basic", username: "svc", password: "", password_configured: true },
        },
      ],
    };

    ctx.openApiModal("basic-api");
    await ctx.submitExternalApi();
    const putCall = fetchCalls.find((c) => c.url.endsWith("/tenant/settings") && c.options.method === "PUT");
    assert.ok(putCall);
    const savedPayload = JSON.parse(putCall.options.body);
    assert.equal(savedPayload.external_apis[0].auth.password, "");
  });
});
