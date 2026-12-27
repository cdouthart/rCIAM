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
const indexHtmlSource = fs.readFileSync(path.join(uiDir, "index.html"), "utf8");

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
    placeholder: "",
    href: "",
    textContent: "",
    innerHTML: "",
    offsetParent: {},
    style: { display: "", setProperty() {} },
    dataset: {},
    attributes: {},
    children: [],
    focusCalls: 0,
    focus() { this.focusCalls += 1; },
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
}

function loadAppContext({ fetchHandler = null, pathname = "/" } = {}) {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, createFakeElement("div", id));
    }
    return elements.get(id);
  };

  const fetchCalls = [];
  const documentListeners = new Map();
  const queryAllMap = new Map();

  const documentObj = {
    body: createFakeElement("body"),
    activeElement: null,
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: (sel) => queryAllMap.get(sel) || [],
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
      search: "",
      href: `https://console.example.test${pathname}`,
      reload() {},
    },
    addEventListener() {},
    open() { return null; },
  };

  const defaultFetch = async (url, options = {}) => {
    fetchCalls.push({ url, options });
    if (fetchHandler) {
      const custom = await fetchHandler(url, options);
      if (custom) return custom;
    }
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
    if (url.endsWith("/scopes")) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => JSON.stringify({ global: [], tenant: [], effective: [] }),
        json: async () => ({ global: [], tenant: [], effective: [] }),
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
    confirm: () => { throw new Error("unexpected window.confirm()"); },
    fetch: defaultFetch,
    window: windowObj,
    document: documentObj,
    navigator: { clipboard: { writeText: async () => {} } },
  });
  context.globalThis = context;

  for (const rel of MODULE_ORDER) {
    const raw = fs.readFileSync(path.join(uiDir, rel), "utf8");
    vm.runInContext(stripEsModuleSyntax(raw), context, { filename: `ui/${rel}` });
  }

  return {
    ctx: context,
    state: vm.runInContext("state", context),
    modalStack: vm.runInContext("modalStack", context),
    getEl,
    documentObj,
    queryAllMap,
    fetchCalls,
  };
}

describe("Phase 5: CSP, Accessibility & Modularity (STR-06, UX-04)", () => {
  it("ui/index.html uses ES module app.js, hides #loginGate initially, and includes skip-link, landmarks, and confirmActionModal", () => {
    assert.match(indexHtmlSource, /<script type="module" src="\/app\.js\?v=\d+"><\/script>/);
    assert.match(indexHtmlSource, /<div id="loginGate" class="login-gate" style="display:none;">/);
    assert.ok(indexHtmlSource.includes('class="skip-link"'));
    assert.ok(indexHtmlSource.includes('id="sidebarBackdrop"'));
    assert.ok(indexHtmlSource.includes('id="mainContent"'));
    assert.ok(indexHtmlSource.includes('aria-label="Primary"'));
    assert.ok(indexHtmlSource.includes('role="status" aria-live="polite"'));
    assert.ok(indexHtmlSource.includes('role="tablist"'));
    assert.ok(indexHtmlSource.includes('id="confirmActionModal"'));
    assert.ok(!indexHtmlSource.includes('id="cKeyGenError"'));
    assert.ok(indexHtmlSource.includes('rel="noopener noreferrer"'));
  });

  it("modalStack restores focus across chained modals and toggles #appShell.inert", () => {
    const { ctx, modalStack, getEl, documentObj } = loadAppContext();
    const opener1 = createFakeElement("button", "btn1");
    const opener2 = createFakeElement("button", "btn2");
    const appShell = getEl("appShell");

    documentObj.activeElement = opener1;
    ctx.openModal("clientModal");
    assert.equal(modalStack.length, 1);
    assert.equal(appShell.inert, true);

    documentObj.activeElement = opener2;
    ctx.openModal("confirmActionModal");
    assert.equal(modalStack.length, 2);
    assert.equal(appShell.inert, true);

    ctx.closeModal("confirmActionModal");
    assert.equal(modalStack.length, 1);
    assert.equal(appShell.inert, true);
    assert.equal(opener2.focusCalls, 1);

    ctx.closeModal("clientModal");
    assert.equal(modalStack.length, 0);
    assert.equal(appShell.inert, false);
    assert.equal(opener1.focusCalls, 1);
  });

  it("destructive actions route through #confirmActionModal before calling API", async () => {
    const { ctx, state, getEl, fetchCalls } = loadAppContext();
    state.tenant = "acme";
    state.settings = {
      supported_scopes: [{ name: "custom:read", description: "read", standard: false }],
      external_apis: [{ name: "billing", base_url: "https://billing.example.com", timeout_ms: 5000, auth: { type: "none" } }],
    };

    const actions = [
      () => ctx.clearServerBaseUrl(),
      () => { state.editingClientSecretRotationId = "c1"; ctx.deleteClientSecretWebhook(); },
      () => ctx.revokeSession("s1"),
      () => ctx.removeGlobalScope("global:read"),
      () => ctx.removeScope("custom:read"),
      () => ctx.deleteExternalApi("billing"),
      () => ctx.deactivateKey("k1"),
      () => ctx.deleteContract("my-contract", false),
    ];

    for (const run of actions) {
      const before = fetchCalls.length;
      run();
      assert.equal(getEl("confirmActionModal").classList.contains("open"), true);
      assert.equal(fetchCalls.length, before, "API must not be called before confirmation");
      ctx.closeModal("confirmActionModal");
    }

    // Confirming executes the destructive request
    const callsBefore = fetchCalls.length;
    ctx.deactivateKey("k-confirm");
    await ctx.runConfirmedAction();
    const deactivateCall = fetchCalls.slice(callsBefore).find((c) => c.url.includes("/keys/k-confirm/deactivate"));
    assert.ok(deactivateCall, "expected deactivate API call after confirming modal");
  });
});

describe("Phase 5: Branding URL Validation (PAR-04)", () => {
  it("aligns isValidBrandingUrl with Rust validate_branding_url", () => {
    const { ctx } = loadAppContext();
    // Valid
    assert.equal(ctx.isValidBrandingUrl(""), true);
    assert.equal(ctx.isValidBrandingUrl("/assets/logo.svg"), true);
    assert.equal(ctx.isValidBrandingUrl("https://cdn.example.com/logo.svg"), true);
    assert.equal(ctx.isValidBrandingUrl("http://localhost:3000/help"), true);
    assert.equal(ctx.isValidBrandingUrl("http://127.0.0.1:8080/privacy"), true);

    // Invalid
    assert.equal(ctx.isValidBrandingUrl("//evil.com/logo.svg"), false);
    assert.equal(ctx.isValidBrandingUrl("http://localhost.evil.com/logo.svg"), false);
    assert.equal(ctx.isValidBrandingUrl("http://example.com/logo.svg"), false);
    assert.equal(ctx.isValidBrandingUrl("javascript:alert(1)"), false);
    assert.equal(ctx.isValidBrandingUrl("data:image/svg+xml,<svg/>"), false);
  });
});

describe("Phase 5: CAR-09 Pagination & Non-Destructive Assignments (>200 Users)", () => {
  it("loads paginated users using X-Total-Count header", async () => {
    const { ctx, state, getEl, fetchCalls } = loadAppContext({
      fetchHandler: async (url) => {
        if (url.includes("/users?limit=50&offset=0")) {
          const users = [{ id: "u1", email: "u1@example.com", display_name: "User 1", enabled: true, email_verified: true }];
          return {
            ok: true,
            status: 200,
            headers: { get: (k) => (k === "X-Total-Count" ? "275" : null) },
            text: async () => JSON.stringify(users),
            json: async () => users,
          };
        }
        return null;
      },
    });
    state.tenant = "acme";
    await ctx.loadUsers({ resetOffset: true });
    assert.equal(state.usersTotal, 275);
    assert.ok(fetchCalls.some((c) => c.url.includes("/users?limit=50&offset=0")));
    assert.equal(getEl("usersPaginationInfo").textContent, "Showing 1–1 of 275");
    assert.equal(getEl("usersPrevPageBtn").disabled, true);
    assert.equal(getEl("usersNextPageBtn").disabled, false);
  });

  it("preserves unseen assigned user_ids (>200 users) when saving Client Assignments", async () => {
    const { ctx, state, fetchCalls } = loadAppContext({
      fetchHandler: async (url) => {
        if (url.endsWith("/clients/web/assignments")) {
          return {
            ok: true,
            status: 200,
            headers: { get: () => null },
            json: async () => ({ user_ids: ["u-1", "u-unseen-250"], group_ids: ["g-1"] }),
          };
        }
        if (url.includes("/users?limit=50&offset=0")) {
          return {
            ok: true,
            status: 200,
            headers: { get: () => "250" },
            json: async () => [{ id: "u-1", email: "u1@example.com" }],
          };
        }
        return null;
      },
    });
    state.tenant = "acme";
    state.groups = [{ id: "g-1", name: "Admins" }];
    await ctx.openClientAssignmentsModal("web");
    assert.equal(state.editingClientAssignedUserIds.has("u-unseen-250"), true);

    ctx.toggleClientAssignedUser("u-new-2", true);
    await ctx.submitClientAssignments();
    const putCall = fetchCalls.find((c) => c.url.endsWith("/clients/web/assignments") && c.options.method === "PUT");
    assert.ok(putCall);
    const body = JSON.parse(putCall.options.body);
    assert.deepEqual(body.user_ids.sort(), ["u-1", "u-new-2", "u-unseen-250"]);
  });

  it("Group Detail fetches /groups/{id}/members and patches add/remove without losing unseen members", async () => {
    const { ctx, state, queryAllMap, fetchCalls } = loadAppContext({
      fetchHandler: async (url, options) => {
        if (url.endsWith("/groups") && (!options.method || options.method === "GET")) {
          return {
            ok: true,
            status: 200,
            headers: { get: () => null },
            json: async () => [{ id: "g-1", name: "Engineering", description: "Eng team" }],
          };
        }
        if (url.endsWith("/groups/g-1/members") && (!options.method || options.method === "GET")) {
          return {
            ok: true,
            status: 200,
            headers: { get: () => null },
            json: async () => ({
              group_id: "g-1",
              user_ids: ["u-1", "u-unseen-300"],
              users: [
                { id: "u-1", email: "u1@example.com", enabled: true },
                { id: "u-unseen-300", email: "u300@example.com", enabled: true },
              ],
            }),
          };
        }
        return null;
      },
    });
    state.tenant = "acme";
    state.groups = [{ id: "g-1", name: "Engineering", description: "Eng team" }];
    await ctx.openGroupDetail("g-1");
    assert.equal(state.currentGroupMembers.user_ids.length, 2);

    queryAllMap.set("#gdAvailableUsers input[type=checkbox]:checked", [{ value: "u-2" }]);
    await ctx.addSelectedUsersToCurrentGroup();
    const addPatch = fetchCalls.find((c) => c.url.endsWith("/groups/g-1/members") && c.options.method === "PATCH");
    assert.ok(addPatch);
    assert.deepEqual(JSON.parse(addPatch.options.body), {
      add_user_ids: ["u-2"],
      remove_user_ids: [],
    });

    await ctx.removeUserFromCurrentGroup("u-1");
    const patches = fetchCalls.filter((c) => c.url.endsWith("/groups/g-1/members") && c.options.method === "PATCH");
    assert.deepEqual(JSON.parse(patches[1].options.body), {
      add_user_ids: [],
      remove_user_ids: ["u-1"],
    });
  });
});

describe("Phase 5: Tenant Switch, Error Surfacing & Per-Section Saves (UX-01)", () => {
  it("switchActiveTenant resets selection and detail IDs and exits detail views", async () => {
    const { ctx, state } = loadAppContext();
    state.consoleMode = "global";
    state.tenant = "t1";
    state.selectedUserIds.add("u-9");
    state.selectedDetailUserId = "u-9";
    state.selectedDetailGroupId = "g-9";
    state.currentGroupMembers = { group_id: "g-9", user_ids: ["u-9"], users: [] };
    state.usersOffset = 100;
    state.usersSearch = "alice";
    state.activeView = "user-detail";

    await ctx.switchActiveTenant("t2");
    assert.equal(state.tenant, "t2");
    assert.equal(state.selectedUserIds.size, 0);
    assert.equal(state.selectedDetailUserId, null);
    assert.equal(state.selectedDetailGroupId, null);
    assert.equal(state.currentGroupMembers, null);
    assert.equal(state.usersOffset, 0);
    assert.equal(state.usersSearch, "");
    assert.equal(state.activeView, "users");
  });

  it("refreshAll surfaces partial endpoint errors in #errorBanner instead of swallowing them", async () => {
    const { ctx, state, getEl } = loadAppContext({
      fetchHandler: async (url) => {
        if (url.endsWith("/resources")) {
          return {
            ok: false,
            status: 500,
            headers: { get: () => null },
            text: async () => JSON.stringify({ error_description: "resources backend down" }),
          };
        }
        return null;
      },
    });
    state.tenant = "acme";
    await ctx.refreshAll();
    const banner = getEl("errorBanner");
    assert.equal(banner.style.display, "flex");
    assert.match(getEl("errorBannerMsg").textContent, /Resources: resources backend down/);
  });

  it("per-section saveDcrPolicy does not scrape invalid branding or tenant attrs fields", async () => {
    const { ctx, state, getEl, fetchCalls } = loadAppContext();
    state.tenant = "acme";
    state.settings = { dcr: { enabled: false }, branding: { logo_url: "https://ok.example/logo.svg" }, attributes: { a: 1 } };
    // Put invalid values in unrelated views
    getEl("brandLogoUrl").value = "javascript:alert(1)";
    getEl("polTenantAttrs").value = "{not valid json";
    getEl("polDcrEnabled").checked = true;
    getEl("polDcrSoftwareJwks").value = "";

    const ok = await ctx.saveDcrPolicy();
    assert.equal(ok, true);
    const putCall = fetchCalls.find((c) => c.url.endsWith("/tenant/settings") && c.options.method === "PUT");
    assert.ok(putCall);
    const saved = JSON.parse(putCall.options.body);
    assert.equal(saved.dcr.enabled, true);
    assert.equal(saved.branding.logo_url, "https://ok.example/logo.svg");
    assert.deepEqual(saved.attributes, { a: 1 });
  });
});

describe("Phase 5: PAR-04 Tenant Mode, Tri-State Client, Auth Flows & Group Edit", () => {
  it("tenant mode fetches /scopes and /global-contracts and preserves global:* selection", async () => {
    const { ctx, state, getEl, fetchCalls } = loadAppContext({
      fetchHandler: async (url) => {
        if (url.endsWith("/scopes")) {
          return {
            ok: true,
            status: 200,
            headers: { get: () => null },
            json: async () => ({
              global: [{ name: "openid", description: "OIDC", standard: true }],
              tenant: [],
              effective: [],
            }),
          };
        }
        if (url.endsWith("/global-contracts")) {
          return {
            ok: true,
            status: 200,
            headers: { get: () => null },
            json: async () => [{ slug: "base-profile", display_name: "Base Profile", claims: [], version: 1 }],
          };
        }
        return null;
      },
    });
    state.consoleMode = "tenant";
    state.tenant = "acme";
    await ctx.refreshAll();
    assert.ok(fetchCalls.some((c) => c.url.endsWith("/scopes")));
    assert.ok(fetchCalls.some((c) => c.url.endsWith("/global-contracts")));
    assert.equal(state.globalScopes.length, 1);
    assert.equal(state.globalContracts.length, 1);
    assert.equal(getEl("addGlobalScopeControls").style.display, "none");

    ctx.populateDefaultContractDropdown("global:base-profile");
    assert.ok(getEl("polDefaultTokenContract").innerHTML.includes("global:base-profile"));
  });

  it("submitClient explicitly sends jwks: null and jwks_uri: null when cleared", async () => {
    const { ctx, state, getEl, fetchCalls } = loadAppContext();
    state.tenant = "acme";
    getEl("cId").value = "jwt-client";
    getEl("cName").value = "JWT Client";
    getEl("cKind").value = "confidential";
    getEl("cAuth").value = "private_key_jwt";
    getEl("cJwks").value = "";
    getEl("cJwksUri").value = "";
    getEl("cRedirects").value = "https://app.example/cb";

    await ctx.submitClient();
    const postCall = fetchCalls.find((c) => c.url.endsWith("/clients") && c.options.method === "POST");
    assert.ok(postCall);
    const body = JSON.parse(postCall.options.body);
    assert.equal(Object.prototype.hasOwnProperty.call(body, "jwks"), true);
    assert.equal(body.jwks, null);
    assert.equal(Object.prototype.hasOwnProperty.call(body, "jwks_uri"), true);
    assert.equal(body.jwks_uri, null);
  });

  it("Auth Flow round-trips description, stage requirement/condition, allowed_mfa_methods, and rest_endpoint.api_name without headers", async () => {
    const { ctx, state, getEl, fetchCalls } = loadAppContext();
    state.tenant = "acme";
    state.settings = { external_apis: [{ name: "risk-api", base_url: "https://risk.example", auth: { type: "none" } }] };

    const existing = {
      slug: "stepup-flow",
      display_name: "Step-Up Flow",
      description: "Require MFA for admins",
      acr_value: "urn:rciam:mfa",
      enabled: true,
      root: {
        type: "sub_flow",
        id: "root",
        name: "Step-Up Flow",
        requirement: "required",
        steps: [
          {
            type: "sub_flow",
            id: "mfa-stage",
            name: "Conditional MFA",
            requirement: "conditional",
            condition: { type: "tag_matches", key: "role", value: "admin" },
            steps: [
              {
                type: "authenticator",
                id: "mfa-step",
                kind: "totp",
                requirement: "required",
                condition: null,
                config: {
                  idp_slugs: [],
                  mfa_enforcement: "required_with_inline_enrollment",
                  allowed_mfa_methods: ["totp", "passkey"],
                  script_config: null,
                },
              },
              {
                type: "authenticator",
                id: "script-step",
                kind: "custom_script",
                requirement: "required",
                condition: null,
                config: {
                  script_config: {
                    script: "",
                    rest_endpoint: { url: "/check", api_name: "risk-api", timeout_ms: 3000, fail_open: false },
                    hook_stage: "post_auth",
                    interactive: false,
                    prompt_fields: [],
                    fail_open: false,
                  },
                },
              },
            ],
          },
        ],
      },
    };

    ctx.openAuthFlowModal(existing, false);
    assert.equal(getEl("afDescription").value, "Require MFA for admins");
    assert.equal(state.flowBuilderStages[0].requirement, "conditional");
    assert.deepEqual(state.flowBuilderStages[0].condition, { type: "tag_matches", key: "role", value: "admin" });

    ctx.updateScriptField(0, 1, "rest_api_name", "risk-api");
    await ctx.submitAuthFlow();
    const putCall = fetchCalls.find((c) => c.url.endsWith("/auth-flows/stepup-flow") && c.options.method === "PUT");
    assert.ok(putCall);
    const saved = JSON.parse(putCall.options.body);
    assert.equal(saved.description, "Require MFA for admins");
    assert.equal(saved.root.steps[0].requirement, "conditional");
    assert.deepEqual(saved.root.steps[0].condition, { type: "tag_matches", key: "role", value: "admin" });
    assert.deepEqual(saved.root.steps[0].steps[0].config.allowed_mfa_methods, ["totp", "passkey"]);
    assert.equal(saved.root.steps[0].steps[1].config.script_config.rest_endpoint.api_name, "risk-api");
    assert.equal("headers" in saved.root.steps[0].steps[1].config.script_config.rest_endpoint, false);
  });

  it("Group Edit calls PUT /groups/{id} while New Group calls POST /groups", async () => {
    const { ctx, state, getEl, fetchCalls } = loadAppContext();
    state.tenant = "acme";
    state.groups = [{ id: "grp-1", name: "Admins", description: "Old desc" }];

    ctx.openGroupModal("grp-1");
    assert.equal(getEl("groupModalTitle").textContent, "Edit Group: Admins");
    assert.equal(getEl("groupSubmitBtn").textContent, "Save Group");
    getEl("gName").value = "Super Admins";
    getEl("gDesc").value = "New desc";
    await ctx.submitGroup();

    const putCall = fetchCalls.find((c) => c.url.endsWith("/groups/grp-1") && c.options.method === "PUT");
    assert.ok(putCall);
    assert.deepEqual(JSON.parse(putCall.options.body), { name: "Super Admins", description: "New desc" });

    ctx.openGroupModal();
    assert.equal(getEl("groupModalTitle").textContent, "Create Group");
    assert.equal(getEl("groupSubmitBtn").textContent, "Create Group");
    getEl("gName").value = "Operators";
    getEl("gDesc").value = "Ops";
    await ctx.submitGroup();

    const postCall = fetchCalls.find((c) => c.url.endsWith("/groups") && c.options.method === "POST");
    assert.ok(postCall);
    assert.deepEqual(JSON.parse(postCall.options.body), { name: "Operators", description: "Ops" });
  });
});
