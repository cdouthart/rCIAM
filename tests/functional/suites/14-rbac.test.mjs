import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  IDPS,
  ISSUERS,
  OAUTH_REDIRECT_URI,
  TENANTS,
  TIMEOUTS,
  USERS,
  tenantUrl,
} from "../lib/config.mjs";
import {
  generatePkce,
  randomToken,
  verifyJwtWithJwks,
} from "../lib/crypto.mjs";
import { startOAuthCallbackServer } from "../lib/callbacks.mjs";
import {
  launchBrowser,
  loginAdminBff,
  newIsolatedContext,
  submitLocalLogin,
  switchAdminTenant,
} from "../lib/browser.mjs";

const RES_A = "https://api.rbac-ft.test/orders";
const RES_B = "https://api.rbac-ft.test/billing";
const CLIENT_WEB = "ft-rbac-web";
const CLIENT_M2M = "ft-rbac-m2m";
const CLIENT_M2M_SECRET = "ft-rbac-m2m-secret-12345";
const CLIENT_OBO = "ft-rbac-obo";
const CLIENT_OBO_SECRET = "ft-rbac-obo-secret-12345";
const CONTRACT_SLUG = "ft-rbac-cel";
const RBAC_USER_EMAIL = "rbac-alice@ft-rbac.test";
const RBAC_USER_PASSWORD = "RbacAlicePassword123!";
const ADMIN_PREFIX = `/t/${TENANTS.primary}/admin`;

async function bffApi(page, path, options = {}) {
  return page.evaluate(
    async ({ path: reqPath, options: reqOpts }) => {
      const res = await fetch(`/bff/api${reqPath}`, {
        ...reqOpts,
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "rciam-console",
          ...(reqOpts.headers || {}),
        },
      });
      const text = await res.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = text;
      }
      return { status: res.status, json };
    },
    { path, options },
  );
}

async function fetchPrimaryJwks() {
  const res = await fetch(tenantUrl(TENANTS.primary, "/.well-known/jwks.json"), {
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  assert.equal(res.status, 200);
  return res.json();
}

async function exchangeAuthCode({ clientId, code, codeVerifier, resource }) {
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: clientId,
    code,
    redirect_uri: OAUTH_REDIRECT_URI,
    code_verifier: codeVerifier,
  });
  if (resource) form.set("resource", resource);
  const res = await fetch(tenantUrl(TENANTS.primary, "/oauth/token"), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  const body = await res.json();
  assert.equal(res.status, 200, `token exchange failed: ${JSON.stringify(body)}`);
  return body;
}

function buildAuthorizeUrl({ clientId, scope, state, nonce, codeChallenge, resource, organization }) {
  const url = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", OAUTH_REDIRECT_URI);
  url.searchParams.set("scope", scope);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (resource) url.searchParams.set("resource", resource);
  if (organization) url.searchParams.set("organization", organization);
  return url.toString();
}

describe("14 - Phase 2 Item 7a: First-Class RBAC & Transient IdP Mapping (E2E)", { timeout: TIMEOUTS.suite }, () => {
  let browser;
  let adminSession;
  let adminPage;
  let callbackServer;
  let jwks;
  let userId;
  let groupId;
  let resAId;
  let resBId;
  let roleTenantId;
  let roleGroupId;
  let roleClientId;
  let roleOrgId;
  let roleOrgMemberId;
  let orgAId;
  let orgBId;
  let permOrdersReadId;
  let permOrdersWriteId;
  let permBillingReadId;
  let permGlobalAuditId;

  async function authorizeLocalWithPkce(session, { clientId, scope, resource, organization }) {
    const { page } = session;
    const pkce = generatePkce();
    const state = randomToken();
    const nonce = randomToken();
    callbackServer.reset();
    const cbPromise = callbackServer.waitForCallback({ expectedState: state });

    await page.goto(
      buildAuthorizeUrl({ clientId, scope, state, nonce, codeChallenge: pkce.challenge, resource, organization }),
      { waitUntil: "domcontentloaded" },
    );
    if (await page.locator("#email").isVisible({ timeout: 2000 }).catch(() => false)) {
      await submitLocalLogin(page, { email: RBAC_USER_EMAIL, password: RBAC_USER_PASSWORD });
    }
    const cb = await cbPromise;
    assert.ok(cb.code, `expected OAuth code, got ${JSON.stringify(cb)}`);
    assert.equal(cb.state, state);
    return exchangeAuthCode({ clientId, code: cb.code, codeVerifier: pkce.verifier, resource });
  }

  before(async () => {
    browser = await launchBrowser();
    callbackServer = await startOAuthCallbackServer();
    jwks = await fetchPrimaryJwks();

    adminSession = await newIsolatedContext(browser);
    adminPage = adminSession.page;
    await loginAdminBff(adminPage);
    await switchAdminTenant(adminPage, TENANTS.primary);

    // Ensure clean slate for orgs if re-run against kept volumes.
    for (const slug of ["ft-rbac-org-a", "ft-rbac-org-b"]) {
      await bffApi(adminPage, `${ADMIN_PREFIX}/organizations/${slug}`, { method: "DELETE" });
    }

    // Create resources A and B (idempotent lookup first).
    const ensureResource = async (identifier, name, allowedScopes) => {
      const list = await bffApi(adminPage, `${ADMIN_PREFIX}/resources`);
      assert.equal(list.status, 200);
      const existing = (list.json || []).find((r) => r.identifier === identifier);
      if (existing) return existing.id;
      const created = await bffApi(adminPage, `${ADMIN_PREFIX}/resources`, {
        method: "POST",
        body: JSON.stringify({
          identifier,
          name,
          allowed_scopes: allowedScopes,
          enabled: true,
        }),
      });
      assert.ok(created.status === 200 || created.status === 201, `resource ${name} failed: ${JSON.stringify(created)}`);
      return created.json.id;
    };
    resAId = await ensureResource(RES_A, "Orders API", "openid profile email offline_access orders:read orders:write");
    resBId = await ensureResource(RES_B, "Billing API", "openid profile email offline_access billing:read");

    // Ensure custom scopes exist on tenant settings so clients can request them.
    const settingsRes = await bffApi(adminPage, `${ADMIN_PREFIX}/tenant/settings`);
    assert.equal(settingsRes.status, 200);
    const settings = settingsRes.json.settings;
    const supported = Array.isArray(settings.supported_scopes) ? settings.supported_scopes : [];
    for (const [name, description] of [
      ["orders:read", "Read orders"],
      ["orders:write", "Write orders"],
      ["billing:read", "Read billing"],
      ["roles", "Include RBAC roles"],
    ]) {
      if (!supported.some((s) => s.name === name)) {
        supported.push({ name, description, standard: false });
      }
    }
    const te = settings.token_exchange || {};
    const teAuds = Array.isArray(te.allowed_audiences) ? [...te.allowed_audiences] : [];
    if (teAuds.length > 0 && !teAuds.includes(RES_A)) {
      teAuds.push(RES_A);
    }
    const updSettings = await bffApi(adminPage, `${ADMIN_PREFIX}/tenant/settings`, {
      method: "PUT",
      body: JSON.stringify({
        ...settings,
        supported_scopes: supported,
        token_exchange: { ...te, allowed_audiences: teAuds },
      }),
    });
    assert.equal(updSettings.status, 200, `settings update failed: ${JSON.stringify(updSettings)}`);

    // Upsert Token Contract testing CEL on roles/client_roles/permissions.
    const tc = await bffApi(adminPage, `${ADMIN_PREFIX}/contracts/${CONTRACT_SLUG}`, {
      method: "PUT",
      body: JSON.stringify({
        display_name: "RBAC CEL Contract",
        claims: [
          {
            name: "is_billing_mgr",
            target: "access_token",
            claim_type: "bool",
            required: false,
            source: { kind: "cel", value: "roles.exists(r, r == 'billing_mgr')" },
          },
          {
            name: "orders_perms",
            target: "access_token",
            claim_type: "string_list",
            required: false,
            source: { kind: "cel", value: "permissions.filter(p, p.startsWith('orders:'))" },
          },
        ],
      }),
    });
    assert.equal(tc.status, 200, `contract upsert failed: ${JSON.stringify(tc)}`);

    // Register clients.
    for (const clientBody of [
      {
        id: CLIENT_WEB,
        name: "RBAC Web App",
        kind: "public",
        auth_method: "none",
        redirect_uris: [OAUTH_REDIRECT_URI],
        allowed_grants: ["authorization_code", "refresh_token"],
        allowed_scopes: "openid profile email offline_access roles orders:read orders:write billing:read",
        consent_required: false,
        enabled: true,
        organization_mode: "optional",
        token_contract: `tenant:${CONTRACT_SLUG}`,
        resource_policy: { mode: "allow_all_registered", rules: [] },
      },
      {
        id: CLIENT_M2M,
        name: "RBAC M2M Service",
        kind: "confidential",
        auth_method: "client_secret_post",
        secret: CLIENT_M2M_SECRET,
        redirect_uris: [],
        allowed_grants: ["client_credentials"],
        allowed_scopes: "orders:read billing:read",
        consent_required: false,
        enabled: true,
        resource_policy: { mode: "allow_all_registered", rules: [] },
      },
      {
        id: CLIENT_OBO,
        name: "RBAC OBO Service",
        kind: "confidential",
        auth_method: "client_secret_post",
        secret: CLIENT_OBO_SECRET,
        redirect_uris: [],
        allowed_grants: ["urn:ietf:params:oauth:grant-type:token-exchange"],
        allowed_scopes: "orders:read",
        consent_required: false,
        enabled: true,
        resource_policy: { mode: "allow_all_registered", rules: [] },
      },
    ]) {
      const res = await bffApi(adminPage, `${ADMIN_PREFIX}/clients`, {
        method: "POST",
        body: JSON.stringify(clientBody),
      });
      assert.ok(res.status === 200 || res.status === 201, `client ${clientBody.id} failed: ${JSON.stringify(res)}`);
    }

    // Ensure local user & group.
    const existingUsers = await bffApi(
      adminPage,
      `${ADMIN_PREFIX}/users?search=${encodeURIComponent(RBAC_USER_EMAIL)}`,
    );
    const foundUser = (existingUsers.json || []).find((u) => u.email === RBAC_USER_EMAIL);
    if (foundUser) {
      userId = foundUser.id;
    } else {
      const u = await bffApi(adminPage, `${ADMIN_PREFIX}/users`, {
        method: "POST",
        body: JSON.stringify({
          email: RBAC_USER_EMAIL,
          display_name: "RBAC Alice",
          password: RBAC_USER_PASSWORD,
          email_verified: true,
          enabled: true,
        }),
      });
      assert.ok(u.status === 200 || u.status === 201, `user failed: ${JSON.stringify(u)}`);
      userId = u.json.id;
    }

    const existingGroups = await bffApi(adminPage, `${ADMIN_PREFIX}/groups`);
    const foundGroup = (existingGroups.json || []).find((g) => g.name === "ft-rbac-ops");
    if (foundGroup) {
      groupId = foundGroup.id;
    } else {
      const g = await bffApi(adminPage, `${ADMIN_PREFIX}/groups`, {
        method: "POST",
        body: JSON.stringify({ name: "ft-rbac-ops", description: "Ops group" }),
      });
      assert.ok(g.status === 200 || g.status === 201, `group failed: ${JSON.stringify(g)}`);
      groupId = g.json.id;
    }

    const gm = await bffApi(adminPage, `${ADMIN_PREFIX}/groups/${groupId}/members`, {
      method: "PUT",
      body: JSON.stringify({ user_ids: [userId] }),
    });
    assert.ok(gm.status === 200 || gm.status === 204, `group members failed: ${JSON.stringify(gm)}`);

    // Create orgs A & B and add user to both.
    const oa = await bffApi(adminPage, `${ADMIN_PREFIX}/organizations`, {
      method: "POST",
      body: JSON.stringify({ slug: "ft-rbac-org-a", display_name: "RBAC Org A", verified_domains: [] }),
    });
    assert.equal(oa.status, 201, `org A failed: ${JSON.stringify(oa)}`);
    orgAId = oa.json.id;

    const ob = await bffApi(adminPage, `${ADMIN_PREFIX}/organizations`, {
      method: "POST",
      body: JSON.stringify({ slug: "ft-rbac-org-b", display_name: "RBAC Org B", verified_domains: [] }),
    });
    assert.equal(ob.status, 201, `org B failed: ${JSON.stringify(ob)}`);
    orgBId = ob.json.id;

    assert.ok(
      [200, 201].includes((await bffApi(adminPage, `${ADMIN_PREFIX}/organizations/${orgAId}/members`, {
        method: "POST",
        body: JSON.stringify({ user_id: userId, roles: ["org_member_role"] }),
      })).status),
    );
    assert.ok(
      [200, 201].includes((await bffApi(adminPage, `${ADMIN_PREFIX}/organizations/${orgBId}/members`, {
        method: "POST",
        body: JSON.stringify({ user_id: userId, roles: [] }),
      })).status),
    );
  });

  after(async () => {
    await callbackServer?.close();
    await adminSession?.close();
    await browser?.close();
  });

  it("1. creates RBAC catalog via API and renders Roles & Permissions view + Effective Access Simulator", async () => {
    const p1 = await bffApi(adminPage, `${ADMIN_PREFIX}/permissions`, {
      method: "POST",
      body: JSON.stringify({ name: "orders:read", resource_id: resAId, description: "Read orders" }),
    });
    assert.equal(p1.status, 201, JSON.stringify(p1));
    permOrdersReadId = p1.json.id;

    const p1w = await bffApi(adminPage, `${ADMIN_PREFIX}/permissions`, {
      method: "POST",
      body: JSON.stringify({ name: "orders:write", resource_id: resAId, description: "Write orders" }),
    });
    assert.equal(p1w.status, 201, JSON.stringify(p1w));
    permOrdersWriteId = p1w.json.id;

    const p2 = await bffApi(adminPage, `${ADMIN_PREFIX}/permissions`, {
      method: "POST",
      body: JSON.stringify({ name: "billing:read", resource_id: resBId, description: "Read billing" }),
    });
    assert.equal(p2.status, 201, JSON.stringify(p2));
    permBillingReadId = p2.json.id;

    // Built-in system permissions (including `audit:read`) are seeded on tenant creation.
    const existingPerms = await bffApi(adminPage, `${ADMIN_PREFIX}/permissions`);
    assert.equal(existingPerms.status, 200, JSON.stringify(existingPerms));
    const seededAudit = existingPerms.json.find(
      (p) => p.name === "audit:read" && !p.resource_id,
    );
    assert.ok(seededAudit, "expected system permission audit:read to be pre-seeded");
    assert.equal(seededAudit.is_system, true);
    permGlobalAuditId = seededAudit.id;

    const rTenant = await bffApi(adminPage, `${ADMIN_PREFIX}/roles`, {
      method: "POST",
      body: JSON.stringify({ name: "billing_mgr", display_name: "Billing Manager" }),
    });
    assert.equal(rTenant.status, 201, JSON.stringify(rTenant));
    roleTenantId = rTenant.json.id;

    const rGroup = await bffApi(adminPage, `${ADMIN_PREFIX}/roles`, {
      method: "POST",
      body: JSON.stringify({ name: "ops_reader", display_name: "Ops Reader" }),
    });
    assert.equal(rGroup.status, 201, JSON.stringify(rGroup));
    roleGroupId = rGroup.json.id;

    const rClient = await bffApi(adminPage, `${ADMIN_PREFIX}/roles`, {
      method: "POST",
      body: JSON.stringify({ name: "web_editor", client_id: CLIENT_WEB, display_name: "Web Editor" }),
    });
    assert.equal(rClient.status, 201, JSON.stringify(rClient));
    roleClientId = rClient.json.id;

    const rOrg = await bffApi(adminPage, `${ADMIN_PREFIX}/roles`, {
      method: "POST",
      body: JSON.stringify({ name: "org_a_only", display_name: "Org A Only" }),
    });
    assert.equal(rOrg.status, 201, JSON.stringify(rOrg));
    roleOrgId = rOrg.json.id;

    const rOrgMember = await bffApi(adminPage, `${ADMIN_PREFIX}/roles`, {
      method: "POST",
      body: JSON.stringify({ name: "org_member_role", display_name: "Org Member Role" }),
    });
    assert.equal(rOrgMember.status, 201, JSON.stringify(rOrgMember));
    roleOrgMemberId = rOrgMember.json.id;

    // Attach permissions
    assert.equal(
      (await bffApi(adminPage, `${ADMIN_PREFIX}/roles/${roleTenantId}/permissions`, {
        method: "PUT",
        body: JSON.stringify({ permission_ids: [permBillingReadId, permGlobalAuditId] }),
      })).status,
      200,
    );
    assert.equal(
      (await bffApi(adminPage, `${ADMIN_PREFIX}/roles/${roleGroupId}/permissions`, {
        method: "PUT",
        body: JSON.stringify({ permission_ids: [permOrdersReadId] }),
      })).status,
      200,
    );
    assert.equal(
      (await bffApi(adminPage, `${ADMIN_PREFIX}/roles/${roleOrgMemberId}/permissions`, {
        method: "PUT",
        body: JSON.stringify({ permission_ids: [permOrdersWriteId] }),
      })).status,
      200,
    );

    // Assign roles: direct tenant + client, group, org-A-only
    assert.equal(
      (await bffApi(adminPage, `${ADMIN_PREFIX}/users/${userId}/roles`, {
        method: "PUT",
        body: JSON.stringify({ role_ids: [roleTenantId, roleClientId] }),
      })).status,
      200,
    );
    assert.equal(
      (await bffApi(adminPage, `${ADMIN_PREFIX}/groups/${groupId}/roles`, {
        method: "PUT",
        body: JSON.stringify({ role_ids: [roleGroupId] }),
      })).status,
      200,
    );
    assert.equal(
      (await bffApi(adminPage, `${ADMIN_PREFIX}/users/${userId}/roles`, {
        method: "PUT",
        body: JSON.stringify({ role_ids: [roleOrgId], organization_id: orgAId }),
      })).status,
      200,
    );

    // Reload admin console so state.users/state.clients/state.resources include newly created entities.
    await adminPage.reload({ waitUntil: "domcontentloaded" });
    await adminPage.waitForSelector("#appShell", { state: "visible" });
    await switchAdminTenant(adminPage, TENANTS.primary);
    await adminPage.waitForFunction(
      (email) => Array.from(document.querySelectorAll("#usersTable tr")).some((r) => r.textContent?.includes(email)),
      RBAC_USER_EMAIL,
      { timeout: TIMEOUTS.browser },
    );

    // Verify Admin Console UI view + Effective Access Simulator
    await adminPage.locator('.nav-item[data-view="rbac"]').click();
    await adminPage.locator("#rbacRolesTable").waitFor({ state: "visible" });
    await adminPage.waitForFunction(
      () => document.querySelector("#rbacRolesTable")?.innerText?.includes("billing_mgr"),
      { timeout: TIMEOUTS.browser },
    );
    const rolesText = await adminPage.locator("#rbacRolesTable").innerText();
    assert.match(rolesText, /billing_mgr/);
    assert.match(rolesText, /web_editor/);

    await adminPage.locator('[data-rbac-tab="simulator"]').click();
    await adminPage.locator("#rbacSimUser").selectOption(userId);
    await adminPage.locator("#rbacSimClient").selectOption(CLIENT_WEB);
    await adminPage.locator("#rbacSimResource").fill(RES_A);
    await adminPage.locator('[data-action="run-rbac-sim"]').click();
    await adminPage.locator("#rbacSimOutput .card").waitFor({ state: "visible" });
    const simText = await adminPage.locator("#rbacSimOutput").innerText();
    assert.match(simText, /billing_mgr/);
    assert.match(simText, /ops_reader/);
    assert.match(simText, /web_editor/);
    assert.match(simText, /orders:read/);
    assert.doesNotMatch(simText, /orders:write/);
    assert.doesNotMatch(simText, /billing:read/);
    assert.doesNotMatch(simText, /org_a_only/);
  });

  it("2. enforces audience-filtered permissions, client_roles split, ID token defaults, and CEL contract claims", async () => {
    const session = await newIsolatedContext(browser);
    try {
      const tokens = await authorizeLocalWithPkce(session, {
        clientId: CLIENT_WEB,
        scope: "openid profile email orders:read",
        resource: RES_A,
      });
      const at = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: RES_A,
      }).payload;
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENT_WEB,
      }).payload;

      assert.ok(at.roles.includes("billing_mgr"));
      assert.ok(at.roles.includes("ops_reader"));
      assert.ok(!at.roles.includes("org_a_only"));
      assert.ok(!at.roles.includes("org_member_role"));
      assert.deepEqual(at.client_roles, ["web_editor"]);
      assert.deepEqual(at.permissions, ["orders:read"]);
      assert.equal(at.is_billing_mgr, true);
      assert.deepEqual(at.orders_perms, ["orders:read"]);

      // ID token includes roles & client_roles, omits permissions by default.
      assert.ok(id.roles.includes("billing_mgr"));
      assert.deepEqual(id.client_roles, ["web_editor"]);
      assert.equal(id.permissions, undefined);

      // UserInfo requires an issuer-targeted access token (not an API-audience RFC 8707 token).
      const uiTokens = await authorizeLocalWithPkce(session, {
        clientId: CLIENT_WEB,
        scope: "openid profile email",
      });
      const uiRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/userinfo"), {
        headers: { Authorization: `Bearer ${uiTokens.access_token}` },
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      assert.equal(uiRes.status, 200);
      const ui = await uiRes.json();
      assert.ok(ui.roles.includes("billing_mgr"));
      assert.deepEqual(ui.client_roles, ["web_editor"]);
      assert.equal(ui.permissions, undefined);
    } finally {
      await session.close();
    }
  });

  it("3. isolates organization-scoped roles and expands organization_members.roles into RBAC permissions", async () => {
    const session = await newIsolatedContext(browser);
    try {
      const tokA = await authorizeLocalWithPkce(session, {
        clientId: CLIENT_WEB,
        scope: "openid profile orders:read orders:write",
        resource: RES_A,
        organization: "ft-rbac-org-a",
      });
      const atA = verifyJwtWithJwks(tokA.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: RES_A,
      }).payload;
      assert.ok(atA.roles.includes("org_a_only"), `expected org_a_only in ${JSON.stringify(atA.roles)}`);
      assert.ok(atA.roles.includes("org_member_role"), `expected org_member_role in ${JSON.stringify(atA.roles)}`);
      assert.ok(atA.permissions.includes("orders:read"), `expected orders:read in ${JSON.stringify(atA.permissions)}`);
      assert.ok(atA.permissions.includes("orders:write"), `expected orders:write in ${JSON.stringify(atA.permissions)}`);

      const tokB = await authorizeLocalWithPkce(session, {
        clientId: CLIENT_WEB,
        scope: "openid profile orders:read orders:write",
        resource: RES_A,
        organization: "ft-rbac-org-b",
      });
      const atB = verifyJwtWithJwks(tokB.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: RES_A,
      }).payload;
      assert.ok(!atB.roles.includes("org_a_only"), `org_a_only leaked into org B: ${JSON.stringify(atB.roles)}`);
      assert.ok(!atB.roles.includes("org_member_role"), `org_member_role leaked into org B: ${JSON.stringify(atB.roles)}`);
      assert.deepEqual(atB.permissions, ["orders:read"]);
    } finally {
      await session.close();
    }
  });

  it("4. issues M2M client_roles and enforces OBO token-exchange downscoping", async () => {
    assert.equal(
      (await bffApi(adminPage, `${ADMIN_PREFIX}/clients/${CLIENT_M2M}/roles`, {
        method: "PUT",
        body: JSON.stringify({ role_ids: [roleGroupId] }),
      })).status,
      200,
    );

    const m2mRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/token"), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: CLIENT_M2M,
        client_secret: CLIENT_M2M_SECRET,
        scope: "orders:read",
        resource: RES_A,
      }),
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    const m2m = await m2mRes.json();
    assert.equal(m2mRes.status, 200, JSON.stringify(m2m));
    const m2mAt = verifyJwtWithJwks(m2m.access_token, jwks, {
      issuer: ISSUERS.primary,
      audience: RES_A,
    }).payload;
    assert.deepEqual(m2mAt.roles, ["ops_reader"]);
    assert.deepEqual(m2mAt.permissions, ["orders:read"]);

    // RFC 8693 Token Exchange (OBO) on behalf of user.
    const session = await newIsolatedContext(browser);
    try {
      const userTok = await authorizeLocalWithPkce(session, {
        clientId: CLIENT_WEB,
        scope: "openid profile orders:read",
        resource: RES_A,
      });
      const oboRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/token"), {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
          client_id: CLIENT_OBO,
          client_secret: CLIENT_OBO_SECRET,
          subject_token: userTok.access_token,
          subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
          scope: "orders:read",
          resource: RES_A,
        }),
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      const obo = await oboRes.json();
      assert.equal(oboRes.status, 200, JSON.stringify(obo));
      const oboAt = verifyJwtWithJwks(obo.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: RES_A,
      }).payload;
      assert.deepEqual(oboAt.permissions, ["orders:read"]);
    } finally {
      await session.close();
    }
  });

  it("5. maps transient federated IdP claims into RBAC roles and permissions without creating a local user", async () => {
    const idpsResp = await bffApi(adminPage, `${ADMIN_PREFIX}/idps`);
    assert.equal(idpsResp.status, 200);
    const mockOidc = (idpsResp.json || []).find((i) => i.slug === IDPS.oidcSlug);
    assert.ok(mockOidc, `expected seeded IdP ${IDPS.oidcSlug}`);

    const origMapping = mockOidc.rbac_mapping || {
      group_claim: null,
      group_value_mapping: {},
      role_mapping_rules: [],
    };
    const saveIdp = async (rbacMapping) =>
      bffApi(adminPage, `${ADMIN_PREFIX}/idps`, {
        method: "POST",
        body: JSON.stringify({
          slug: mockOidc.slug,
          display_name: mockOidc.display_name,
          protocol: mockOidc.protocol,
          oidc: mockOidc.oidc,
          saml: mockOidc.saml,
          attribute_mapping: mockOidc.attribute_mapping || [],
          rbac_mapping: rbacMapping,
          tags: mockOidc.tags || {},
          enabled: true,
        }),
      });

    const saved = await saveIdp({
      group_claim: "groups",
      group_value_mapping: {},
      role_mapping_rules: [
        {
          source_claim: "email",
          match_value: USERS.fedOidc.email,
          target_role_name: "billing_mgr",
        },
      ],
    });
    assert.equal(saved.status, 201, JSON.stringify(saved));

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();
      const cbPromise = callbackServer.waitForCallback({ expectedState: state });

      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENT_WEB,
          scope: "openid profile email billing:read",
          state,
          nonce,
          codeChallenge: pkce.challenge,
          resource: RES_B,
        }),
        { waitUntil: "domcontentloaded" },
      );
      const oidcBtnSel = `a[href*="/federation/oidc/${IDPS.oidcSlug}/login"]`;
      await page.waitForSelector(oidcBtnSel);
      await Promise.all([
        page.waitForURL(/^http:\/\/127\.0\.0\.1:8080\/t\/ft-idp\/auth\/login/),
        page.click(oidcBtnSel),
      ]);
      await submitLocalLogin(page, USERS.fedOidc);

      const cb = await cbPromise;
      assert.ok(cb.code, `expected OAuth code after federated login, got ${JSON.stringify(cb)}`);
      assert.equal(cb.state, state);

      const tokens = await exchangeAuthCode({
        clientId: CLIENT_WEB,
        code: cb.code,
        codeVerifier: pkce.verifier,
        resource: RES_B,
      });
      const at = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: RES_B,
      }).payload;
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENT_WEB,
      }).payload;

      assert.deepEqual(at.roles, ["billing_mgr"]);
      assert.deepEqual(at.permissions, ["billing:read"]);
      assert.deepEqual(id.roles, ["billing_mgr"]);
      assert.equal(id.permissions, undefined);

      // Confirm transient federation did not persist a local user row.
      const usersCheck = await bffApi(
        adminPage,
        `${ADMIN_PREFIX}/users?search=${encodeURIComponent(USERS.fedOidc.email)}`,
      );
      assert.equal(usersCheck.status, 200);
      assert.equal(
        (usersCheck.json || []).some((u) => u.email === USERS.fedOidc.email),
        false,
        "transient federated user must not be persisted locally",
      );
    } finally {
      await session.close();
      await saveIdp(origMapping);
    }
  });
});
