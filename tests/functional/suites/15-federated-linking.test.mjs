import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  IDPS,
  ISSUERS,
  OAUTH_REDIRECT_URI,
  TENANTS,
  TIMEOUTS,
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

const PRIMARY_ADMIN = `/t/${TENANTS.primary}/admin`;
const IDP_TENANT = TENANTS.idp || "ft-idp";
const IDP_ADMIN = `/t/${IDP_TENANT}/admin`;
const CLIENT_WEB = "ft-link-web";

const JIT_EMAIL = "fl-jit@ft-link.test";
const JIT_PW = "FlJitPassword123!";
const UNVERIFIED_EMAIL = "fl-unverified@ft-link.test";
const UNVERIFIED_PW = "FlUnverPassword123!";
const CONFIRM_EMAIL = "fl-confirm@ft-link.test";
const CONFIRM_LOCAL_PW = "FlConfirmLocal123!";
const CONFIRM_IDP_PW = "FlConfirmIdp123!";
const AUTO_EMAIL = "fl-auto@ft-link.test";
const AUTO_LOCAL_PW = "FlAutoLocal123!";
const AUTO_IDP_PW = "FlAutoIdp123!";
const REJECT_EMAIL = "fl-reject@ft-link.test";
const REJECT_LOCAL_PW = "FlRejectLocal123!";
const REJECT_IDP_PW = "FlRejectIdp123!";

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
        json = null;
      }
      return { status: res.status, text, json };
    },
    { path, options },
  );
}

function buildAuthorizeUrl({ clientId, scope, state, nonce, codeChallenge }) {
  const u = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", clientId);
  u.searchParams.set("redirect_uri", OAUTH_REDIRECT_URI);
  u.searchParams.set("scope", scope);
  u.searchParams.set("state", state);
  u.searchParams.set("nonce", nonce);
  u.searchParams.set("code_challenge", codeChallenge);
  u.searchParams.set("code_challenge_method", "S256");
  return u.toString();
}

async function exchangeAuthCode({ clientId, code, codeVerifier }) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: clientId,
    redirect_uri: OAUTH_REDIRECT_URI,
    code,
    code_verifier: codeVerifier,
  });
  const res = await fetch(tenantUrl(TENANTS.primary, "/oauth/token"), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  const json = await res.json();
  assert.equal(res.status, 200, `token exchange failed: ${JSON.stringify(json)}`);
  return json;
}

describe("15. Persistent Federated Account Linking (Phase 2 Item 7b)", () => {
  let browser;
  let adminSession;
  let adminPage;
  let callbackServer;
  let jwks;
  let origIdp;
  let origIdpTenantSettings;

  let idpSreGroupId;
  let manualGroupId;
  let idpRoleId;
  let manualRoleId;

  let idpJitUserId;
  let primaryJitUserId;
  let confirmLocalUserId;
  let autoLocalUserId;
  let unverifiedLocalUserId;
  let rejectLocalUserId;

  async function saveMockIdp(overrides = {}) {
    const res = await bffApi(adminPage, `${PRIMARY_ADMIN}/idps`, {
      method: "POST",
      body: JSON.stringify({
        slug: origIdp.slug,
        display_name: origIdp.display_name,
        protocol: origIdp.protocol,
        oidc: origIdp.oidc,
        saml: origIdp.saml,
        attribute_mapping: origIdp.attribute_mapping || [],
        rbac_mapping: overrides.rbac_mapping ?? origIdp.rbac_mapping ?? {
          group_claim: null,
          group_value_mapping: {},
          role_mapping_rules: [],
        },
        provisioning_mode: overrides.provisioning_mode ?? origIdp.provisioning_mode ?? "transient",
        email_linking_policy:
          overrides.email_linking_policy ?? origIdp.email_linking_policy ?? "require_confirmation",
        tags: origIdp.tags || {},
        enabled: true,
      }),
    });
    assert.equal(res.status, 201, `saveMockIdp failed: ${JSON.stringify(res)}`);
  }

  async function startFedLogin(page, pkce, state, nonce) {
    await page.goto(
      buildAuthorizeUrl({
        clientId: CLIENT_WEB,
        scope: "openid profile email",
        state,
        nonce,
        codeChallenge: pkce.challenge,
      }),
      { waitUntil: "domcontentloaded" },
    );
    const oidcBtnSel = `a[href*="/federation/oidc/${IDPS.oidcSlug}/login"]`;
    await page.waitForSelector(oidcBtnSel);
    await Promise.all([
      page.waitForURL(new RegExp(`^http://127\\.0\\.0\\.1:8080/t/${IDP_TENANT}/auth/login`)),
      page.click(oidcBtnSel),
    ]);
  }

  async function createUser(prefix, payload) {
    const res = await bffApi(adminPage, `${prefix}/users`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    assert.equal(res.status, 201, `createUser(${prefix}, ${payload.email}) failed: ${JSON.stringify(res)}`);
    return res.json.id;
  }

  async function createGroup(prefix, name) {
    const res = await bffApi(adminPage, `${prefix}/groups`, {
      method: "POST",
      body: JSON.stringify({ name, description: name }),
    });
    assert.ok([200, 201].includes(res.status), `createGroup(${name}) failed: ${JSON.stringify(res)}`);
    return res.json.id;
  }

  before(async () => {
    callbackServer = await startOAuthCallbackServer();
    const jwksRes = await fetch(tenantUrl(TENANTS.primary, "/.well-known/jwks.json"));
    assert.equal(jwksRes.status, 200);
    jwks = await jwksRes.json();

    browser = await launchBrowser();
    adminSession = await newIsolatedContext(browser);
    adminPage = adminSession.page;
    await loginAdminBff(adminPage);
    await switchAdminTenant(adminPage, TENANTS.primary);

    // Ensure client exists on ft-primary
    const cRes = await bffApi(adminPage, `${PRIMARY_ADMIN}/clients`, {
      method: "POST",
      body: JSON.stringify({
        id: CLIENT_WEB,
        name: "Federated Linking Web",
        kind: "public",
        auth_method: "none",
        redirect_uris: [OAUTH_REDIRECT_URI],
        allowed_grants: ["authorization_code", "refresh_token"],
        allowed_scopes: "openid profile email offline_access",
        consent_required: false,
        enabled: true,
      }),
    });
    assert.ok([200, 201].includes(cRes.status), `create client failed: ${JSON.stringify(cRes)}`);

    // Snapshot original mock OIDC IdP config so we restore it cleanly.
    const idpsResp = await bffApi(adminPage, `${PRIMARY_ADMIN}/idps`);
    assert.equal(idpsResp.status, 200);
    origIdp = (idpsResp.json || []).find((i) => i.slug === IDPS.oidcSlug);
    assert.ok(origIdp, `expected seeded IdP ${IDPS.oidcSlug}`);

    // Ensure ft-idp emits groups in ID tokens so group-claim provenance sync can be verified end-to-end.
    const idpSettingsRes = await bffApi(adminPage, `${IDP_ADMIN}/tenant/settings`);
    assert.equal(idpSettingsRes.status, 200, JSON.stringify(idpSettingsRes));
    origIdpTenantSettings = idpSettingsRes.json.settings;
    const updIdpSettings = await bffApi(adminPage, `${IDP_ADMIN}/tenant/settings`, {
      method: "PUT",
      body: JSON.stringify({
        ...origIdpTenantSettings,
        include_groups_in_id_token: true,
        include_groups_in_access_token: true,
      }),
    });
    assert.equal(updIdpSettings.status, 200, JSON.stringify(updIdpSettings));

    // Ensure ft-idp includes groups in ID token / claims if configured
    idpSreGroupId = await createGroup(IDP_ADMIN, "fl-idp-sre");
    manualGroupId = await createGroup(PRIMARY_ADMIN, "fl-manual-grp");

    const rIdp = await bffApi(adminPage, `${PRIMARY_ADMIN}/roles`, {
      method: "POST",
      body: JSON.stringify({ name: "fl_idp_role", display_name: "FL IdP Role" }),
    });
    assert.equal(rIdp.status, 201, JSON.stringify(rIdp));
    idpRoleId = rIdp.json.id;

    const rManual = await bffApi(adminPage, `${PRIMARY_ADMIN}/roles`, {
      method: "POST",
      body: JSON.stringify({ name: "fl_manual_role", display_name: "FL Manual Role" }),
    });
    assert.equal(rManual.status, 201, JSON.stringify(rManual));
    manualRoleId = rManual.json.id;

    // Create upstream test users in ft-idp
    idpJitUserId = await createUser(IDP_ADMIN, {
      email: JIT_EMAIL,
      display_name: "FL JIT User",
      password: JIT_PW,
      email_verified: true,
      enabled: true,
    });
    const setGrp = await bffApi(adminPage, `${IDP_ADMIN}/users/${idpJitUserId}/groups`, {
      method: "PUT",
      body: JSON.stringify({ group_ids: [idpSreGroupId] }),
    });
    assert.ok([200, 204].includes(setGrp.status), JSON.stringify(setGrp));

    await createUser(IDP_ADMIN, {
      email: UNVERIFIED_EMAIL,
      display_name: "FL Unverified Upstream",
      password: UNVERIFIED_PW,
      email_verified: true,
      enabled: true,
    });
    await createUser(IDP_ADMIN, {
      email: CONFIRM_EMAIL,
      display_name: "FL Confirm Upstream",
      password: CONFIRM_IDP_PW,
      email_verified: true,
      enabled: true,
    });
    await createUser(IDP_ADMIN, {
      email: AUTO_EMAIL,
      display_name: "FL Auto Upstream",
      password: AUTO_IDP_PW,
      email_verified: true,
      enabled: true,
    });
    await createUser(IDP_ADMIN, {
      email: REJECT_EMAIL,
      display_name: "FL Reject Upstream",
      password: REJECT_IDP_PW,
      email_verified: true,
      enabled: true,
    });

    // Create matching local users in ft-primary
    unverifiedLocalUserId = await createUser(PRIMARY_ADMIN, {
      email: UNVERIFIED_EMAIL,
      display_name: "FL Unverified Local",
      password: UNVERIFIED_PW,
      email_verified: false,
      enabled: true,
    });
    confirmLocalUserId = await createUser(PRIMARY_ADMIN, {
      email: CONFIRM_EMAIL,
      display_name: "FL Confirm Local",
      password: CONFIRM_LOCAL_PW,
      email_verified: true,
      enabled: true,
    });
    autoLocalUserId = await createUser(PRIMARY_ADMIN, {
      email: AUTO_EMAIL,
      display_name: "FL Auto Local",
      password: AUTO_LOCAL_PW,
      email_verified: true,
      enabled: true,
    });
    rejectLocalUserId = await createUser(PRIMARY_ADMIN, {
      email: REJECT_EMAIL,
      display_name: "FL Reject Local",
      password: REJECT_LOCAL_PW,
      email_verified: true,
      enabled: true,
    });
  });

  after(async () => {
    if (adminPage && origIdpTenantSettings) {
      await bffApi(adminPage, `${IDP_ADMIN}/tenant/settings`, {
        method: "PUT",
        body: JSON.stringify(origIdpTenantSettings),
      });
    }
    if (adminPage && origIdp) {
      await saveMockIdp({
        rbac_mapping: origIdp.rbac_mapping,
        provisioning_mode: origIdp.provisioning_mode,
        email_linking_policy: origIdp.email_linking_policy,
      });
    }
    await callbackServer?.close();
    await adminSession?.close();
    await browser?.close();
  });

  it("1. jit_linked provisions local user, syncs/revokes IdP provenance grants, preserves manual grants, and shows Admin UI panel", async () => {
    await saveMockIdp({
      provisioning_mode: "jit_linked",
      email_linking_policy: "require_confirmation",
      rbac_mapping: {
        group_claim: "groups",
        group_value_mapping: {},
        role_mapping_rules: [
          {
            source_claim: "groups",
            match_value: "fl-idp-sre",
            target_role_name: "fl_idp_role",
          },
        ],
      },
    });

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();
      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await startFedLogin(page, pkce, state, nonce);
      await submitLocalLogin(page, { email: JIT_EMAIL, password: JIT_PW });

      const cb = await cbPromise;
      assert.ok(cb.code, `expected code, got ${JSON.stringify(cb)}`);
      const tokens = await exchangeAuthCode({
        clientId: CLIENT_WEB,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const at = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: ISSUERS.primary,
      }).payload;
      primaryJitUserId = at.sub;
      assert.ok((at.roles || []).includes("fl_idp_role"), `expected fl_idp_role in ${JSON.stringify(at.roles)}`);

      // Verify persisted local user & linked identity via Admin API
      const idResp = await bffApi(adminPage, `${PRIMARY_ADMIN}/users/${primaryJitUserId}/identities`);
      assert.equal(idResp.status, 200, JSON.stringify(idResp));
      assert.equal(idResp.json.length, 1);
      assert.equal(idResp.json[0].email, JIT_EMAIL);

      // Assign manual group & manual role on ft-primary
      const mg = await bffApi(adminPage, `${PRIMARY_ADMIN}/users/${primaryJitUserId}/groups`, {
        method: "PUT",
        body: JSON.stringify({ group_ids: [manualGroupId] }),
      });
      assert.ok([200, 204].includes(mg.status), JSON.stringify(mg));
      const mr = await bffApi(adminPage, `${PRIMARY_ADMIN}/users/${primaryJitUserId}/roles`, {
        method: "PUT",
        body: JSON.stringify({ role_ids: [manualRoleId] }),
      });
      assert.equal(mr.status, 200, JSON.stringify(mr));

      // Remove user from upstream group fl-idp-sre and re-login in a fresh context
      const rmGrp = await bffApi(adminPage, `${IDP_ADMIN}/users/${idpJitUserId}/groups`, {
        method: "PUT",
        body: JSON.stringify({ group_ids: [] }),
      });
      assert.ok([200, 204].includes(rmGrp.status), JSON.stringify(rmGrp));
    } finally {
      await session.close();
    }

    const session2 = await newIsolatedContext(browser);
    try {
      const { page } = session2;
      const pkce2 = generatePkce();
      const state2 = randomToken();
      const nonce2 = randomToken();
      callbackServer.reset();
      const cb2Promise = callbackServer.waitForCallback({ expectedState: state2 });
      await startFedLogin(page, pkce2, state2, nonce2);
      await submitLocalLogin(page, { email: JIT_EMAIL, password: JIT_PW });
      const cb2 = await cb2Promise;
      const tokens2 = await exchangeAuthCode({
        clientId: CLIENT_WEB,
        code: cb2.code,
        codeVerifier: pkce2.verifier,
      });
      const at2 = verifyJwtWithJwks(tokens2.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: ISSUERS.primary,
      }).payload;
      assert.equal(at2.sub, primaryJitUserId);
      assert.ok(!(at2.roles || []).includes("fl_idp_role"), "IdP-synced role must be revoked");
      assert.ok((at2.roles || []).includes("fl_manual_role"), "manual role must be preserved");

      // Confirm manual group membership preserved and IdP-synced group removed
      const grpList = await bffApi(adminPage, `${PRIMARY_ADMIN}/groups`);
      assert.equal(grpList.status, 200);
      const idpSyncedGrp = (grpList.json || []).find((g) => g.name === "fl-idp-sre");
      const userCheck = await bffApi(
        adminPage,
        `${PRIMARY_ADMIN}/users?search=${encodeURIComponent(JIT_EMAIL)}`,
      );
      assert.equal(userCheck.status, 200);
      const uRow = (userCheck.json || []).find((u) => u.id === primaryJitUserId);
      assert.ok(uRow, "expected JIT-provisioned user in primary tenant");
      assert.ok(
        (uRow.group_ids || []).includes(manualGroupId),
        `manual group ${manualGroupId} must be preserved in ${JSON.stringify(uRow.group_ids)}`,
      );
      if (idpSyncedGrp) {
        assert.ok(
          !(uRow.group_ids || []).includes(idpSyncedGrp.id),
          `IdP-synced group fl-idp-sre (${idpSyncedGrp.id}) must be revoked from ${JSON.stringify(uRow.group_ids)}`,
        );
      }
    } finally {
      await session2.close();
    }

    // Verify Admin Console User Details shows Linked Federated Identities panel
    await adminPage.reload({ waitUntil: "domcontentloaded" });
    await switchAdminTenant(adminPage, TENANTS.primary);
    await adminPage.click('button[data-nav="users"], [data-view="users"]');
    const userBtnSel = `button[data-action="open-user-detail"][data-user-id="${primaryJitUserId}"]`;
    await adminPage.waitForSelector(userBtnSel, { timeout: TIMEOUTS.uiAction });
    await adminPage.click(userBtnSel);
    await adminPage.waitForSelector("#udIdentitiesPanel", { timeout: TIMEOUTS.uiAction });
    await adminPage.waitForFunction(
      (email) => {
        const panel = document.getElementById("udIdentitiesPanel");
        return Boolean(
          panel &&
            panel.textContent?.includes(email) &&
            panel.querySelector("[data-unlink-identity]"),
        );
      },
      JIT_EMAIL,
      { timeout: TIMEOUTS.uiAction },
    );
  });

  it("2. rejects auto_link_verified_email when local email_verified is false", async () => {
    await saveMockIdp({
      provisioning_mode: "jit_linked",
      email_linking_policy: "auto_link_verified_email",
    });

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      await startFedLogin(page, pkce, randomToken(), randomToken());
      const [resp] = await Promise.all([
        page.waitForResponse((r) => r.url().includes(`/federation/oidc/${IDPS.oidcSlug}/callback`)),
        submitLocalLogin(page, { email: UNVERIFIED_EMAIL, password: UNVERIFIED_PW }),
      ]);
      assert.ok(resp.status() >= 400, `expected rejection status, got ${resp.status()}`);
      const ids = await bffApi(adminPage, `${PRIMARY_ADMIN}/users/${unverifiedLocalUserId}/identities`);
      assert.equal(ids.status, 200);
      assert.equal(ids.json.length, 0, "must never auto-link unverified email");
    } finally {
      await session.close();
    }
  });

  it("3. require_confirmation prompts for password, rejects wrong password, and links on valid password", async () => {
    await saveMockIdp({
      provisioning_mode: "jit_linked",
      email_linking_policy: "require_confirmation",
    });

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();
      const cbPromise = callbackServer.waitForCallback({ expectedState: state });

      await startFedLogin(page, pkce, state, nonce);
      await submitLocalLogin(page, { email: CONFIRM_EMAIL, password: CONFIRM_IDP_PW });
      await page.waitForSelector('form[action*="/federation/link/confirm"]');

      // Wrong password must fail with 401 and leave account unlinked
      await page.fill('input[name="password"]', "WrongPassword!");
      const [badResp] = await Promise.all([
        page.waitForResponse((r) => r.url().includes("/federation/link/confirm")),
        page.click('button[type="submit"]'),
      ]);
      assert.equal(badResp.status(), 401);
      const idsBefore = await bffApi(adminPage, `${PRIMARY_ADMIN}/users/${confirmLocalUserId}/identities`);
      assert.equal(idsBefore.json.length, 0);

      // Correct password links and completes OAuth code exchange
      await page.fill('input[name="password"]', CONFIRM_LOCAL_PW);
      await page.click('button[type="submit"]');
      const cb = await cbPromise;
      const tokens = await exchangeAuthCode({
        clientId: CLIENT_WEB,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const at = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: ISSUERS.primary,
      }).payload;
      assert.equal(at.sub, confirmLocalUserId);

      const idsAfter = await bffApi(adminPage, `${PRIMARY_ADMIN}/users/${confirmLocalUserId}/identities`);
      assert.equal(idsAfter.json.length, 1);
    } finally {
      await session.close();
    }
  });

  it("4. auto_link_verified_email links immediately when both sides are verified", async () => {
    await saveMockIdp({
      provisioning_mode: "jit_linked",
      email_linking_policy: "auto_link_verified_email",
    });

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();
      const cbPromise = callbackServer.waitForCallback({ expectedState: state });

      await startFedLogin(page, pkce, state, nonce);
      await submitLocalLogin(page, { email: AUTO_EMAIL, password: AUTO_IDP_PW });
      const cb = await cbPromise;
      const tokens = await exchangeAuthCode({
        clientId: CLIENT_WEB,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const at = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
        audience: ISSUERS.primary,
      }).payload;
      assert.equal(at.sub, autoLocalUserId);

      const ids = await bffApi(adminPage, `${PRIMARY_ADMIN}/users/${autoLocalUserId}/identities`);
      assert.equal(ids.json.length, 1);
    } finally {
      await session.close();
    }
  });

  it("5. reject_conflict rejects login and /account/security enforces last-auth-method guard + self-service link/unlink", async () => {
    await saveMockIdp({
      provisioning_mode: "jit_linked",
      email_linking_policy: "reject_conflict",
    });

    // Matching-email login must be rejected cleanly
    const rejSession = await newIsolatedContext(browser);
    try {
      const { page } = rejSession;
      await startFedLogin(page, generatePkce(), randomToken(), randomToken());
      const [resp] = await Promise.all([
        page.waitForResponse((r) => r.url().includes(`/federation/oidc/${IDPS.oidcSlug}/callback`)),
        submitLocalLogin(page, { email: REJECT_EMAIL, password: REJECT_IDP_PW }),
      ]);
      assert.ok(resp.status() >= 400, `expected reject_conflict rejection, got ${resp.status()}`);
    } finally {
      await rejSession.close();
    }

    // Last-auth-method guard on passwordless JIT user from Test 1
    const jitSession = await newIsolatedContext(browser);
    try {
      const { page } = jitSession;
      await page.goto(tenantUrl(TENANTS.primary, "/auth/login"), { waitUntil: "domcontentloaded" });
      await page.waitForSelector(`a[href*="/federation/oidc/${IDPS.oidcSlug}/login"]`);
      await Promise.all([
        page.waitForURL(new RegExp(`^http://127\\.0\\.0\\.1:8080/t/${IDP_TENANT}/auth/login`)),
        page.click(`a[href*="/federation/oidc/${IDPS.oidcSlug}/login"]`),
      ]);
      await submitLocalLogin(page, { email: JIT_EMAIL, password: JIT_PW });
      await page.waitForURL(new RegExp(`/t/${TENANTS.primary}/account/security`));

      const listRes = await page.evaluate(async (slug) => {
        const r = await fetch(`/t/${slug}/account/identities`);
        return { status: r.status, json: await r.json() };
      }, TENANTS.primary);
      assert.equal(listRes.status, 200);
      assert.equal(listRes.json.linked.length, 1);
      assert.equal(listRes.json.can_unlink_last, false);

      const unlinkBlocked = await page.evaluate(async ({ slug, id }) => {
        const r = await fetch(`/t/${slug}/account/identities/${id}`, { method: "DELETE" });
        return { status: r.status, text: await r.text() };
      }, { slug: TENANTS.primary, id: listRes.json.linked[0].id });
      assert.equal(unlinkBlocked.status, 400, `expected 400 last-auth-method guard, got ${JSON.stringify(unlinkBlocked)}`);
    } finally {
      await jitSession.close();
    }

    // Self-service link & unlink for password-bearing local user
    const selfSession = await newIsolatedContext(browser);
    try {
      const { page } = selfSession;
      await page.goto(tenantUrl(TENANTS.primary, "/auth/login"), { waitUntil: "domcontentloaded" });
      await submitLocalLogin(page, { email: REJECT_EMAIL, password: REJECT_LOCAL_PW });
      await page.waitForURL(new RegExp(`/t/${TENANTS.primary}/account/security`));

      const linkSel = `a[href*="/account/identities/link/${IDPS.oidcSlug}"]`;
      await page.waitForSelector(linkSel);
      await Promise.all([
        page.waitForURL(new RegExp(`^http://127\\.0\\.0\\.1:8080/t/${IDP_TENANT}/auth/login`)),
        page.click(linkSel),
      ]);
      await submitLocalLogin(page, { email: REJECT_EMAIL, password: REJECT_IDP_PW });
      await page.waitForURL(new RegExp(`/t/${TENANTS.primary}/account/security\\?linked=${IDPS.oidcSlug}`));

      const linkedList = await page.evaluate(async (slug) => {
        const r = await fetch(`/t/${slug}/account/identities`);
        return { status: r.status, json: await r.json() };
      }, TENANTS.primary);
      assert.equal(linkedList.status, 200);
      assert.equal(linkedList.json.linked.length, 1);
      assert.equal(linkedList.json.can_unlink_last, true);

      const unlinkOk = await page.evaluate(async ({ slug, id }) => {
        const r = await fetch(`/t/${slug}/account/identities/${id}`, { method: "DELETE" });
        return { status: r.status };
      }, { slug: TENANTS.primary, id: linkedList.json.linked[0].id });
      assert.equal(unlinkOk.status, 204);
    } finally {
      await selfSession.close();
    }
  });
});
