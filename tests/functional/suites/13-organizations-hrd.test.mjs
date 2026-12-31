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

const ORG_CONTRACT_SLUG = "ft-org-claims";
const CLIENT_DISABLED = "ft-org-disabled";
const CLIENT_REQUIRED = "ft-org-required";
const CLIENT_HRD = "ft-org-hrd";
const INVITEE_EMAIL = "invitee-b2b@acme-b2b.test";
const INVITEE_PASSWORD = "InviteePassword123!";
const NON_MEMBER_EMAIL = "nonmember-b2b@other-org.test";
const NON_MEMBER_PASSWORD = "NonMemberPassword123!";
const HRD_USER_EMAIL = "alice@hrd-corp.test";
const HRD_USER_PASSWORD = "HrdAlicePassword123!";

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

async function exchangeAuthCode({ clientId, code, codeVerifier }) {
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: clientId,
    code,
    redirect_uri: OAUTH_REDIRECT_URI,
    code_verifier: codeVerifier,
  });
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

async function pushPar({ clientId, state, nonce, codeChallenge, organization }) {
  const form = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: OAUTH_REDIRECT_URI,
    scope: "openid profile email offline_access",
    state,
    nonce,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
  });
  if (organization) {
    form.set("organization", organization);
  }
  const res = await fetch(tenantUrl(TENANTS.primary, "/oauth/par"), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, json };
}

function buildAuthorizeUrl({ clientId, state, nonce, codeChallenge, organization, requestUri }) {
  const url = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
  url.searchParams.set("client_id", clientId);
  if (requestUri) {
    url.searchParams.set("request_uri", requestUri);
    return url.toString();
  }
  url.searchParams.set("response_type", "code");
  url.searchParams.set("redirect_uri", OAUTH_REDIRECT_URI);
  url.searchParams.set("scope", "openid profile email offline_access");
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (organization) {
    url.searchParams.set("organization", organization);
  }
  return url.toString();
}

describe("13 - B2B Organizations & Email-Domain HRD (E2E)", () => {
  let browser;
  let adminSession;
  let adminPage;
  let callbackServer;
  let jwks;
  let localUserId;
  let capturedInviteToken = null;
  let createdOrgIds = [];

  before(async () => {
    browser = await launchBrowser();
    callbackServer = await startOAuthCallbackServer();
    jwks = await fetchPrimaryJwks();

    adminSession = await newIsolatedContext(browser);
    adminPage = adminSession.page;
    await loginAdminBff(adminPage);
    await switchAdminTenant(adminPage, TENANTS.primary);

    // Ensure clean slate if re-run against kept volumes.
    for (const slug of ["acme-b2b", "hrd-corp"]) {
      await bffApi(adminPage, `/t/${TENANTS.primary}/admin/organizations/${slug}`, {
        method: "DELETE",
      });
    }

    // Look up USERS.local UUID.
    const usersRes = await bffApi(
      adminPage,
      `/t/${TENANTS.primary}/admin/users?search=${encodeURIComponent(USERS.local.email)}`,
    );
    assert.equal(usersRes.status, 200);
    const localUser = (usersRes.json || []).find((u) => u.email === USERS.local.email);
    assert.ok(localUser, `expected seeded user ${USERS.local.email}`);
    localUserId = localUser.id;

    // Ensure tenant token contract mapping org context into JWT claims.
    const contractRes = await bffApi(
      adminPage,
      `/t/${TENANTS.primary}/admin/contracts/${ORG_CONTRACT_SLUG}`,
      {
        method: "PUT",
        body: JSON.stringify({
          display_name: "FT Org Claims",
          claims: [
            {
              name: "org_id",
              target: "both",
              claim_type: "string",
              source: { kind: "path", value: "org.id" },
            },
            {
              name: "org_slug",
              target: "both",
              claim_type: "string",
              source: { kind: "path", value: "org.slug" },
            },
            {
              name: "org_roles",
              target: "both",
              claim_type: "string_list",
              source: { kind: "path", value: "org.roles" },
            },
          ],
        }),
      },
    );
    assert.equal(contractRes.status, 200, `contract upsert failed: ${JSON.stringify(contractRes.json)}`);

    // Provision dedicated test clients for each organization_mode & HRD flow.
    for (const spec of [
      {
        id: CLIENT_DISABLED,
        name: "FT Org Disabled",
        organization_mode: "disabled",
        auth_flow_slug: null,
        token_contract: null,
      },
      {
        id: CLIENT_REQUIRED,
        name: "FT Org Required",
        organization_mode: "required",
        auth_flow_slug: null,
        token_contract: `tenant:${ORG_CONTRACT_SLUG}`,
      },
      {
        id: CLIENT_HRD,
        name: "FT Org HRD",
        organization_mode: "optional",
        auth_flow_slug: "identifier-first-hrd",
        token_contract: `tenant:${ORG_CONTRACT_SLUG}`,
      },
    ]) {
      const res = await bffApi(adminPage, `/t/${TENANTS.primary}/admin/clients`, {
        method: "POST",
        body: JSON.stringify({
          id: spec.id,
          name: spec.name,
          kind: "public",
          auth_method: "none",
          redirect_uris: [OAUTH_REDIRECT_URI],
          allowed_scopes: "openid profile email offline_access",
          allowed_grants: ["authorization_code", "refresh_token"],
          consent_required: false,
          enabled: true,
          organization_mode: spec.organization_mode,
          auth_flow_slug: spec.auth_flow_slug,
          token_contract: spec.token_contract,
        }),
      });
      assert.ok(res.status === 200 || res.status === 201, `client ${spec.id} upsert failed: ${JSON.stringify(res.json)}`);
    }

    // Helper to ensure a fresh verified local user exists on a given tenant.
    const ensureUser = async (tenant, email, password, displayName) => {
      const existing = await bffApi(
        adminPage,
        `/t/${tenant}/admin/users?search=${encodeURIComponent(email)}`,
      );
      const found = (existing.json || []).find((u) => u.email === email);
      if (found) return found.id;
      const created = await bffApi(adminPage, `/t/${tenant}/admin/users`, {
        method: "POST",
        body: JSON.stringify({
          email,
          display_name: displayName,
          password,
          email_verified: true,
          enabled: true,
        }),
      });
      assert.ok(
        created.status === 200 || created.status === 201,
        `failed creating user ${email} on ${tenant}: ${JSON.stringify(created.json)}`,
      );
      return created.json.id;
    };

    await ensureUser(TENANTS.primary, INVITEE_EMAIL, INVITEE_PASSWORD, "Invitee B2B");
    await ensureUser(TENANTS.primary, NON_MEMBER_EMAIL, NON_MEMBER_PASSWORD, "Non-Member B2B");
    await ensureUser(TENANTS.idp, HRD_USER_EMAIL, HRD_USER_PASSWORD, "HRD Alice");
  });

  after(async () => {
    if (adminPage) {
      for (const id of createdOrgIds) {
        await bffApi(adminPage, `/t/${TENANTS.primary}/admin/organizations/${id}`, {
          method: "DELETE",
        });
      }
      await bffApi(adminPage, `/t/${TENANTS.primary}/admin/organizations/acme-b2b`, {
        method: "DELETE",
      });
      await bffApi(adminPage, `/t/${TENANTS.primary}/admin/organizations/hrd-corp`, {
        method: "DELETE",
      });
    }
    await adminSession?.close();
    await callbackServer?.close();
    await browser?.close();
  });

  it("manages organizations, members, invitations, and domain uniqueness via Admin UI & API", async () => {
    await adminPage.click('button.nav-item[data-view="organizations"]');
    await adminPage.waitForSelector("#view-organizations:not(.hidden)");

    await adminPage.click('button[data-action="open-org-modal"]');
    await adminPage.waitForSelector("#orgModal:not(.hidden)");
    await adminPage.fill("#orgSlug", "acme-b2b");
    await adminPage.fill("#orgDisplayName", "Acme B2B");
    await adminPage.fill("#orgVerifiedDomains", "acme-b2b.test");
    await adminPage.click("#orgModal details.advanced-settings > summary");
    await adminPage.fill("#orgBrandDisplayName", "Acme B2B Portal");
    await adminPage.fill("#orgBrandPrimaryColor", "#0f766e");
    await adminPage.click('button[data-action="submit-org"]');

    await adminPage.waitForSelector('#organizationsTable tr:has-text("acme-b2b")');

    // Duplicate verified domain is rejected with 409 Conflict.
    const dupRes = await bffApi(adminPage, `/t/${TENANTS.primary}/admin/organizations`, {
      method: "POST",
      body: JSON.stringify({
        slug: "acme-dup",
        display_name: "Acme Duplicate",
        verified_domains: ["ACME-B2B.TEST"],
      }),
    });
    assert.equal(dupRes.status, 409, `expected 409 on duplicate domain, got ${JSON.stringify(dupRes)}`);

    // Open org detail, add USERS.local with roles, and create invitation.
    await adminPage.click('#organizationsTable tr:has-text("acme-b2b") button[data-action="open-org-detail"]');
    await adminPage.waitForSelector("#view-organization-detail:not(.hidden)");
    await adminPage.waitForSelector(`#odAddMemberUser option[value="${localUserId}"]`, { state: "attached" });
    await adminPage.selectOption("#odAddMemberUser", localUserId);
    await adminPage.fill("#odAddMemberRoles", "org_admin, billing");
    await adminPage.click('button[data-action="add-org-member"]');
    await adminPage.waitForSelector(`#odMembersTable tr:has-text("${USERS.local.email}")`);

    // Create invitation and capture one-time token from banner.
    await adminPage.fill("#odInviteEmail", INVITEE_EMAIL);
    await adminPage.fill("#odInviteRoles", "member");
    await adminPage.click('button[data-action="create-org-invitation"]');
    await adminPage.waitForSelector("#orgInviteSecretBanner:not(.hidden)");
    capturedInviteToken = (await adminPage.textContent("#orgInviteSecretToken")).trim();
    assert.ok(
      capturedInviteToken.startsWith("orginv_"),
      `expected orginv_ token prefix, got ${capturedInviteToken}`,
    );

    // Listing invitations never exposes raw tokens.
    const invListRes = await bffApi(
      adminPage,
      `/t/${TENANTS.primary}/admin/organizations/acme-b2b/invitations`,
    );
    assert.equal(invListRes.status, 200);
    assert.ok(invListRes.json.length >= 1);
    for (const inv of invListRes.json) {
      assert.equal(inv.token, undefined, "raw invitation token must not be returned on list");
      assert.equal(inv.token_hash, undefined, "token hash must not be exposed on list");
    }
  });

  it("enforces client organization_mode on /oauth/authorize, /oauth/par, and non-members", async () => {
    const pkce = generatePkce();
    const state = randomToken();
    const nonce = randomToken();

    // disabled client rejects organization parameter on PAR and authorize.
    const parDisabled = await pushPar({
      clientId: CLIENT_DISABLED,
      state,
      nonce,
      codeChallenge: pkce.challenge,
      organization: "acme-b2b",
    });
    assert.equal(parDisabled.status, 400, `expected 400 on disabled client PAR, got ${JSON.stringify(parDisabled)}`);

    const authDisabledRes = await fetch(
      buildAuthorizeUrl({
        clientId: CLIENT_DISABLED,
        state,
        nonce,
        codeChallenge: pkce.challenge,
        organization: "acme-b2b",
      }),
      { redirect: "manual", signal: AbortSignal.timeout(TIMEOUTS.http) },
    );
    assert.ok(
      authDisabledRes.status === 400 ||
        (authDisabledRes.headers.get("location") || "").includes("invalid_request"),
      `expected disabled client authorize rejection, got ${authDisabledRes.status} ${authDisabledRes.headers.get("location")}`,
    );

    // required client rejects missing organization parameter on PAR and authorize.
    const parRequired = await pushPar({
      clientId: CLIENT_REQUIRED,
      state,
      nonce,
      codeChallenge: pkce.challenge,
    });
    assert.equal(parRequired.status, 400, `expected 400 on required client PAR without org, got ${JSON.stringify(parRequired)}`);

    const authRequiredRes = await fetch(
      buildAuthorizeUrl({
        clientId: CLIENT_REQUIRED,
        state,
        nonce,
        codeChallenge: pkce.challenge,
      }),
      { redirect: "manual", signal: AbortSignal.timeout(TIMEOUTS.http) },
    );
    assert.ok(
      authRequiredRes.status === 400 ||
        (authRequiredRes.headers.get("location") || "").includes("invalid_request"),
      `expected required client authorize rejection, got ${authRequiredRes.status} ${authRequiredRes.headers.get("location")}`,
    );

    // Non-member attempting to authorize for acme-b2b is denied.
    const nonMemberSession = await newIsolatedContext(browser);
    try {
      const { page } = nonMemberSession;
      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENT_REQUIRED,
          state: randomToken(),
          nonce: randomToken(),
          codeChallenge: pkce.challenge,
          organization: "acme-b2b",
        }),
        { waitUntil: "domcontentloaded" },
      );
      await submitLocalLogin(page, {
        email: NON_MEMBER_EMAIL,
        password: NON_MEMBER_PASSWORD,
      });
      const currentUrl = page.url();
      const bodyText = await page.textContent("body");
      assert.ok(
        currentUrl.includes("access_denied") ||
          /not a member|access denied|organization/i.test(bodyText || ""),
        `expected non-member denial, got url=${currentUrl}`,
      );
    } finally {
      await nonMemberSession.close();
    }
  });

  it("renders org branding via PAR, emits org JWT claims, and revokes refresh on member removal", async () => {
    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();

      const par = await pushPar({
        clientId: CLIENT_REQUIRED,
        state,
        nonce,
        codeChallenge: pkce.challenge,
        organization: "acme-b2b",
      });
      assert.equal(par.status, 201, `PAR push failed: ${JSON.stringify(par)}`);
      assert.ok(par.json.request_uri, "expected request_uri from PAR");

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENT_REQUIRED,
          requestUri: par.json.request_uri,
        }),
        { waitUntil: "domcontentloaded" },
      );

      // Assert per-organization branding override renders on hosted login screen.
      const loginBody = await page.textContent("body");
      assert.match(loginBody || "", /Acme B2B Portal/, "expected org branding display_name on login page");

      await submitLocalLogin(page, USERS.local);
      let cb;
      try {
        cb = await cbPromise;
      } catch (err) {
        const body = await page.textContent("body").catch(() => "");
        throw new Error(`${err.message} | final_url=${page.url()} | body=${(body || "").slice(0, 400)}`);
      }
      assert.ok(cb.code, "expected auth code after org login");

      const tokens = await exchangeAuthCode({
        clientId: CLIENT_REQUIRED,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      assert.ok(tokens.refresh_token, "expected refresh_token for offline_access");

      const access = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
      });
      assert.ok(access.payload.org_id, "expected org_id claim");
      assert.equal(access.payload.org_slug, "acme-b2b");
      assert.deepEqual(
        [...(access.payload.org_roles || [])].sort(),
        ["billing", "org_admin"],
      );

      // Rotate refresh token once while member is active -> succeeds.
      const rot1Res = await fetch(tenantUrl(TENANTS.primary, "/oauth/token"), {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: CLIENT_REQUIRED,
          refresh_token: tokens.refresh_token,
        }).toString(),
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      const rot1 = await rot1Res.json();
      assert.equal(rot1Res.status, 200, `expected refresh rotation success, got ${JSON.stringify(rot1)}`);
      assert.ok(rot1.refresh_token);

      // Remove member from acme-b2b, then next refresh fails immediately.
      const rmRes = await bffApi(
        adminPage,
        `/t/${TENANTS.primary}/admin/organizations/acme-b2b/members/${localUserId}`,
        { method: "DELETE" },
      );
      assert.ok(rmRes.status === 200 || rmRes.status === 204);

      const rot2Res = await fetch(tenantUrl(TENANTS.primary, "/oauth/token"), {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: CLIENT_REQUIRED,
          refresh_token: rot1.refresh_token,
        }).toString(),
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      assert.ok(
        rot2Res.status === 400 || rot2Res.status === 401 || rot2Res.status === 403,
        `expected refresh failure after member removal, got ${rot2Res.status}`,
      );
    } finally {
      await session.close();
    }
  });

  it("auto-redirects to upstream OIDC IdP via Email-Domain HRD and emits org claims", async () => {
    // Look up upstream OIDC IdP UUID on ft-primary.
    const idpsRes = await bffApi(adminPage, `/t/${TENANTS.primary}/admin/idps`);
    assert.equal(idpsRes.status, 200);
    const oidcIdp = (idpsRes.json || []).find((i) => i.slug === IDPS.oidcSlug);
    assert.ok(oidcIdp, `expected IdP ${IDPS.oidcSlug} on ${TENANTS.primary}`);

    // Create hrd-corp org with dedicated domain hrd-corp.test (does not collide with example.com).
    const createOrg = await bffApi(adminPage, `/t/${TENANTS.primary}/admin/organizations`, {
      method: "POST",
      body: JSON.stringify({
        slug: "hrd-corp",
        display_name: "HRD Corp",
        verified_domains: ["hrd-corp.test"],
        enabled: true,
      }),
    });
    assert.equal(createOrg.status, 201, `failed creating hrd-corp: ${JSON.stringify(createOrg.json)}`);
    createdOrgIds.push(createOrg.json.id);

    const bindRes = await bffApi(
      adminPage,
      `/t/${TENANTS.primary}/admin/organizations/hrd-corp/idps`,
      {
        method: "POST",
        body: JSON.stringify({ idp_id: oidcIdp.id, auto_redirect: true }),
      },
    );
    assert.ok(bindRes.status === 200 || bindRes.status === 201, `bind IdP failed: ${JSON.stringify(bindRes.json)}`);

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();

      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENT_HRD,
          state,
          nonce,
          codeChallenge: pkce.challenge,
        }),
        { waitUntil: "domcontentloaded" },
      );

      // Submit identifier-first email -> should auto-redirect straight to ft-idp login!
      await page.waitForSelector("#email");
      await page.fill("#email", HRD_USER_EMAIL);
      await Promise.all([
        page.waitForURL(/^http:\/\/127\.0\.0\.1:8080\/t\/ft-idp\/auth\/login/),
        page.click('button[type="submit"]'),
      ]);

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await submitLocalLogin(page, {
        email: HRD_USER_EMAIL,
        password: HRD_USER_PASSWORD,
      });

      let cb;
      try {
        cb = await cbPromise;
      } catch (err) {
        const body = await page.textContent("body").catch(() => "");
        throw new Error(`${err.message} | final_url=${page.url()} | body=${(body || "").slice(0, 400)}`);
      }
      assert.ok(cb.code, "expected auth code after HRD federation");

      const tokens = await exchangeAuthCode({
        clientId: CLIENT_HRD,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const access = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
      });
      assert.equal(access.payload.org_slug, "hrd-corp");
    } finally {
      await session.close();
    }
  });

  it("accepts single-use invitation for matching verified email and rejects replay", async () => {
    assert.ok(capturedInviteToken, "expected captured invitation token from first test");

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      // Establish verified browser session for INVITEE_EMAIL on ft-primary.
      await page.goto(tenantUrl(TENANTS.primary, "/auth/login"), {
        waitUntil: "domcontentloaded",
      });
      await submitLocalLogin(page, {
        email: INVITEE_EMAIL,
        password: INVITEE_PASSWORD,
      });

      const acceptUrl = tenantUrl(
        TENANTS.primary,
        `/auth/invitations/accept?token=${encodeURIComponent(capturedInviteToken)}`,
      );
      await page.goto(acceptUrl, { waitUntil: "domcontentloaded" });
      await page.waitForSelector('form button[type="submit"]');
      await Promise.all([
        page.waitForNavigation({ waitUntil: "load" }),
        page.click('form button[type="submit"]'),
      ]);
      const okText = await page.textContent("body");
      assert.match(okText || "", /joined|accepted/i, "expected invitation acceptance confirmation");

      // Confirm membership was granted via API.
      const membersRes = await bffApi(
        adminPage,
        `/t/${TENANTS.primary}/admin/organizations/acme-b2b/members`,
      );
      assert.equal(membersRes.status, 200);
      assert.ok(
        (membersRes.json.items || []).some((m) => m.email === INVITEE_EMAIL),
        "expected invitee in acme-b2b members list",
      );

      // Replay acceptance with same token -> rejected.
      const replayRes = await page.evaluate(
        async ({ url, token }) => {
          const r = await fetch(url, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify({ token }),
          });
          return { status: r.status, text: await r.text() };
        },
        {
          url: tenantUrl(TENANTS.primary, "/auth/invitations/accept"),
          token: capturedInviteToken,
        },
      );
      assert.ok(
        replayRes.status === 400 || replayRes.status === 404 || replayRes.status === 409,
        `expected replay rejection, got ${replayRes.status} ${replayRes.text}`,
      );
    } finally {
      await session.close();
    }
  });
});
