import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  RCIAM_BASE_URL,
  TENANTS,
  TIMEOUTS,
  tenantUrl,
} from "../lib/config.mjs";
import {
  launchBrowser,
  loginAdminBff,
  newIsolatedContext,
} from "../lib/browser.mjs";

const WEBAUTHN_TENANT_SLUG = `ft-webauthn-${Date.now()}`;
const WEBAUTHN_ORIGIN = new URL(RCIAM_BASE_URL).origin;
const WEBAUTHN_RP_ID = new URL(RCIAM_BASE_URL).hostname;
const RELATED_ORIGIN = "https://alt.localhost:8443";
const TEST_USER = {
  email: "passkey-e2e@example.test",
  password: "FtPasskeyPassword123!",
  displayName: "Passkey E2E User",
};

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

async function pageJsonFetch(page, url, options = {}) {
  return page.evaluate(
    async ({ url: targetUrl, options: reqOpts }) => {
      const res = await fetch(targetUrl, {
        credentials: "include",
        ...reqOpts,
        headers: {
          ...(reqOpts.body ? { "Content-Type": "application/json" } : {}),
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
    { url, options },
  );
}

async function enrollWebAuthnInPage(page, optionsPayload, { securityKey, name }) {
  return page.evaluate(
    async ({ optionsPayload: opts, securityKey: isSecKey, name: label }) => {
      const b64uToBytes = (str) => {
        const padded = str.replace(/-/g, "+").replace(/_/g, "/");
        const padLen = (4 - (padded.length % 4)) % 4;
        const bin = atob(padded + "=".repeat(padLen));
        return Uint8Array.from(bin, (c) => c.charCodeAt(0));
      };
      const bytesToB64u = (buf) => {
        const bytes = new Uint8Array(buf);
        let bin = "";
        for (const b of bytes) bin += String.fromCharCode(b);
        return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
      };

      const pk = opts.options.publicKey ?? opts.options;
      pk.challenge = b64uToBytes(pk.challenge);
      if (pk.user?.id) pk.user.id = b64uToBytes(pk.user.id);
      if (Array.isArray(pk.excludeCredentials)) {
        pk.excludeCredentials = pk.excludeCredentials.map((c) => ({
          ...c,
          id: b64uToBytes(c.id),
        }));
      }

      const cred = await navigator.credentials.create({ publicKey: pk });
      const response = {
        id: cred.id,
        rawId: bytesToB64u(cred.rawId),
        type: cred.type,
        response: {
          attestationObject: bytesToB64u(cred.response.attestationObject),
          clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
          transports:
            typeof cred.response.getTransports === "function"
              ? cred.response.getTransports()
              : undefined,
        },
        extensions: cred.getClientExtensionResults?.() ?? {},
      };

      const res = await fetch(
        `/t/${encodeURIComponent(window.__rciamWebAuthnTenant)}/account/authenticators/webauthn/verify`,
        {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge_id: opts.challenge_id,
            security_key: isSecKey,
            name: label,
            response,
          }),
        },
      );
      const text = await res.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = text;
      }
      return { status: res.status, json };
    },
    { optionsPayload, securityKey, name },
  );
}

async function authenticateWebAuthnInPage(page, optionsPayload) {
  return page.evaluate(async (opts) => {
    const b64uToBytes = (str) => {
      const padded = str.replace(/-/g, "+").replace(/_/g, "/");
      const padLen = (4 - (padded.length % 4)) % 4;
      const bin = atob(padded + "=".repeat(padLen));
      return Uint8Array.from(bin, (c) => c.charCodeAt(0));
    };
    const bytesToB64u = (buf) => {
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };

    const pk = opts.options.publicKey ?? opts.options;
    pk.challenge = b64uToBytes(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      pk.allowCredentials = pk.allowCredentials.map((c) => ({
        ...c,
        id: b64uToBytes(c.id),
      }));
    }

    const cred = await navigator.credentials.get({ publicKey: pk });
    const response = {
      id: cred.id,
      rawId: bytesToB64u(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: bytesToB64u(cred.response.authenticatorData),
        clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
        signature: bytesToB64u(cred.response.signature),
        userHandle: cred.response.userHandle
          ? bytesToB64u(cred.response.userHandle)
          : null,
      },
      extensions: cred.getClientExtensionResults?.() ?? {},
    };

    const res = await fetch(
      `/t/${encodeURIComponent(window.__rciamWebAuthnTenant)}/auth/webauthn/authenticate/verify`,
      {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_id: opts.challenge_id,
          response,
        }),
      },
    );
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = text;
    }
    return { status: res.status, json };
  }, optionsPayload);
}

describe("11 - WebAuthn Level 3 Passkeys & FIDO2 Security Keys (Playwright Virtual Authenticator)", () => {
  let browser;
  let adminSession;
  let tenantCreated = false;
  let steppedUpCookies = [];

  before(async () => {
    assert.equal(
      WEBAUTHN_RP_ID,
      "localhost",
      `WebAuthn E2E suite requires localhost origin so Secure tx cookies work (got ${RCIAM_BASE_URL})`,
    );

    browser = await launchBrowser();
    adminSession = await newIsolatedContext(browser);
    await loginAdminBff(adminSession.page);

    const createTenant = await bffApi(
      adminSession.page,
      `/t/${TENANTS.admin}/admin/tenants`,
      {
        method: "POST",
        body: JSON.stringify({
          slug: WEBAUTHN_TENANT_SLUG,
          display_name: "WebAuthn E2E Tenant",
          issuer: `${WEBAUTHN_ORIGIN}/t/${WEBAUTHN_TENANT_SLUG}`,
          enabled: true,
        }),
      },
    );
    assert.equal(
      createTenant.status,
      201,
      `failed to create temp tenant: ${createTenant.status} ${JSON.stringify(createTenant.json)}`,
    );
    tenantCreated = true;

    const getSettings = await bffApi(
      adminSession.page,
      `/t/${WEBAUTHN_TENANT_SLUG}/admin/tenant/settings`,
    );
    assert.equal(getSettings.status, 200);

    const updated = structuredClone(getSettings.json.settings ?? getSettings.json);
    updated.authenticators = {
      ...updated.authenticators,
      totp: { ...(updated.authenticators?.totp ?? {}), enabled: true },
      webauthn: {
        ...(updated.authenticators?.webauthn ?? {}),
        enabled: true,
        rp_id: WEBAUTHN_RP_ID,
        allowed_origins: [WEBAUTHN_ORIGIN],
        related_origins: [RELATED_ORIGIN],
        allow_synced_passkeys: true,
        allow_device_bound_passkeys: true,
        allow_roaming_security_keys: true,
        user_verification_passwordless: "required",
        user_verification_second_factor: "preferred",
      },
    };
    const putSettings = await bffApi(
      adminSession.page,
      `/t/${WEBAUTHN_TENANT_SLUG}/admin/tenant/settings`,
      {
        method: "PUT",
        body: JSON.stringify(updated),
      },
    );
    assert.equal(
      putSettings.status,
      200,
      `failed to enable WebAuthn policy: ${putSettings.status} ${JSON.stringify(putSettings.json)}`,
    );

    const createUser = await bffApi(
      adminSession.page,
      `/t/${WEBAUTHN_TENANT_SLUG}/admin/users`,
      {
        method: "POST",
        body: JSON.stringify({
          email: TEST_USER.email,
          display_name: TEST_USER.displayName,
          password: TEST_USER.password,
          email_verified: true,
          enabled: true,
        }),
      },
    );
    assert.ok(
      createUser.status === 200 || createUser.status === 201,
      `failed to create WebAuthn user: ${createUser.status} ${JSON.stringify(createUser.json)}`,
    );
  });

  after(async () => {
    if (tenantCreated && adminSession?.page) {
      await bffApi(
        adminSession.page,
        `/t/${TENANTS.admin}/admin/tenants/${WEBAUTHN_TENANT_SLUG}`,
        { method: "DELETE" },
      ).catch(() => {});
    }
    await adminSession?.close();
    await browser?.close();
  });

  it("publishes WebAuthn Related Origin Requests metadata at /.well-known/webauthn", async () => {
    const res = await fetch(
      tenantUrl(WEBAUTHN_TENANT_SLUG, "/.well-known/webauthn"),
      { signal: AbortSignal.timeout(TIMEOUTS.http) },
    );
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body.origins, [RELATED_ORIGIN]);
  });

  it("enrolls and authenticates a platform resident passkey (CTAP2 internal)", async () => {
    const session = await newIsolatedContext(browser);
    const cdp = await session.context.newCDPSession(session.page);
    let authenticatorId;
    try {
      await cdp.send("WebAuthn.enable");
      const added = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          transport: "internal",
          hasResidentKey: true,
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      });
      authenticatorId = added.authenticatorId;

      await session.page.goto(
        tenantUrl(WEBAUTHN_TENANT_SLUG, "/.well-known/openid-configuration"),
        { waitUntil: "domcontentloaded" },
      );
      await session.page.evaluate((slug) => {
        window.__rciamWebAuthnTenant = slug;
      }, WEBAUTHN_TENANT_SLUG);

      // Establish authenticated session via password login.
      const loginRes = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/auth/login`,
        {
          method: "POST",
          body: JSON.stringify({
            email: TEST_USER.email,
            password: TEST_USER.password,
          }),
        },
      );
      assert.equal(loginRes.status, 200, `login failed: ${JSON.stringify(loginRes)}`);

      // Start and complete passkey enrollment.
      const optsRes = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/account/authenticators/webauthn/options`,
        { method: "POST", body: JSON.stringify({ security_key: false }) },
      );
      assert.equal(optsRes.status, 200, `enroll options failed: ${JSON.stringify(optsRes)}`);

      const enrollRes = await enrollWebAuthnInPage(session.page, optsRes.json, {
        securityKey: false,
        name: "Platform Passkey",
      });
      assert.equal(enrollRes.status, 201, `enroll verify failed: ${JSON.stringify(enrollRes)}`);
      assert.equal(enrollRes.json.name, "Platform Passkey");
      assert.equal(enrollRes.json.status, "active");

      // Clear all cookies so login proves unauthenticated discoverable passkey auth.
      await session.context.clearCookies();

      const authOpts = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/auth/webauthn/authenticate/options`,
        { method: "POST", body: JSON.stringify({}) },
      );
      assert.equal(authOpts.status, 200, `auth options failed: ${JSON.stringify(authOpts)}`);

      const authVerify = await authenticateWebAuthnInPage(session.page, authOpts.json);
      assert.equal(authVerify.status, 200, `auth verify failed: ${JSON.stringify(authVerify)}`);
      assert.equal(authVerify.json.authenticated, true);
      assert.ok(authVerify.json.amr.includes("fido"), `expected fido in amr: ${JSON.stringify(authVerify.json.amr)}`);
      assert.ok(authVerify.json.amr.includes("uv"), `expected uv in amr: ${JSON.stringify(authVerify.json.amr)}`);
      steppedUpCookies = await session.context.cookies();
    } finally {
      if (authenticatorId) {
        await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId }).catch(() => {});
      }
      await session.close();
    }
  });

  it("enrolls, authenticates, revokes, and rejects a revoked USB FIDO2 security key", async () => {
    const session = await newIsolatedContext(browser);
    const cdp = await session.context.newCDPSession(session.page);
    let authenticatorId;
    try {
      await cdp.send("WebAuthn.enable");
      const added = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          transport: "usb",
          hasResidentKey: true,
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      });
      authenticatorId = added.authenticatorId;

      await session.page.goto(
        tenantUrl(WEBAUTHN_TENANT_SLUG, "/.well-known/openid-configuration"),
        { waitUntil: "domcontentloaded" },
      );
      await session.page.evaluate((slug) => {
        window.__rciamWebAuthnTenant = slug;
      }, WEBAUTHN_TENANT_SLUG);

      // Enrolling a second strong factor requires phishing-resistant step-up authentication.
      // Reuse the elevated passkey session cookie captured in the previous test.
      assert.ok(steppedUpCookies.length > 0, "expected stepped-up passkey session cookie");
      await session.context.addCookies(steppedUpCookies);

      const optsRes = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/account/authenticators/webauthn/options`,
        { method: "POST", body: JSON.stringify({ security_key: true }) },
      );
      assert.equal(optsRes.status, 200, `security key options failed: ${JSON.stringify(optsRes)}`);

      const enrollRes = await enrollWebAuthnInPage(session.page, optsRes.json, {
        securityKey: true,
        name: "USB FIDO2 Key",
      });
      assert.equal(enrollRes.status, 201, `security key enroll failed: ${JSON.stringify(enrollRes)}`);
      const securityKeyId = enrollRes.json.id;

      // Confirm authenticator appears in self-service listing.
      const listRes = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/account/authenticators`,
      );
      assert.equal(listRes.status, 200);
      assert.ok(
        listRes.json.some((a) => a.id === securityKeyId && a.name === "USB FIDO2 Key"),
        `expected USB FIDO2 Key in list: ${JSON.stringify(listRes.json)}`,
      );

      // Authenticate discoverably with the USB security key on a clean cookie jar.
      await session.context.clearCookies();
      const authOpts = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/auth/webauthn/authenticate/options`,
        { method: "POST", body: JSON.stringify({}) },
      );
      assert.equal(authOpts.status, 200);

      const authVerify = await authenticateWebAuthnInPage(session.page, authOpts.json);
      assert.equal(authVerify.status, 200, `security key auth failed: ${JSON.stringify(authVerify)}`);
      assert.equal(authVerify.json.authenticated, true);
      assert.ok(authVerify.json.amr.includes("fido"));

      // Revoke the USB security key using the freshly elevated session (platform passkey remains active).
      const revokeRes = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/account/authenticators/${securityKeyId}?revoke_sessions=true&reason=e2e-revocation`,
        { method: "DELETE" },
      );
      assert.equal(revokeRes.status, 200, `revoke failed: ${JSON.stringify(revokeRes)}`);
      assert.equal(revokeRes.json.revoked_id, securityKeyId);
      assert.equal(revokeRes.json.sessions_revoked, true);
      assert.ok(revokeRes.json.credential_id_b64u, "expected Signal API credential_id_b64u hint");

      // Subsequent assertion with the revoked key must be rejected (403).
      await session.context.clearCookies();
      const postRevokeOpts = await pageJsonFetch(
        session.page,
        `/t/${WEBAUTHN_TENANT_SLUG}/auth/webauthn/authenticate/options`,
        { method: "POST", body: JSON.stringify({}) },
      );
      assert.equal(postRevokeOpts.status, 200);

      const postRevokeVerify = await authenticateWebAuthnInPage(session.page, postRevokeOpts.json);
      assert.equal(
        postRevokeVerify.status,
        403,
        `expected revoked security key to fail with 403, got ${postRevokeVerify.status}: ${JSON.stringify(postRevokeVerify.json)}`,
      );
    } finally {
      if (authenticatorId) {
        await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId }).catch(() => {});
      }
      await session.close();
    }
  });
});
