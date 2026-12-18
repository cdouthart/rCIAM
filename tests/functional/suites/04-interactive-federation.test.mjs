import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  CLIENTS,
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
import {
  startOAuthCallbackServer,
  startSamlIdpServer,
} from "../lib/callbacks.mjs";
import {
  launchBrowser,
  newIsolatedContext,
  submitLocalLogin,
} from "../lib/browser.mjs";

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

function buildAuthorizeUrl({ state, nonce, codeChallenge }) {
  const url = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", CLIENTS.webNoConsent.id);
  url.searchParams.set("redirect_uri", OAUTH_REDIRECT_URI);
  url.searchParams.set("scope", "openid profile email");
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

describe("04 - Interactive OIDC & SAML Federation (Headless Browser)", () => {
  let browser;
  let callbackServer;
  let samlIdp;
  let jwks;

  before(async () => {
    browser = await launchBrowser();
    callbackServer = await startOAuthCallbackServer();
    samlIdp = await startSamlIdpServer();
    jwks = await fetchPrimaryJwks();
  });

  after(async () => {
    await samlIdp?.close();
    await callbackServer?.close();
    await browser?.close();
  });

  it("authenticates via upstream OIDC IdP (ft-idp) with JIT provisioning", async () => {
    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(
        buildAuthorizeUrl({ state, nonce, codeChallenge: pkce.challenge }),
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
      assert.ok(cb.code, "expected OAuth code after OIDC federation");
      assert.equal(cb.state, state);

      const tokens = await exchangeAuthCode({
        clientId: CLIENTS.webNoConsent.id,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENTS.webNoConsent.id,
      });
      assert.equal(id.payload.email, USERS.fedOidc.email);

      const uiRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/userinfo"), {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      assert.equal(uiRes.status, 200);
      const userinfo = await uiRes.json();
      assert.equal(userinfo.sub, id.payload.sub);
      assert.equal(userinfo.email, USERS.fedOidc.email);
    } finally {
      await session.close();
    }
  });

  it("authenticates via upstream SAML 2.0 IdP with HTTP-POST assertion", async () => {
    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();
      samlIdp.reset();

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(
        buildAuthorizeUrl({ state, nonce, codeChallenge: pkce.challenge }),
        { waitUntil: "domcontentloaded" },
      );

      const samlBtnSel = `a[href*="/federation/saml/${IDPS.samlSlug}/login"]`;
      await page.waitForSelector(samlBtnSel);
      await Promise.all([
        page.waitForURL(/^http:\/\/127\.0\.0\.1:18081\/callback/),
        page.click(samlBtnSel),
      ]);

      const samlRequests = samlIdp.getRequests();
      assert.ok(samlRequests.length >= 1, "expected SAMLRequest received by mock IdP");
      assert.ok(samlRequests[0].relayState, "expected RelayState on SAMLRequest");

      const cb = await cbPromise;
      assert.ok(cb.code, "expected OAuth code after SAML federation");
      assert.equal(cb.state, state);

      const tokens = await exchangeAuthCode({
        clientId: CLIENTS.webNoConsent.id,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENTS.webNoConsent.id,
      });
      assert.equal(id.payload.email, USERS.fedSaml.email);
    } finally {
      await session.close();
    }
  });
});
