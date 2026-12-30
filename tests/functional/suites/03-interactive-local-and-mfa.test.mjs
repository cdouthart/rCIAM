import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  CLIENTS,
  ISSUERS,
  OAUTH_REDIRECT_URI,
  RCIAM_BASE_URL,
  TENANTS,
  TIMEOUTS,
  USERS,
  tenantUrl,
} from "../lib/config.mjs";
import {
  generatePkce,
  generateTotp,
  randomToken,
  verifyJwtWithJwks,
} from "../lib/crypto.mjs";
import {
  clearMessages,
  extractEmailOtpCode,
  extractVerificationLink,
  waitForMessage,
} from "../lib/mailpit.mjs";
import { startOAuthCallbackServer } from "../lib/callbacks.mjs";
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

async function exchangeAuthCode({ clientId, code, codeVerifier, redirectUri = OAUTH_REDIRECT_URI }) {
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: clientId,
    code,
    redirect_uri: redirectUri,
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

function buildAuthorizeUrl({
  clientId,
  scope = "openid profile email offline_access tools:read",
  state,
  nonce,
  codeChallenge,
  acrValues,
}) {
  const url = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", OAUTH_REDIRECT_URI);
  url.searchParams.set("scope", scope);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (acrValues) {
    url.searchParams.set("acr_values", acrValues);
  }
  return url.toString();
}

describe("03 - Interactive Local Login, Self-Registration & MFA (Headless Browser)", () => {
  let browser;
  let callbackServer;
  let jwks;

  before(async () => {
    browser = await launchBrowser();
    callbackServer = await startOAuthCallbackServer();
    jwks = await fetchPrimaryJwks();
  });

  after(async () => {
    await callbackServer?.close();
    await browser?.close();
  });

  it("completes local login + consent for ft-web-consent and verifies tokens + userinfo", async () => {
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
          clientId: CLIENTS.webConsent.id,
          state,
          nonce,
          codeChallenge: pkce.challenge,
        }),
        { waitUntil: "domcontentloaded" },
      );

      await submitLocalLogin(page, USERS.local);

      await page.waitForSelector('button[value="approve"]');
      const h1 = await page.textContent("h1");
      assert.ok(h1.includes("FT Web App (Consent)"), `unexpected consent heading: ${h1}`);
      const scopeText = await page.textContent(".rciam-scope-list");
      assert.ok(scopeText.includes("tools:read"), `missing tools:read in consent scopes: ${scopeText}`);

      await Promise.all([
        page.waitForURL(/^http:\/\/127\.0\.0\.1:18081\/callback/),
        page.click('button[value="approve"]'),
      ]);

      const cb = await cbPromise;
      assert.ok(cb.code, "expected authorization code");
      assert.equal(cb.state, state);

      const tokens = await exchangeAuthCode({
        clientId: CLIENTS.webConsent.id,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      assert.ok(tokens.access_token);
      assert.ok(tokens.id_token);
      assert.ok(tokens.refresh_token);

      const access = verifyJwtWithJwks(tokens.access_token, jwks, {
        issuer: ISSUERS.primary,
      });
      assert.ok(
        Array.isArray(access.payload.groups) &&
          access.payload.groups.includes("ft-members"),
      );

      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENTS.webConsent.id,
      });
      assert.equal(id.payload.nonce, nonce);
      assert.equal(id.payload.email, USERS.local.email);
      assert.ok(
        Array.isArray(id.payload.groups) && id.payload.groups.includes("ft-members"),
      );

      const uiRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/userinfo"), {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      assert.equal(uiRes.status, 200);
      const userinfo = await uiRes.json();
      assert.equal(userinfo.sub, id.payload.sub);
      assert.equal(userinfo.email, USERS.local.email);
    } finally {
      await session.close();
    }
  });

  it("signs in as Admin-UI-created user ft-ui-user@example.com on ft-ui-spa without consent", async () => {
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
          clientId: "ft-ui-spa",
          state,
          nonce,
          codeChallenge: pkce.challenge,
        }),
        { waitUntil: "domcontentloaded" },
      );

      await submitLocalLogin(page, {
        email: "ft-ui-user@example.com",
        password: "FtPassword123!",
      });

      const cb = await cbPromise;
      assert.ok(cb.code);
      assert.ok(
        page.url().startsWith(OAUTH_REDIRECT_URI),
        `expected direct redirect without consent, got ${page.url()}`,
      );

      const tokens = await exchangeAuthCode({
        clientId: "ft-ui-spa",
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: "ft-ui-spa",
      });
      assert.equal(id.payload.email, "ft-ui-user@example.com");
      assert.ok(
        Array.isArray(id.payload.groups) && id.payload.groups.includes("ft-ui-group"),
        `expected ft-ui-group in id_token.groups: ${JSON.stringify(id.payload.groups)}`,
      );
    } finally {
      await session.close();
    }
  });

  it("self-registers ft-selfreg@example.com, verifies email via Mailpit, and logs in", async () => {
    await clearMessages();
    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      await page.goto(tenantUrl(TENANTS.primary, "/auth/login"), {
        waitUntil: "domcontentloaded",
      });
      await Promise.all([
        page.waitForURL(/\/auth\/register/),
        page.click('a:has-text("Create an account")'),
      ]);

      await page.fill("#email", "ft-selfreg@example.com");
      await page.fill("#given_name", "Self");
      await page.fill("#family_name", "Registered");
      await page.fill("#password", "FtPassword123!");
      await page.fill("#password_confirm", "FtPassword123!");
      await page.waitForFunction(() => !document.getElementById("submitBtn")?.disabled);

      await Promise.all([
        page.waitForNavigation({ waitUntil: "load" }),
        page.click("#submitBtn"),
      ]);
      const pendingText = await page.textContent(".ok");
      assert.ok(pendingText.toLowerCase().includes("check your email"));

      const msg = await waitForMessage({ to: "ft-selfreg@example.com" });
      const rawVerifyLink = extractVerificationLink(msg, TENANTS.primary);
      const verifyUrl = new URL(rawVerifyLink, RCIAM_BASE_URL).toString();

      await page.goto(verifyUrl, { waitUntil: "domcontentloaded" });
      const verifiedText = await page.textContent(".ok");
      assert.ok(
        verifiedText.toLowerCase().includes("verified"),
        `unexpected verification message: ${verifiedText}`,
      );

      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENTS.webNoConsent.id,
          state,
          nonce,
          codeChallenge: pkce.challenge,
        }),
        { waitUntil: "domcontentloaded" },
      );

      await submitLocalLogin(page, {
        email: "ft-selfreg@example.com",
        password: "FtPassword123!",
      });

      const cb = await cbPromise;
      assert.ok(cb.code);
      const tokens = await exchangeAuthCode({
        clientId: CLIENTS.webNoConsent.id,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENTS.webNoConsent.id,
      });
      assert.equal(id.payload.email, "ft-selfreg@example.com");
      assert.ok(
        Array.isArray(id.payload.groups) && id.payload.groups.includes("ft-members"),
      );
    } finally {
      await session.close();
    }
  });

  it("enrolls TOTP inline during local-mfa-required flow and verifies TOTP on subsequent login", async () => {
    let enrolledTotpSecret;
    let enrollStep;

    // Step 1: Inline TOTP enrollment via acr_values=urn:rciam:loa:2
    const enrollSession = await newIsolatedContext(browser);
    try {
      const { page } = enrollSession;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENTS.webNoConsent.id,
          state,
          nonce,
          codeChallenge: pkce.challenge,
          acrValues: "urn:rciam:loa:2",
        }),
        { waitUntil: "domcontentloaded" },
      );

      await submitLocalLogin(page, USERS.mfaTotp);
      await page.waitForSelector("#totp-secret");
      enrolledTotpSecret = (await page.textContent("#totp-secret")).trim();
      assert.ok(enrolledTotpSecret.length >= 16);

      enrollStep = Math.floor(Date.now() / 1000 / 30);
      const totpCode = generateTotp(enrolledTotpSecret, { timestampMs: enrollStep * 30_000 });
      await page.fill("#code", totpCode);
      await Promise.all([
        page.waitForURL(/^http:\/\/127\.0\.0\.1:18081\/callback/),
        page.click('button[type="submit"]'),
      ]);

      const cb = await cbPromise;
      assert.ok(cb.code);
      const tokens = await exchangeAuthCode({
        clientId: CLIENTS.webNoConsent.id,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENTS.webNoConsent.id,
      });
      assert.equal(id.payload.acr, "urn:rciam:loa:2");
      assert.ok(Array.isArray(id.payload.amr));
      assert.ok(id.payload.amr.includes("pwd"));
      assert.ok(id.payload.amr.includes("otp"));
    } finally {
      await enrollSession.close();
    }

    // Step 2: Subsequent login in fresh browser context using default browser-default flow
    const loginSession = await newIsolatedContext(browser);
    try {
      const { page } = loginSession;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENTS.webNoConsent.id,
          state,
          nonce,
          codeChallenge: pkce.challenge,
        }),
        { waitUntil: "domcontentloaded" },
      );

      await submitLocalLogin(page, USERS.mfaTotp);
      await page.waitForSelector("#method");
      assert.equal(await page.inputValue("#method"), "totp");

      // Use the next TOTP step if still in the same 30s window so replay protection passes.
      const loginStep = Math.floor(Date.now() / 1000 / 30);
      const totpCode = generateTotp(enrolledTotpSecret, {
        timestampMs: loginStep * 30_000,
        offsetSteps: loginStep === enrollStep ? 1 : 0,
      });
      await page.fill("#code", totpCode);
      await Promise.all([
        page.waitForURL(/^http:\/\/127\.0\.0\.1:18081\/callback/),
        page.click('button[type="submit"]'),
      ]);

      const cb = await cbPromise;
      assert.ok(cb.code);
      const tokens = await exchangeAuthCode({
        clientId: CLIENTS.webNoConsent.id,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENTS.webNoConsent.id,
      });
      assert.ok(Array.isArray(id.payload.amr));
      assert.ok(id.payload.amr.includes("pwd"));
      assert.ok(id.payload.amr.includes("otp"));
    } finally {
      await loginSession.close();
    }
  });

  it("verifies Email OTP via Mailpit using Admin-UI-created ft-email-otp-flow", async () => {
    await clearMessages();
    const session = await newIsolatedContext(browser);
    try {
      const { context, page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      callbackServer.reset();

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(
        buildAuthorizeUrl({
          clientId: CLIENTS.webNoConsent.id,
          state,
          nonce,
          codeChallenge: pkce.challenge,
          acrValues: "urn:rciam:ft:email-otp",
        }),
        { waitUntil: "domcontentloaded" },
      );

      await submitLocalLogin(page, USERS.mfaEmail);
      await page.waitForSelector("#method");
      assert.equal(await page.inputValue("#method"), "email_otp");

      const cookies = await context.cookies();
      const flowCookie = cookies.find((c) => c.name === "rciam_flow_sid");
      assert.ok(flowCookie?.value, "expected rciam_flow_sid cookie");

      const dispatchRes = await fetch(
        tenantUrl(TENANTS.primary, `/auth/flow/${encodeURIComponent(flowCookie.value)}/step`),
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind: "email_otp", code: null }),
          signal: AbortSignal.timeout(TIMEOUTS.http),
        },
      );
      assert.equal(dispatchRes.status, 200);

      const otpMsg = await waitForMessage({ to: USERS.mfaEmail.email });
      const otpCode = extractEmailOtpCode(otpMsg);
      assert.match(otpCode, /^\d{6}$/);

      await page.fill("#code", otpCode);
      await Promise.all([
        page.waitForURL(/^http:\/\/127\.0\.0\.1:18081\/callback/),
        page.click('button[type="submit"]'),
      ]);

      const cb = await cbPromise;
      assert.ok(cb.code);
      const tokens = await exchangeAuthCode({
        clientId: CLIENTS.webNoConsent.id,
        code: cb.code,
        codeVerifier: pkce.verifier,
      });
      const id = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: CLIENTS.webNoConsent.id,
      });
      assert.equal(id.payload.acr, "urn:rciam:ft:email-otp");
      assert.ok(Array.isArray(id.payload.amr));
      assert.ok(id.payload.amr.includes("pwd"));
      assert.ok(id.payload.amr.includes("otp_email"));
    } finally {
      await session.close();
    }
  });
});
