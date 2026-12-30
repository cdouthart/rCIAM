import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  CLIENTS,
  ISSUERS,
  RCIAM_BASE_URL,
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
  launchBrowser,
  loginAdminBff,
  newIsolatedContext,
  submitLocalLogin,
  switchAdminTenant,
} from "../lib/browser.mjs";

const SLO_HOST = "127.0.0.1";
const SLO_PORT = 18084;
const SLO_BASE = `http://${SLO_HOST}:${SLO_PORT}`;
const SLO_CALLBACK_URI = `${SLO_BASE}/callback`;
const SLO_SIGNED_OUT_URI = `${SLO_BASE}/signed-out`;
const SLO_FRONTCHANNEL_URI = `${SLO_BASE}/frontchannel-logout`;
const SLO_CLIENT_ID = "ft-slo-spa";

async function startSloTestServer() {
  const callbacks = [];
  const frontchannelHits = [];
  const signedOutHits = [];

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", SLO_BASE);
    if (reqUrl.pathname === "/callback") {
      callbacks.push({
        code: reqUrl.searchParams.get("code"),
        state: reqUrl.searchParams.get("state"),
        error: reqUrl.searchParams.get("error"),
        url: reqUrl.toString(),
      });
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body><h1>Callback</h1></body></html>");
      return;
    }
    if (reqUrl.pathname === "/frontchannel-logout") {
      frontchannelHits.push({
        iss: reqUrl.searchParams.get("iss"),
        sid: reqUrl.searchParams.get("sid"),
        url: reqUrl.toString(),
      });
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body>FC Logout OK</body></html>");
      return;
    }
    if (reqUrl.pathname === "/signed-out") {
      signedOutHits.push({
        state: reqUrl.searchParams.get("state"),
        url: reqUrl.toString(),
      });
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body><h1>Signed Out Target</h1></body></html>");
      return;
    }
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not found");
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ host: SLO_HOST, port: SLO_PORT }, resolve);
  });

  return {
    callbacks,
    frontchannelHits,
    signedOutHits,
    reset() {
      callbacks.length = 0;
      frontchannelHits.length = 0;
      signedOutHits.length = 0;
    },
    close() {
      return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

function buildAuthorizeUrl({ clientId, state, nonce, codeChallenge, redirectUri, scope = "openid profile email offline_access", prompt }) {
  const url = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", scope);
  url.searchParams.set("state", state);
  if (nonce) url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (prompt) url.searchParams.set("prompt", prompt);
  return url.toString();
}

async function exchangeAuthCode({ clientId, code, codeVerifier, redirectUri }) {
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

describe("08 - OP-Side OIDC Single Logout (RP-Initiated, Front-Channel, Back-Channel)", () => {
  let browser;
  let sloServer;
  let jwks;
  let adminSession;
  let originalSpClient;

  before(async () => {
    browser = await launchBrowser();
    sloServer = await startSloTestServer();
    const jwksRes = await fetch(tenantUrl(TENANTS.primary, "/.well-known/jwks.json"), {
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(jwksRes.status, 200);
    jwks = await jwksRes.json();

    adminSession = await newIsolatedContext(browser);
    await loginAdminBff(adminSession.page);
    await switchAdminTenant(adminSession.page, TENANTS.primary);
  });

  after(async () => {
    if (originalSpClient && adminSession?.page) {
      await switchAdminTenant(adminSession.page, TENANTS.idp);
      await bffApi(adminSession.page, `/t/${TENANTS.idp}/admin/clients`, {
        method: "POST",
        body: JSON.stringify(originalSpClient),
      });
    }
    await adminSession?.close();
    await sloServer?.close();
    await browser?.close();
  });

  it("advertises OP-side OIDC Single Logout metadata in discovery", async () => {
    const res = await fetch(
      tenantUrl(TENANTS.primary, "/.well-known/openid-configuration"),
      { signal: AbortSignal.timeout(TIMEOUTS.http) },
    );
    assert.equal(res.status, 200);
    const disc = await res.json();
    assert.equal(disc.end_session_endpoint, `${ISSUERS.primary}/oauth/logout`);
    assert.equal(disc.backchannel_logout_supported, true);
    assert.equal(disc.backchannel_logout_session_supported, true);
    assert.equal(disc.frontchannel_logout_supported, true);
    assert.equal(disc.frontchannel_logout_session_supported, true);
  });

  it("configures client logout URIs via Admin API and validates invalid URIs", async () => {
    const badRes = await bffApi(adminSession.page, `/t/${TENANTS.primary}/admin/clients`, {
      method: "POST",
      body: JSON.stringify({
        id: "ft-slo-bad",
        name: "Invalid Logout URI Client",
        kind: "public",
        auth_method: "none",
        redirect_uris: [SLO_CALLBACK_URI],
        backchannel_logout_uri: "https://rp.example.com/logout#frag",
        allowed_grants: ["authorization_code"],
        allowed_scopes: "openid",
        consent_required: false,
        enabled: true,
      }),
    });
    assert.equal(badRes.status, 400);

    const createRes = await bffApi(adminSession.page, `/t/${TENANTS.primary}/admin/clients`, {
      method: "POST",
      body: JSON.stringify({
        id: SLO_CLIENT_ID,
        name: "FT SLO SPA",
        kind: "public",
        auth_method: "none",
        redirect_uris: [SLO_CALLBACK_URI],
        post_logout_redirect_uris: [SLO_SIGNED_OUT_URI],
        frontchannel_logout_uri: SLO_FRONTCHANNEL_URI,
        frontchannel_logout_session_required: true,
        backchannel_logout_uri: "https://rp.example.com/backchannel-logout",
        backchannel_logout_session_required: true,
        allowed_grants: ["authorization_code", "refresh_token"],
        allowed_scopes: "openid profile email offline_access",
        consent_required: false,
        enabled: true,
      }),
    });
    assert.equal(createRes.status, 201);

    const listRes = await bffApi(adminSession.page, `/t/${TENANTS.primary}/admin/clients`);
    assert.equal(listRes.status, 200);
    const saved = listRes.json.find((c) => c.id === SLO_CLIENT_ID);
    assert.ok(saved, "expected ft-slo-spa in client list");
    assert.deepEqual(saved.post_logout_redirect_uris, [SLO_SIGNED_OUT_URI]);
    assert.equal(saved.frontchannel_logout_uri, SLO_FRONTCHANNEL_URI);
    assert.equal(saved.frontchannel_logout_session_required, true);
    assert.equal(saved.backchannel_logout_uri, "https://rp.example.com/backchannel-logout");
    assert.equal(saved.backchannel_logout_session_required, true);
  });

  it("completes GET /oauth/logout with front-channel iframe, redirect, and session + refresh revocation", async () => {
    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      sloServer.reset();

      await page.goto(
        buildAuthorizeUrl({
          clientId: SLO_CLIENT_ID,
          state,
          nonce,
          codeChallenge: pkce.challenge,
          redirectUri: SLO_CALLBACK_URI,
        }),
        { waitUntil: "domcontentloaded" },
      );
      await submitLocalLogin(page, USERS.local);
      await page.waitForURL((u) => u.pathname === "/callback", { timeout: TIMEOUTS.browser });
      const cb = sloServer.callbacks.find((c) => c.state === state);
      assert.ok(cb?.code, "expected authorization code callback");

      const tokens = await exchangeAuthCode({
        clientId: SLO_CLIENT_ID,
        code: cb.code,
        codeVerifier: pkce.verifier,
        redirectUri: SLO_CALLBACK_URI,
      });
      const idPayload = verifyJwtWithJwks(tokens.id_token, jwks, {
        issuer: ISSUERS.primary,
        audience: SLO_CLIENT_ID,
      });
      assert.ok(
        idPayload.payload.sid,
        `expected sid claim in id_token; payload=${JSON.stringify(idPayload.payload)}`,
      );

      const logoutState = randomToken();
      const logoutUrl = new URL(tenantUrl(TENANTS.primary, "/oauth/logout"));
      logoutUrl.searchParams.set("id_token_hint", tokens.id_token);
      logoutUrl.searchParams.set("post_logout_redirect_uri", SLO_SIGNED_OUT_URI);
      logoutUrl.searchParams.set("state", logoutState);

      await page.goto(logoutUrl.toString(), { waitUntil: "domcontentloaded" });
      await page.waitForURL((u) => u.pathname === "/signed-out", { timeout: TIMEOUTS.browser });

      assert.equal(sloServer.signedOutHits.length, 1);
      assert.equal(sloServer.signedOutHits[0].state, logoutState);
      assert.equal(sloServer.frontchannelHits.length, 1);
      assert.equal(sloServer.frontchannelHits[0].iss, ISSUERS.primary);
      assert.equal(sloServer.frontchannelHits[0].sid, idPayload.payload.sid);

      // OP session must be revoked (prompt=none returns login_required).
      sloServer.reset();
      await page.goto(
        buildAuthorizeUrl({
          clientId: SLO_CLIENT_ID,
          state: randomToken(),
          codeChallenge: generatePkce().challenge,
          redirectUri: SLO_CALLBACK_URI,
          scope: "openid",
          prompt: "none",
        }),
        { waitUntil: "domcontentloaded" },
      );
      await page.waitForURL((u) => u.pathname === "/callback", { timeout: TIMEOUTS.browser });
      assert.equal(sloServer.callbacks[0].error, "login_required");

      // Refresh token must be revoked.
      const rtRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/token"), {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: SLO_CLIENT_ID,
          refresh_token: tokens.refresh_token,
        }).toString(),
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      assert.equal(rtRes.status, 400);
      const rtBody = await rtRes.json();
      assert.equal(rtBody.error, "invalid_grant");
    } finally {
      await session.close();
    }
  });

  it("supports POST /oauth/logout and rejects invalid logout requests", async () => {
    const postRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/logout"), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: SLO_CLIENT_ID,
        post_logout_redirect_uri: SLO_SIGNED_OUT_URI,
        state: "post-state-1",
      }).toString(),
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(postRes.status, 303);
    assert.equal(postRes.headers.get("location"), `${SLO_SIGNED_OUT_URI}?state=post-state-1`);

    for (const url of [
      tenantUrl(TENANTS.primary, `/oauth/logout?post_logout_redirect_uri=${encodeURIComponent(SLO_SIGNED_OUT_URI)}`),
      tenantUrl(TENANTS.primary, `/oauth/logout?client_id=${SLO_CLIENT_ID}&post_logout_redirect_uri=${encodeURIComponent("https://evil.example.com/out")}`),
      tenantUrl(TENANTS.primary, "/oauth/logout?id_token_hint=invalid.jwt.token"),
    ]) {
      const res = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(TIMEOUTS.http) });
      assert.equal(res.status, 400, `expected 400 for ${url}`);
    }

    const confirmRes = await fetch(tenantUrl(TENANTS.primary, "/oauth/logout"), {
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(confirmRes.status, 200);
    const html = await confirmRes.text();
    assert.ok(html.includes("Signed out"), "expected confirmation page text");
  });

  it("propagates cross-tenant Back-Channel Logout from ft-idp OP to ft-primary RP", async () => {
    // Enable backchannel_logout_uri on ft-idp's ft-sp-client pointing to ft-primary.
    await switchAdminTenant(adminSession.page, TENANTS.idp);
    const listRes = await bffApi(adminSession.page, `/t/${TENANTS.idp}/admin/clients`);
    assert.equal(listRes.status, 200);
    const spClient = listRes.json.find((c) => c.id === "ft-sp-client");
    assert.ok(spClient, "expected ft-sp-client in ft-idp tenant");
    originalSpClient = structuredClone(spClient);

    const bclUri = `${RCIAM_BASE_URL}/t/${TENANTS.primary}/federation/oidc/ft-upstream-oidc/backchannel-logout`;
    const updateRes = await bffApi(adminSession.page, `/t/${TENANTS.idp}/admin/clients`, {
      method: "POST",
      body: JSON.stringify({
        ...spClient,
        secret: null,
        backchannel_logout_uri: bclUri,
        backchannel_logout_session_required: true,
      }),
    });
    assert.equal(updateRes.status, 201);

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      sloServer.reset();

      // Federated login on ft-primary via ft-idp.
      const fedCallback = "http://127.0.0.1:18081/callback";
      const authzUrl = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
      authzUrl.searchParams.set("response_type", "code");
      authzUrl.searchParams.set("client_id", CLIENTS.webNoConsent.id);
      authzUrl.searchParams.set("redirect_uri", fedCallback);
      authzUrl.searchParams.set("scope", "openid profile email");
      authzUrl.searchParams.set("state", randomToken());
      authzUrl.searchParams.set("code_challenge", generatePkce().challenge);
      authzUrl.searchParams.set("code_challenge_method", "S256");
      const localCbServer = http.createServer((req, res) => {
        const u = new URL(req.url || "/", "http://127.0.0.1:18081");
        sloServer.callbacks.push({
          code: u.searchParams.get("code"),
          error: u.searchParams.get("error"),
        });
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end("<!doctype html><html><body>OK</body></html>");
      });
      await new Promise((resolve) => localCbServer.listen(18081, "127.0.0.1", resolve));

      try {
        authzUrl.searchParams.set("redirect_uri", fedCallback);
        await page.goto(authzUrl.toString(), { waitUntil: "domcontentloaded" });
        await page.click('a[href*="ft-upstream-oidc"]');
        await page.waitForURL((u) => u.pathname.includes(`/t/${TENANTS.idp}/`), {
          timeout: TIMEOUTS.browser,
        });
        await submitLocalLogin(page, USERS.fedOidc);
        await page.waitForURL((u) => u.origin === "http://127.0.0.1:18081", {
          timeout: TIMEOUTS.browser,
        });
        assert.ok(sloServer.callbacks[0]?.code, "expected federated auth code");

        // Trigger OP-side logout on ft-idp; ft-idp dispatches logout+jwt back-channel to ft-primary.
        await page.goto(`http://127.0.0.1:8080/t/${TENANTS.idp}/oauth/logout`, {
          waitUntil: "domcontentloaded",
        });

        // Confirm ft-primary session was revoked by back-channel logout.
        sloServer.reset();
        const checkUrl = new URL(authzUrl.toString());
        checkUrl.searchParams.set("prompt", "none");
        checkUrl.searchParams.set("state", randomToken());
        await page.goto(checkUrl.toString(), { waitUntil: "domcontentloaded" });
        await page.waitForURL((u) => u.origin === "http://127.0.0.1:18081", {
          timeout: TIMEOUTS.browser,
        });
        assert.equal(sloServer.callbacks[0]?.error, "login_required");
      } finally {
        await new Promise((resolve) => localCbServer.close(resolve));
      }
    } finally {
      await session.close();
    }
  });
});
