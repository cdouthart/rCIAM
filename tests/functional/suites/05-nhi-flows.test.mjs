import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  AUDIENCES,
  CLIENTS,
  ISSUERS,
  OAUTH_REDIRECT_URI,
  TENANTS,
  TIMEOUTS,
  USERS,
  tenantUrl,
} from "../lib/config.mjs";
import {
  FT_M2M_JWT_KEY,
  buildClientAssertion,
  buildDpopProof,
  buildSamlAssertionXml,
  computeJwkThumbprint,
  encodeSamlAssertionBase64Url,
  generateEd25519Keypair,
  generateEs256Keypair,
  generatePkce,
  randomToken,
  signJwt,
  verifyJwtWithJwks,
} from "../lib/crypto.mjs";
import { startOAuthCallbackServer } from "../lib/callbacks.mjs";
import {
  launchBrowser,
  newIsolatedContext,
  submitLocalLogin,
} from "../lib/browser.mjs";

const TOKEN_ENDPOINT = tenantUrl(TENANTS.primary, "/oauth/token");
const INTROSPECT_ENDPOINT = tenantUrl(TENANTS.primary, "/oauth/introspect");
const REVOKE_ENDPOINT = tenantUrl(TENANTS.primary, "/oauth/revoke");
const REGISTER_ENDPOINT = tenantUrl(TENANTS.primary, "/oauth/register");
const DEVICE_AUTH_ENDPOINT = tenantUrl(TENANTS.primary, "/oauth/device_authorization");

function basicAuthHeader(clientId, clientSecret) {
  const raw = Buffer.from(`${clientId}:${clientSecret}`, "utf8").toString("base64");
  return `Basic ${raw}`;
}

async function postForm(url, params, headers = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      ...headers,
    },
    body: new URLSearchParams(params).toString(),
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, body: json, text };
}

describe("05 - Non-Human Identity (NHI) Protocol Flows", () => {
  let jwks;
  let browser;
  let callbackServer;
  let userSubjectToken;
  let userSub;

  before(async () => {
    const jwksRes = await fetch(tenantUrl(TENANTS.primary, "/.well-known/jwks.json"), {
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(jwksRes.status, 200);
    jwks = await jwksRes.json();

    browser = await launchBrowser();
    callbackServer = await startOAuthCallbackServer();

    // Acquire a real user subject_token for RFC 8693 OBO tests
    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      const pkce = generatePkce();
      const state = randomToken();
      const nonce = randomToken();
      const authUrl = new URL(tenantUrl(TENANTS.primary, "/oauth/authorize"));
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("client_id", CLIENTS.webNoConsent.id);
      authUrl.searchParams.set("redirect_uri", OAUTH_REDIRECT_URI);
      authUrl.searchParams.set("scope", "openid profile tools:read tools:write");
      authUrl.searchParams.set("state", state);
      authUrl.searchParams.set("nonce", nonce);
      authUrl.searchParams.set("code_challenge", pkce.challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");

      const cbPromise = callbackServer.waitForCallback({ expectedState: state });
      await page.goto(authUrl.toString(), { waitUntil: "domcontentloaded" });
      await submitLocalLogin(page, USERS.local);
      const cb = await cbPromise;
      assert.ok(cb.code);

      const tok = await postForm(TOKEN_ENDPOINT, {
        grant_type: "authorization_code",
        client_id: CLIENTS.webNoConsent.id,
        code: cb.code,
        redirect_uri: OAUTH_REDIRECT_URI,
        code_verifier: pkce.verifier,
      });
      assert.equal(tok.status, 200, tok.text);
      userSubjectToken = tok.body.access_token;
      const verified = verifyJwtWithJwks(userSubjectToken, jwks, {
        issuer: ISSUERS.primary,
      });
      userSub = verified.payload.sub;
    } finally {
      await session.close();
    }
  });

  after(async () => {
    await callbackServer?.close();
    await browser?.close();
  });

  it("client_credentials with client_secret_basic and client_secret_post", async () => {
    const basicRes = await postForm(
      TOKEN_ENDPOINT,
      {
        grant_type: "client_credentials",
        resource: AUDIENCES.mcpTools,
        scope: "tools:read",
      },
      { Authorization: basicAuthHeader(CLIENTS.m2mBasic.id, CLIENTS.m2mBasic.secret) },
    );
    assert.equal(basicRes.status, 200, basicRes.text);
    assert.equal(basicRes.body.token_type, "Bearer");
    const basicJwt = verifyJwtWithJwks(basicRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      audience: AUDIENCES.mcpTools,
      subject: CLIENTS.m2mBasic.id,
    });
    assert.equal(basicJwt.payload.scope, "tools:read");

    const postRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "client_credentials",
      client_id: CLIENTS.m2mPost.id,
      client_secret: CLIENTS.m2mPost.secret,
      resource: AUDIENCES.mcpTools,
      scope: "tools:read",
    });
    assert.equal(postRes.status, 200, postRes.text);
    const postJwt = verifyJwtWithJwks(postRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      audience: AUDIENCES.mcpTools,
      subject: CLIENTS.m2mPost.id,
    });
    assert.equal(postJwt.payload.scope, "tools:read");
  });

  it("client_credentials with private_key_jwt (RFC 7523) and negative validation", async () => {
    const assertion = buildClientAssertion({
      clientId: CLIENTS.m2mJwt.id,
      audience: TOKEN_ENDPOINT,
    });
    const okRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "client_credentials",
      client_id: CLIENTS.m2mJwt.id,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: assertion,
      scope: "tools:read tools:write",
    });
    assert.equal(okRes.status, 200, okRes.text);
    verifyJwtWithJwks(okRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      subject: CLIENTS.m2mJwt.id,
    });

    const wrongKey = generateEd25519Keypair(FT_M2M_JWT_KEY.kid);
    const badSigAssertion = buildClientAssertion({
      clientId: CLIENTS.m2mJwt.id,
      audience: TOKEN_ENDPOINT,
      privateKey: wrongKey.privateKey,
      kid: wrongKey.kid,
    });
    const badSigRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "client_credentials",
      client_id: CLIENTS.m2mJwt.id,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: badSigAssertion,
    });
    assert.equal(badSigRes.status, 401);
    assert.equal(badSigRes.body.error, "invalid_client");

    const badAudAssertion = buildClientAssertion({
      clientId: CLIENTS.m2mJwt.id,
      audience: "https://wrong-audience.example/oauth/token",
    });
    const badAudRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "client_credentials",
      client_id: CLIENTS.m2mJwt.id,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: badAudAssertion,
    });
    assert.equal(badAudRes.status, 401);
    assert.equal(badAudRes.body.error, "invalid_client");
  });

  it("RFC 8693 OBO token exchange: single-hop, multi-hop, explicit actor_token, and guardrails", async () => {
    // 1. Single-hop OBO
    const hop1 = await postForm(
      TOKEN_ENDPOINT,
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: userSubjectToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience: AUDIENCES.mcpTools,
        scope: "tools:read",
      },
      {
        Authorization: basicAuthHeader(
          CLIENTS.orchestratorAgent.id,
          CLIENTS.orchestratorAgent.secret,
        ),
      },
    );
    assert.equal(hop1.status, 200, hop1.text);
    assert.equal(
      hop1.body.issued_token_type,
      "urn:ietf:params:oauth:token-type:access_token",
    );
    const hop1Jwt = verifyJwtWithJwks(hop1.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      audience: AUDIENCES.mcpTools,
      subject: userSub,
    });
    assert.equal(hop1Jwt.payload.scope, "tools:read");
    assert.deepEqual(hop1Jwt.payload.act, { sub: CLIENTS.orchestratorAgent.id });

    // 2. Multi-hop OBO (nested act chain)
    const hop2 = await postForm(
      TOKEN_ENDPOINT,
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: hop1.body.access_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience: AUDIENCES.dbProxy,
        scope: "tools:read",
      },
      {
        Authorization: basicAuthHeader(
          CLIENTS.sqlWorkerAgent.id,
          CLIENTS.sqlWorkerAgent.secret,
        ),
      },
    );
    assert.equal(hop2.status, 200, hop2.text);
    const hop2Jwt = verifyJwtWithJwks(hop2.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      audience: AUDIENCES.dbProxy,
      subject: userSub,
    });
    assert.deepEqual(hop2Jwt.payload.act, {
      sub: CLIENTS.sqlWorkerAgent.id,
      act: { sub: CLIENTS.orchestratorAgent.id },
    });

    // 3. Explicit actor_token
    const actorRes = await postForm(
      TOKEN_ENDPOINT,
      { grant_type: "client_credentials", scope: "tools:read" },
      { Authorization: basicAuthHeader(CLIENTS.m2mBasic.id, CLIENTS.m2mBasic.secret) },
    );
    assert.equal(actorRes.status, 200, actorRes.text);
    const explicitActorRes = await postForm(
      TOKEN_ENDPOINT,
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: userSubjectToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        actor_token: actorRes.body.access_token,
        actor_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience: AUDIENCES.mcpTools,
        scope: "tools:read",
      },
      {
        Authorization: basicAuthHeader(
          CLIENTS.orchestratorAgent.id,
          CLIENTS.orchestratorAgent.secret,
        ),
      },
    );
    assert.equal(explicitActorRes.status, 200, explicitActorRes.text);
    const explicitActorJwt = verifyJwtWithJwks(
      explicitActorRes.body.access_token,
      jwks,
      { issuer: ISSUERS.primary, audience: AUDIENCES.mcpTools, subject: userSub },
    );
    assert.deepEqual(explicitActorJwt.payload.act, { sub: CLIENTS.m2mBasic.id });

    // 4a. Guardrail: blocked scope
    const blockedRes = await postForm(
      TOKEN_ENDPOINT,
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: userSubjectToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience: AUDIENCES.mcpTools,
        scope: "rciam:admin",
      },
      {
        Authorization: basicAuthHeader(
          CLIENTS.orchestratorAgent.id,
          CLIENTS.orchestratorAgent.secret,
        ),
      },
    );
    assert.equal(blockedRes.status, 400);
    assert.equal(blockedRes.body.error, "invalid_scope");

    // 4b. Guardrail: scope escalation on ft-sql-worker-agent
    const escalateRes = await postForm(
      TOKEN_ENDPOINT,
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: hop1.body.access_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience: AUDIENCES.dbProxy,
        scope: "tools:write",
      },
      {
        Authorization: basicAuthHeader(
          CLIENTS.sqlWorkerAgent.id,
          CLIENTS.sqlWorkerAgent.secret,
        ),
      },
    );
    assert.equal(escalateRes.status, 400);
    assert.equal(escalateRes.body.error, "invalid_scope");

    // 4c. Guardrail: disallowed subject client
    const disallowedRes = await postForm(
      TOKEN_ENDPOINT,
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: userSubjectToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience: AUDIENCES.dbProxy,
        scope: "tools:read",
      },
      {
        Authorization: basicAuthHeader(
          CLIENTS.sqlWorkerAgent.id,
          CLIENTS.sqlWorkerAgent.secret,
        ),
      },
    );
    assert.equal(disallowedRes.status, 403);
    assert.equal(disallowedRes.body.error, "access_denied");
  });

  it("RFC 7523 jwt-bearer and RFC 7522 saml2-bearer assertion grants", async () => {
    const now = Math.floor(Date.now() / 1000);
    const jwtGrantAssertion = signJwt({
      header: { alg: FT_M2M_JWT_KEY.alg, typ: "JWT", kid: FT_M2M_JWT_KEY.kid },
      payload: {
        iss: "https://workload.internal",
        sub: "workload-jwt-01",
        aud: TOKEN_ENDPOINT,
        iat: now,
        exp: now + 60,
        jti: crypto.randomUUID(),
      },
      privateKey: FT_M2M_JWT_KEY.privateKeyPem,
    });

    const jwtRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      client_id: CLIENTS.m2mJwt.id,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: buildClientAssertion({
        clientId: CLIENTS.m2mJwt.id,
        audience: TOKEN_ENDPOINT,
      }),
      assertion: jwtGrantAssertion,
      scope: "tools:read",
    });
    assert.equal(jwtRes.status, 200, jwtRes.text);
    const jwtTok = verifyJwtWithJwks(jwtRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      subject: "workload-jwt-01",
    });
    assert.equal(jwtTok.payload.client_id, CLIENTS.m2mJwt.id);

    const samlXml = buildSamlAssertionXml({ nameId: "workload-saml-01" });
    const samlRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "urn:ietf:params:oauth:grant-type:saml2-bearer",
      client_id: CLIENTS.m2mJwt.id,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: buildClientAssertion({
        clientId: CLIENTS.m2mJwt.id,
        audience: TOKEN_ENDPOINT,
      }),
      assertion: encodeSamlAssertionBase64Url(samlXml),
      scope: "tools:read",
    });
    assert.equal(samlRes.status, 200, samlRes.text);
    const samlTok = verifyJwtWithJwks(samlRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      subject: "workload-saml-01",
    });
    assert.equal(samlTok.payload.client_id, CLIENTS.m2mJwt.id);
  });

  it("RFC 9449 DPoP sender-constrained tokens and replay/missing proof errors", async () => {
    const kp = generateEs256Keypair();
    const expectedJkt = computeJwkThumbprint(kp.publicJwk);
    const jti = crypto.randomUUID();
    const proof = buildDpopProof({
      htm: "POST",
      htu: TOKEN_ENDPOINT,
      privateKey: kp.privateKey,
      publicJwk: kp.publicJwk,
      jti,
    });

    const okRes = await postForm(
      TOKEN_ENDPOINT,
      { grant_type: "client_credentials", scope: "tools:read" },
      {
        Authorization: basicAuthHeader(CLIENTS.m2mDpop.id, CLIENTS.m2mDpop.secret),
        DPoP: proof,
      },
    );
    assert.equal(okRes.status, 200, okRes.text);
    assert.equal(okRes.body.token_type, "DPoP");
    const verified = verifyJwtWithJwks(okRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      subject: CLIENTS.m2mDpop.id,
    });
    assert.equal(verified.payload.cnf?.jkt, expectedJkt);

    const missingProofRes = await postForm(
      TOKEN_ENDPOINT,
      { grant_type: "client_credentials", scope: "tools:read" },
      { Authorization: basicAuthHeader(CLIENTS.m2mDpop.id, CLIENTS.m2mDpop.secret) },
    );
    assert.equal(missingProofRes.status, 400);
    assert.equal(missingProofRes.body.error, "invalid_dpop_proof");

    const replayRes = await postForm(
      TOKEN_ENDPOINT,
      { grant_type: "client_credentials", scope: "tools:read" },
      {
        Authorization: basicAuthHeader(CLIENTS.m2mDpop.id, CLIENTS.m2mDpop.secret),
        DPoP: proof,
      },
    );
    assert.equal(replayRes.status, 400);
    assert.equal(replayRes.body.error, "invalid_dpop_proof");
  });

  it("RFC 7591 Dynamic Client Registration (DCR) and private_key_jwt authentication", async () => {
    const iatRes = await postForm(
      TOKEN_ENDPOINT,
      { grant_type: "client_credentials", scope: "rciam:dcr" },
      { Authorization: basicAuthHeader(CLIENTS.m2mBasic.id, CLIENTS.m2mBasic.secret) },
    );
    assert.equal(iatRes.status, 200, iatRes.text);
    const initialAccessToken = iatRes.body.access_token;

    const kp = generateEd25519Keypair("dcr-client-key-1");
    const regRes = await fetch(REGISTER_ENDPOINT, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${initialAccessToken}`,
      },
      body: JSON.stringify({
        client_name: "FT Dynamic NHI Client",
        token_endpoint_auth_method: "private_key_jwt",
        grant_types: ["client_credentials"],
        scope: "tools:read",
        jwks: { keys: [kp.publicJwk] },
      }),
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    const regBody = await regRes.json();
    assert.equal(regRes.status, 201, JSON.stringify(regBody));
    assert.ok(regBody.client_id.startsWith("dcr_"));

    const tokRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "client_credentials",
      client_id: regBody.client_id,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: buildClientAssertion({
        clientId: regBody.client_id,
        audience: TOKEN_ENDPOINT,
        privateKey: kp.privateKey,
        kid: kp.kid,
        alg: kp.alg,
      }),
      scope: "tools:read",
    });
    assert.equal(tokRes.status, 200, tokRes.text);
    verifyJwtWithJwks(tokRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      subject: regBody.client_id,
    });
  });

  it("RFC 8628 Device Flow + browser approval, RFC 7662 Introspection & RFC 7009 Revocation", async () => {
    const devRes = await postForm(DEVICE_AUTH_ENDPOINT, {
      client_id: CLIENTS.cliDevice.id,
      scope: "openid profile offline_access tools:read",
    });
    assert.equal(devRes.status, 200, devRes.text);
    assert.ok(devRes.body.device_code);
    assert.ok(devRes.body.user_code);
    assert.ok(devRes.body.verification_uri_complete);
    assert.equal(devRes.body.interval, 5);

    const pendingRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      client_id: CLIENTS.cliDevice.id,
      device_code: devRes.body.device_code,
    });
    assert.equal(pendingRes.status, 400);
    assert.equal(pendingRes.body.error, "authorization_pending");

    const session = await newIsolatedContext(browser);
    try {
      const { page } = session;
      await page.goto(tenantUrl(TENANTS.primary, "/auth/login"), {
        waitUntil: "domcontentloaded",
      });
      await submitLocalLogin(page, USERS.local);

      await page.goto(devRes.body.verification_uri_complete, {
        waitUntil: "domcontentloaded",
      });
      await page.waitForSelector('button[value="approve"]');
      assert.equal(await page.inputValue("#user_code"), devRes.body.user_code);
      await Promise.all([
        page.waitForNavigation({ waitUntil: "load" }),
        page.click('button[value="approve"]'),
      ]);
      const okMsg = await page.textContent(".ok");
      assert.ok(okMsg.includes("Device authorized"), `unexpected device message: ${okMsg}`);
    } finally {
      await session.close();
    }

    const approvedRes = await postForm(TOKEN_ENDPOINT, {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      client_id: CLIENTS.cliDevice.id,
      device_code: devRes.body.device_code,
    });
    assert.equal(approvedRes.status, 200, approvedRes.text);
    assert.ok(approvedRes.body.access_token);
    assert.ok(approvedRes.body.refresh_token);
    assert.equal(approvedRes.body.id_token, undefined);

    verifyJwtWithJwks(approvedRes.body.access_token, jwks, {
      issuer: ISSUERS.primary,
      subject: userSub,
    });

    // RFC 7662 Introspection on active access_token & refresh_token
    const introspectAccess = await postForm(
      INTROSPECT_ENDPOINT,
      { token: approvedRes.body.access_token, token_type_hint: "access_token" },
      { Authorization: basicAuthHeader(CLIENTS.m2mBasic.id, CLIENTS.m2mBasic.secret) },
    );
    assert.equal(introspectAccess.status, 200, introspectAccess.text);
    assert.equal(introspectAccess.body.active, true);
    assert.equal(introspectAccess.body.sub, userSub);

    const introspectRtBefore = await postForm(
      INTROSPECT_ENDPOINT,
      { token: approvedRes.body.refresh_token, token_type_hint: "refresh_token" },
      { Authorization: basicAuthHeader(CLIENTS.m2mBasic.id, CLIENTS.m2mBasic.secret) },
    );
    assert.equal(introspectRtBefore.status, 200, introspectRtBefore.text);
    assert.equal(introspectRtBefore.body.active, true);

    // RFC 7009 Revocation of refresh_token
    const revokeRes = await postForm(REVOKE_ENDPOINT, {
      token: approvedRes.body.refresh_token,
    });
    assert.equal(revokeRes.status, 200);

    const refreshAfterRevoke = await postForm(TOKEN_ENDPOINT, {
      grant_type: "refresh_token",
      client_id: CLIENTS.cliDevice.id,
      refresh_token: approvedRes.body.refresh_token,
    });
    assert.equal(refreshAfterRevoke.status, 400);
    assert.equal(refreshAfterRevoke.body.error, "invalid_grant");

    const introspectRtAfter = await postForm(
      INTROSPECT_ENDPOINT,
      { token: approvedRes.body.refresh_token, token_type_hint: "refresh_token" },
      { Authorization: basicAuthHeader(CLIENTS.m2mBasic.id, CLIENTS.m2mBasic.secret) },
    );
    assert.equal(introspectRtAfter.status, 200);
    assert.equal(introspectRtAfter.body.active, false);
  });
});
