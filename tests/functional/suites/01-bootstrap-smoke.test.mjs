import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  BFF_BASE_URL,
  ISSUERS,
  RCIAM_BASE_URL,
  RCIAM_IDP_BASE_URL,
  TENANTS,
  TIMEOUTS,
} from "../lib/config.mjs";

async function fetchJson(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(TIMEOUTS.http) });
  const body = await res.json();
  return { status: res.status, body };
}

describe("01 - Bootstrap Smoke Checks", () => {
  it("rciam-server /healthz returns 200 ok", async () => {
    const { status, body } = await fetchJson(`${RCIAM_BASE_URL}/healthz`);
    assert.equal(status, 200);
    assert.equal(body.status, "ok");
  });

  it("rciam-server /readyz returns 200 ok with database ok", async () => {
    const { status, body } = await fetchJson(`${RCIAM_BASE_URL}/readyz`);
    assert.equal(status, 200);
    assert.equal(body.status, "ok");
    assert.equal(body.database, "ok");
  });

  it("ft-primary OIDC discovery document exposes expected issuer and endpoints", async () => {
    const { status, body } = await fetchJson(
      `${RCIAM_BASE_URL}/t/${TENANTS.primary}/.well-known/openid-configuration`,
    );
    assert.equal(status, 200);
    assert.equal(body.issuer, ISSUERS.primary);
    assert.ok(body.jwks_uri, "expected jwks_uri");
    assert.ok(body.token_endpoint, "expected token_endpoint");
    assert.ok(body.authorization_endpoint, "expected authorization_endpoint");
  });

  it("ft-primary JWKS endpoint exposes at least one signing key", async () => {
    const { status, body } = await fetchJson(
      `${RCIAM_BASE_URL}/t/${TENANTS.primary}/.well-known/jwks.json`,
    );
    assert.equal(status, 200);
    assert.ok(Array.isArray(body.keys), "expected keys array");
    assert.ok(body.keys.length >= 1, "expected at least one key in JWKS");
  });

  it("ft-idp upstream OIDC discovery document is reachable on isolated origin", async () => {
    const { status, body } = await fetchJson(
      `${RCIAM_IDP_BASE_URL}/t/${TENANTS.idp}/.well-known/openid-configuration`,
    );
    assert.equal(status, 200);
    assert.equal(body.issuer, ISSUERS.idp);
  });

  it("BFF /bff/me returns unauthenticated prior to login", async () => {
    const { status, body } = await fetchJson(`${BFF_BASE_URL}/bff/me`);
    assert.equal(status, 200);
    assert.equal(body.authenticated, false);
  });
});
