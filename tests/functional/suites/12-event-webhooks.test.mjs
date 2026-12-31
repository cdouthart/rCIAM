import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { TENANTS, TIMEOUTS } from "../lib/config.mjs";
import {
  launchBrowser,
  loginAdminBff,
  newIsolatedContext,
  switchAdminTenant,
} from "../lib/browser.mjs";

const SINK_BASE = "http://127.0.0.1:18086";
const HOOK_URL = `${SINK_BASE}/hook`;
const METRICS_URL = process.env.RCIAM_METRICS_URL || "http://127.0.0.1:9090/metrics";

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

function verifySignature({ secret, timestamp, rawBody, signatureHeader }) {
  const expected =
    "sha256=" +
    crypto
      .createHmac("sha256", secret)
      .update(`${timestamp}.`)
      .update(rawBody)
      .digest("hex");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signatureHeader || "", "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function sinkReset() {
  const res = await fetch(`${SINK_BASE}/_control/reset`, {
    method: "POST",
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  assert.equal(res.status, 200, "webhook sink reset failed");
}

async function sinkSetMode(status, body) {
  const res = await fetch(`${SINK_BASE}/_control/mode`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status, body }),
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  assert.equal(res.status, 200, "webhook sink mode update failed");
}

async function sinkRequests() {
  const res = await fetch(`${SINK_BASE}/_control/requests`, {
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  return data.requests || [];
}

async function waitForCondition(fn, description, timeoutMs = 15_000, intervalMs = 250) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${description}${lastErr ? `: ${lastErr}` : ""}`);
}

describe("12 - General-Purpose Event Webhooks (Valkey Streams, HMAC, Dead-Letter & Redrive)", () => {
  let browser;
  let adminSession;
  let createdWebhookIds = [];
  let createdUserIds = [];

  before(async () => {
    browser = await launchBrowser();
    adminSession = await newIsolatedContext(browser);
    await loginAdminBff(adminSession.page);
    await switchAdminTenant(adminSession.page, TENANTS.primary);
    await sinkReset();
  });

  after(async () => {
    if (adminSession?.page) {
      for (const id of createdWebhookIds) {
        await bffApi(
          adminSession.page,
          `/t/${TENANTS.primary}/admin/webhooks/${id}`,
          { method: "DELETE" },
        ).catch(() => {});
      }
      for (const id of createdUserIds) {
        await bffApi(
          adminSession.page,
          `/t/${TENANTS.primary}/admin/users/${id}`,
          { method: "DELETE" },
        ).catch(() => {});
      }
    }
    await sinkReset().catch(() => {});
    await adminSession?.close();
    await browser?.close();
  });

  it("renders Admin Console Webhooks view, reveals signing_secret once, redacts on GET, and blocks SSRF", async () => {
    const { page } = adminSession;

    // SSRF rejection via API
    const ssrfRes = await bffApi(page, `/t/${TENANTS.primary}/admin/webhooks`, {
      method: "POST",
      body: JSON.stringify({
        name: "ssrf-attempt",
        url: "http://169.254.169.254/hook",
        event_types: ["User.*"],
      }),
    });
    assert.equal(ssrfRes.status, 400);

    // Navigate to Webhooks view in Admin Console and create via UI modal
    await page.click('.nav-item[data-view="webhooks"]');
    await page.waitForSelector("#view-webhooks:not(.hidden)", { timeout: TIMEOUTS.ui });
    await page.click('[data-action="open-webhook-modal"]');
    await page.waitForSelector("#webhookModal.open", { timeout: TIMEOUTS.ui });
    await page.fill("#whName", "UI E2E Hook");
    await page.fill("#whUrl", HOOK_URL);
    await page.fill("#whEventTypes", "User.*");
    await page.fill("#whMaxRetries", "0");
    await page.click("#whSubmitBtn");

    await page.waitForSelector("#webhookSecretBanner:not(.hidden)", { timeout: TIMEOUTS.ui });
    const revealedSecret = (await page.textContent("#webhookSecretValue")).trim();
    assert.match(revealedSecret, /^whsec_[0-9a-f]{64}$/);

    const listRes = await bffApi(page, `/t/${TENANTS.primary}/admin/webhooks`);
    assert.equal(listRes.status, 200);
    const created = listRes.json.find((w) => w.name === "UI E2E Hook");
    assert.ok(created, "expected UI-created webhook in list");
    createdWebhookIds.push(created.id);
    assert.equal(created.signing_secret, undefined, "GET list must never expose signing_secret");
    assert.equal(created.has_signing_secret, true);

    const getRes = await bffApi(
      page,
      `/t/${TENANTS.primary}/admin/webhooks/${created.id}`,
    );
    assert.equal(getRes.status, 200);
    assert.equal(getRes.json.signing_secret, undefined, "GET detail must never expose signing_secret");
    assert.equal(getRes.json.has_signing_secret, true);
  });

  it("delivers signed Webhook.Test synchronously and verifies HMAC-SHA256", async () => {
    const { page } = adminSession;
    await sinkReset();

    const createRes = await bffApi(page, `/t/${TENANTS.primary}/admin/webhooks`, {
      method: "POST",
      body: JSON.stringify({
        name: "E2E Delivery Hook",
        url: HOOK_URL,
        event_types: ["User.*"],
        max_retries: 0,
        timeout_ms: 5000,
      }),
    });
    assert.equal(createRes.status, 201);
    const hook = createRes.json;
    createdWebhookIds.push(hook.id);
    assert.match(hook.signing_secret, /^whsec_[0-9a-f]{64}$/);

    const testRes = await bffApi(
      page,
      `/t/${TENANTS.primary}/admin/webhooks/${hook.id}/test`,
      { method: "POST" },
    );
    assert.equal(testRes.status, 200);
    assert.equal(testRes.json.status, "delivered");
    assert.equal(testRes.json.last_http_status, 200);

    const reqs = await sinkRequests();
    assert.equal(reqs.length, 1);
    const hit = reqs[0];
    assert.equal(hit.headers["x-rciam-event"], "Webhook.Test");
    assert.equal(hit.headers["x-rciam-delivery-id"], testRes.json.id);
    assert.ok(
      verifySignature({
        secret: hook.signing_secret,
        timestamp: hit.headers["x-rciam-timestamp"],
        rawBody: hit.rawBody,
        signatureHeader: hit.headers["x-rciam-signature-256"],
      }),
      "HMAC-SHA256 signature verification failed for Webhook.Test",
    );

    const envelope = JSON.parse(hit.rawBody);
    assert.equal(envelope.event_type, "Webhook.Test");
    assert.equal(envelope.delivery_id, testRes.json.id);

    // Redriving a delivered record must return 409 Conflict.
    const conflictRes = await bffApi(
      page,
      `/t/${TENANTS.primary}/admin/webhooks/${hook.id}/deliveries/${testRes.json.id}/redrive`,
      { method: "POST" },
    );
    assert.equal(conflictRes.status, 409);

    // Store secret on page test state via closure on globalThis? Better: create dedicated hooks in next tests.
  });

  it("fans out live User.Created event via Valkey Streams (rciam-webhooks) with valid HMAC signature", async () => {
    const { page } = adminSession;
    await sinkReset();

    const createRes = await bffApi(page, `/t/${TENANTS.primary}/admin/webhooks`, {
      method: "POST",
      body: JSON.stringify({
        name: "E2E User Fanout Hook",
        url: HOOK_URL,
        event_types: ["User.*"],
        max_retries: 0,
        timeout_ms: 5000,
      }),
    });
    assert.equal(createRes.status, 201);
    const hook = createRes.json;
    createdWebhookIds.push(hook.id);

    const email = `wh-e2e-${Date.now()}@ft-primary.test`;
    const userRes = await bffApi(page, `/t/${TENANTS.primary}/admin/users`, {
      method: "POST",
      body: JSON.stringify({
        email,
        display_name: "Webhook E2E User",
        password: "StrongWebhookUser123!",
        email_verified: true,
      }),
    });
    assert.ok(userRes.status === 200 || userRes.status === 201, `create user failed: ${userRes.status}`);
    if (userRes.json?.id) createdUserIds.push(userRes.json.id);

    const deliv = await waitForCondition(async () => {
      const res = await bffApi(
        page,
        `/t/${TENANTS.primary}/admin/webhooks/${hook.id}/deliveries?status=delivered&event_type=User.Created`,
      );
      if (res.status !== 200) return null;
      return (res.json.deliveries || [])[0] || null;
    }, "delivered row in webhook_deliveries");
    assert.equal(deliv.status, "delivered");
    assert.equal(deliv.last_http_status, 200);

    const hit = await waitForCondition(async () => {
      const reqs = await sinkRequests();
      return reqs.find((r) => r.headers["x-rciam-delivery-id"] === deliv.id);
    }, "User.Created webhook delivery via Valkey Streams matching delivery_id");
    assert.equal(hit.headers["x-rciam-event"], "User.Created");

    assert.ok(
      verifySignature({
        secret: hook.signing_secret,
        timestamp: hit.headers["x-rciam-timestamp"],
        rawBody: hit.rawBody,
        signatureHeader: hit.headers["x-rciam-signature-256"],
      }),
      "HMAC-SHA256 signature verification failed for User.Created",
    );
  });

  it("dead-letters on 500 without leaking response body, then redrives preserving X-rCIAM-Delivery-Id", async () => {
    const { page } = adminSession;
    await sinkReset();
    await sinkSetMode(500, "sensitive-sink-secret-body");

    const createRes = await bffApi(page, `/t/${TENANTS.primary}/admin/webhooks`, {
      method: "POST",
      body: JSON.stringify({
        name: "E2E Dead-Letter Hook",
        url: HOOK_URL,
        event_types: ["Group.Created"],
        max_retries: 0,
        timeout_ms: 5000,
      }),
    });
    assert.equal(createRes.status, 201);
    const hook = createRes.json;
    createdWebhookIds.push(hook.id);

    const grpName = `wh-dl-${Date.now()}`;
    const grpRes = await bffApi(page, `/t/${TENANTS.primary}/admin/groups`, {
      method: "POST",
      body: JSON.stringify({ name: grpName, description: "webhook dead-letter test" }),
    });
    assert.ok(grpRes.status === 200 || grpRes.status === 201, `create group failed: ${grpRes.status}`);

    const deadLetter = await waitForCondition(async () => {
      const res = await bffApi(
        page,
        `/t/${TENANTS.primary}/admin/webhooks/${hook.id}/deliveries?status=dead_letter`,
      );
      if (res.status !== 200) return null;
      return (res.json.deliveries || [])[0] || null;
    }, "dead_letter delivery after HTTP 500");

    assert.equal(deadLetter.status, "dead_letter");
    assert.equal(deadLetter.last_http_status, 500);
    assert.ok(deadLetter.last_error?.includes("HTTP 500"));
    assert.ok(
      !deadLetter.last_error.includes("sensitive-sink-secret-body"),
      "last_error must never leak remote HTTP response body",
    );

    const originalDeliveryId = deadLetter.id;
    await sinkReset();
    await sinkSetMode(200, "ok");

    const redriveRes = await bffApi(
      page,
      `/t/${TENANTS.primary}/admin/webhooks/${hook.id}/deliveries/${originalDeliveryId}/redrive`,
      { method: "POST" },
    );
    assert.equal(redriveRes.status, 202);
    assert.equal(redriveRes.json.id, originalDeliveryId);

    const redrivenHit = await waitForCondition(async () => {
      const reqs = await sinkRequests();
      return reqs.find((r) => r.headers["x-rciam-delivery-id"] === originalDeliveryId);
    }, "redriven delivery arriving at webhook sink");
    assert.equal(redrivenHit.headers["x-rciam-event"], "Group.Created");

    const finalDeliv = await waitForCondition(async () => {
      const res = await bffApi(
        page,
        `/t/${TENANTS.primary}/admin/webhooks/${hook.id}/deliveries?status=delivered`,
      );
      if (res.status !== 200) return null;
      return (res.json.deliveries || []).find((d) => d.id === originalDeliveryId);
    }, "redriven delivery marked delivered");
    assert.equal(finalDeliv.status, "delivered");
    assert.equal(finalDeliv.last_http_status, 200);
  });

  it("exposes rciam_webhook_deliveries_total on the internal /metrics endpoint", async () => {
    const res = await fetch(METRICS_URL, {
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.ok(
      body.includes("rciam_webhook_deliveries_total"),
      "expected rciam_webhook_deliveries_total in Prometheus exposition",
    );
  });
});
