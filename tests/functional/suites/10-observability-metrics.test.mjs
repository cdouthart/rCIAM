import assert from "node:assert/strict";
import test from "node:test";

const PUBLIC_BASE = process.env.RCIAM_URL ?? "http://localhost:8080";
const METRICS_BASE = process.env.RCIAM_METRICS_URL ?? "http://localhost:9090";
const TEST_TENANT = process.env.RCIAM_ADMIN_TENANT ?? "admin";
const RAW_UUID_REGEX =
  /route="[^"]*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[^"]*"/i;

async function scrapeMetrics() {
  const res = await fetch(`${METRICS_BASE}/metrics`, {
    headers: { Accept: "text/plain" },
  });
  assert.equal(res.status, 200, "internal /metrics endpoint should return 200");
  const contentType = res.headers.get("content-type") ?? "";
  assert.match(
    contentType,
    /^text\/plain;\s*version=0\.0\.4/i,
    `expected Prometheus text exposition Content-Type, got: ${contentType}`,
  );
  assert.equal(
    res.headers.get("cache-control"),
    "no-store",
    "/metrics must set Cache-Control: no-store",
  );
  return res.text();
}

test("metrics endpoint is isolated from the public HTTP listener", async () => {
  const res = await fetch(`${PUBLIC_BASE}/metrics`);
  assert.equal(
    res.status,
    404,
    `public listener must not expose /metrics (got ${res.status})`,
  );
});

test("internal /metrics exposes build info, DB pool gauges, HTTP, cache, and OAuth grant metrics with bounded cardinality", async () => {
  // Prime discovery and JWKS caches with W3C traceparent header.
  const traceparent =
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
  const disc1 = await fetch(
    `${PUBLIC_BASE}/t/${TEST_TENANT}/.well-known/openid-configuration`,
    { headers: { traceparent } },
  );
  assert.equal(disc1.status, 200);
  const disc2 = await fetch(
    `${PUBLIC_BASE}/t/${TEST_TENANT}/.well-known/openid-configuration`,
  );
  assert.equal(disc2.status, 200);

  const jwks = await fetch(
    `${PUBLIC_BASE}/t/${TEST_TENANT}/.well-known/jwks.json`,
  );
  assert.equal(jwks.status, 200);

  // Trigger a failing client_credentials grant (verifies error outcome & error_code label).
  const badToken = await fetch(`${PUBLIC_BASE}/t/${TEST_TENANT}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: "nonexistent-observability-client",
      client_secret: "wrong-secret",
    }),
  });
  assert.equal(badToken.status, 401);

  // Hit a parameterized route with a literal UUID to verify MatchedPath templating.
  const sampleUuid = "01950000-0000-7000-8000-000000000099";
  const uuidRouteRes = await fetch(
    `${PUBLIC_BASE}/t/${TEST_TENANT}/admin/users/${sampleUuid}/unlock`,
    { method: "POST" },
  );
  assert.ok(
    [401, 403, 404].includes(uuidRouteRes.status),
    `unexpected unauthenticated unlock status: ${uuidRouteRes.status}`,
  );

  // Exercise a successful OAuth grant if test bootstrap credentials are configured.
  const clientId = process.env.RCIAM_TEST_CLIENT_ID;
  const clientSecret = process.env.RCIAM_TEST_CLIENT_SECRET;
  if (clientId && clientSecret) {
    const okToken = await fetch(`${PUBLIC_BASE}/t/${TEST_TENANT}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    assert.equal(okToken.status, 200);
  }

  const body = await scrapeMetrics();

  assert.match(body, /rciam_build_info\{version="[^"]+"\}\s+1/);
  assert.match(body, /rciam_db_pool_connections_total\s+\d+/);
  assert.match(body, /rciam_db_pool_connections_idle\s+\d+/);
  assert.match(body, /rciam_db_pool_connections_active\s+\d+/);
  assert.match(body, /rciam_db_pool_connections_max\s+\d+/);

  assert.match(body, /rciam_http_requests_total\{[^}]*route="\/t\/\{tenant_slug\}\/\.well-known\/openid-configuration"/);
  assert.match(body, /rciam_http_request_duration_seconds_bucket\{/);
  assert.match(body, /rciam_http_request_duration_seconds_count\{/);
  assert.match(body, /rciam_cache_lookups_total\{[^}]*topic="tenant"/);
  assert.match(body, /rciam_cache_lookups_total\{[^}]*topic="discovery"/);
  assert.match(
    body,
    /rciam_oauth_grants_total\{[^}]*grant_type="client_credentials"[^}]*outcome="error"/,
  );
  if (clientId && clientSecret) {
    assert.match(
      body,
      /rciam_oauth_grants_total\{[^}]*grant_type="client_credentials"[^}]*outcome="success"/,
    );
  }

  // Cardinality and PII hygiene assertions.
  assert.equal(
    RAW_UUID_REGEX.test(body),
    false,
    `raw UUID leaked into route label`,
  );
  assert.equal(
    body.includes("tenant_id="),
    false,
    `tenant_id label must never appear in Prometheus metrics`,
  );
  assert.equal(
    body.includes(sampleUuid),
    false,
    `literal request UUID leaked into Prometheus metrics`,
  );
});
