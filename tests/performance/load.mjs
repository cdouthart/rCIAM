import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const scenarios = new Set([
  "discovery", "jwks", "introspection", "introspection-hint", "device", "federation",
  "email-otp-send", "email-otp-verify",
]);

function positiveInteger(value, name, fallback, maximum) {
  const parsed = Number(value ?? fallback);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > maximum) {
    throw new Error(`${name} must be an integer between 1 and ${maximum}`);
  }
  return parsed;
}

function required(value, name) {
  if (!value) throw new Error(`${name} is required`);
  return value;
}

async function readJsonFixture(path, name) {
  let content;
  try { content = await readFile(required(path, name), "utf8"); } catch {
    throw new Error(`cannot read ${name}`);
  }
  try { return JSON.parse(content); } catch {
    throw new Error(`${name} must contain valid JSON`);
  }
}

export async function configuration(env) {
  const scenario = required(env.RCIAM_LOAD_SCENARIO, "RCIAM_LOAD_SCENARIO");
  if (!scenarios.has(scenario)) throw new Error("unsupported RCIAM_LOAD_SCENARIO");
  const origins = required(env.RCIAM_LOAD_ORIGINS, "RCIAM_LOAD_ORIGINS")
    .split(",")
    .map((origin) => {
      let url;
      try { url = new URL(origin.trim()); } catch {
        throw new Error("RCIAM_LOAD_ORIGINS must contain valid HTTP(S) origins");
      }
      if (!["http:", "https:"].includes(url.protocol) || url.username || url.password ||
          url.pathname !== "/" || url.search || url.hash) {
        throw new Error("RCIAM_LOAD_ORIGINS must contain HTTP(S) origins without credentials or paths");
      }
      return url.origin;
    });
  const count = positiveInteger(env.RCIAM_LOAD_REQUESTS, "RCIAM_LOAD_REQUESTS", 1000, 100000);
  const concurrency = positiveInteger(env.RCIAM_LOAD_CONCURRENCY, "RCIAM_LOAD_CONCURRENCY", 10, 1000);
  const timeoutMs = positiveInteger(env.RCIAM_LOAD_TIMEOUT_MS, "RCIAM_LOAD_TIMEOUT_MS", 10000, 300000);
  const tenant = scenario === "federation" ? null : required(env.RCIAM_LOAD_TENANT, "RCIAM_LOAD_TENANT");
  const usesClient = ["introspection", "introspection-hint", "device"].includes(scenario);
  const clientId = usesClient ? required(env.RCIAM_LOAD_CLIENT_ID, "RCIAM_LOAD_CLIENT_ID") : null;
  const clientSecret = scenario.startsWith("introspection")
    ? required(env.RCIAM_LOAD_CLIENT_SECRET, "RCIAM_LOAD_CLIENT_SECRET")
    : env.RCIAM_LOAD_CLIENT_SECRET;
  const authorization = usesClient && clientSecret
    ? `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`
    : null;
  const token = scenario.startsWith("introspection")
    ? required(env.RCIAM_LOAD_TOKEN, "RCIAM_LOAD_TOKEN")
    : null;
  let deviceCodes = null;
  if (scenario === "device") {
    deviceCodes = await readJsonFixture(env.RCIAM_LOAD_DEVICE_FIXTURES, "RCIAM_LOAD_DEVICE_FIXTURES");
    if (!Array.isArray(deviceCodes) || deviceCodes.length < count ||
        deviceCodes.slice(0, count).some((code) => typeof code !== "string" || !code) ||
        new Set(deviceCodes.slice(0, count)).size !== count) {
      throw new Error("device polling requires one unique device code per request");
    }
    deviceCodes = deviceCodes.slice(0, count);
  }
  let fixtures = null;
  if (scenario === "federation") {
    fixtures = await readJsonFixture(env.RCIAM_LOAD_FIXTURES, "RCIAM_LOAD_FIXTURES");
    if (!Array.isArray(fixtures) || fixtures.length < count) {
      throw new Error("federation requires at least one callback fixture per request");
    }
    fixtures = fixtures.slice(0, count).map((fixture) => {
      if (!fixture || typeof fixture.path !== "string" || !fixture.path.startsWith("/") ||
          fixture.path.startsWith("//") || !["GET", "POST"].includes(fixture.method) ||
          !Number.isInteger(fixture.expectedStatus) || fixture.expectedStatus < 200 ||
          fixture.expectedStatus >= 400 ||
          (fixture.expectedStatus >= 300 && fixture.expectedStatus < 400 &&
            (typeof fixture.expectedLocationPrefix !== "string" || !fixture.expectedLocationPrefix)) ||
          (fixture.method === "POST" && (typeof fixture.body !== "string" ||
            typeof fixture.contentType !== "string"))) {
        throw new Error("invalid federation callback fixture");
      }
      let url;
      try { url = new URL(fixture.path, "https://fixture.invalid"); } catch {
        throw new Error("invalid federation fixture path");
      }
      if (url.origin !== "https://fixture.invalid" || url.hash) {
        throw new Error("federation fixture paths must be relative to an origin");
      }
      return fixture;
    });
    const unique = new Set(fixtures.map((fixture) => JSON.stringify([fixture.method, fixture.path, fixture.body])));
    if (unique.size !== fixtures.length) throw new Error("federation callback fixtures must be unique");
  }
  let otpFixtures = null;
  if (scenario === "email-otp-send" || scenario === "email-otp-verify") {
    otpFixtures = await readJsonFixture(env.RCIAM_LOAD_OTP_FIXTURES, "RCIAM_LOAD_OTP_FIXTURES");
    if (!Array.isArray(otpFixtures) || otpFixtures.length === 0) {
      throw new Error("RCIAM_LOAD_OTP_FIXTURES must be a non-empty JSON array");
    }
    for (const entry of otpFixtures) {
      if (!entry || typeof entry.email !== "string" || !entry.email) {
        throw new Error("each OTP fixture must include a non-empty email");
      }
      if (scenario === "email-otp-verify" && (typeof entry.code !== "string" || !entry.code)) {
        throw new Error("each email-otp-verify fixture must include a non-empty code");
      }
    }
    if (scenario === "email-otp-verify" && otpFixtures.length < count) {
      throw new Error("email-otp-verify requires at least one single-use OTP fixture per request");
    }
  }
  return { scenario, origins, count, concurrency, timeoutMs, tenant, clientId, authorization, token, deviceCodes, fixtures, otpFixtures };
}

function request(config, index) {
  const origin = config.origins[index % config.origins.length];
  if (config.scenario === "federation") {
    const fixture = config.fixtures[index];
    return {
      url: new URL(fixture.path, origin),
      options: {
        method: fixture.method,
        headers: fixture.method === "POST" ? { "content-type": fixture.contentType } : {},
        body: fixture.method === "POST" ? fixture.body : undefined,
      },
      expectedStatus: fixture.expectedStatus,
      expectedLocationPrefix: fixture.expectedLocationPrefix,
    };
  }
  const base = `/t/${encodeURIComponent(config.tenant)}`;
  if (config.scenario === "discovery" || config.scenario === "jwks") {
    const path = config.scenario === "discovery" ? "openid-configuration" : "jwks.json";
    return { url: new URL(`${base}/.well-known/${path}`, origin), options: {}, expectedStatus: 200 };
  }
  if (config.scenario === "email-otp-send" || config.scenario === "email-otp-verify") {
    const entry = config.otpFixtures[index % config.otpFixtures.length];
    const isSend = config.scenario === "email-otp-send";
    const payload = isSend
      ? { email: entry.email, purpose: entry.purpose ?? "login_otp" }
      : { email: entry.email, code: entry.code, purpose: entry.purpose ?? "login_otp" };
    return {
      url: new URL(`${base}/auth/otp/email/${isSend ? "send" : "verify"}`, origin),
      options: {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      },
      expectedStatus: 200,
      acceptedStatuses: isSend ? new Set([200, 202]) : null,
    };
  }
  const body = new URLSearchParams();
  let path;
  if (config.scenario === "device") {
    path = "/oauth/token";
    body.set("grant_type", "urn:ietf:params:oauth:grant-type:device_code");
    body.set("device_code", config.deviceCodes[index]);
    if (!config.authorization) body.set("client_id", config.clientId);
  } else {
    path = "/oauth/introspect";
    body.set("token", config.token);
    if (config.scenario === "introspection-hint") body.set("token_type_hint", "access_token");
  }
  return {
    url: new URL(`${base}${path}`, origin),
    options: {
      method: "POST",
      headers: {
        ...(config.authorization ? { authorization: config.authorization } : {}),
        "content-type": "application/x-www-form-urlencoded",
      },
      body,
    },
    expectedStatus: config.scenario === "device" ? 400 : 200,
  };
}

function percentile(sorted, fraction) {
  return sorted[Math.ceil(sorted.length * fraction) - 1];
}

export async function run(config) {
  const latencies = [];
  const statuses = {};
  let failed = 0;
  let next = 0;
  const start = performance.now();
  async function worker() {
    while (true) {
      const index = next++;
      if (index >= config.count) break;
      const item = request(config, index);
      const started = performance.now();
      try {
        const response = await fetch(item.url, {
          ...item.options,
          redirect: "manual",
          signal: AbortSignal.timeout(config.timeoutMs),
        });
        const body = await response.text();
        statuses[response.status] = (statuses[response.status] ?? 0) + 1;
        let valid = item.acceptedStatuses
          ? item.acceptedStatuses.has(response.status)
          : response.status === item.expectedStatus;
        if (valid && item.expectedLocationPrefix) {
          valid = (response.headers.get("location") ?? "").startsWith(item.expectedLocationPrefix);
        }
        if (valid && config.scenario === "discovery") {
          try {
            const document = JSON.parse(body);
            valid = typeof document.issuer === "string" && document.issuer.length > 0 &&
              typeof document.jwks_uri === "string" && document.jwks_uri.length > 0 &&
              typeof document.authorization_endpoint === "string" && document.authorization_endpoint.length > 0;
          } catch { valid = false; }
        } else if (valid && config.scenario === "jwks") {
          try { valid = Array.isArray(JSON.parse(body).keys); } catch { valid = false; }
        } else if (valid && config.scenario.startsWith("introspection")) {
          try { valid = JSON.parse(body).active === true; } catch { valid = false; }
        } else if (valid && config.scenario === "device") {
          try { valid = JSON.parse(body).error === "authorization_pending"; } catch { valid = false; }
        }
        if (!valid) failed++;
      } catch {
        statuses.transport_error = (statuses.transport_error ?? 0) + 1;
        failed++;
      } finally {
        latencies.push(performance.now() - started);
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(config.count, config.concurrency) }, worker));
  const elapsedMs = performance.now() - start;
  latencies.sort((a, b) => a - b);
  return {
    scenario: config.scenario,
    requests: config.count,
    concurrency: config.concurrency,
    elapsed_ms: elapsedMs,
    requests_per_second: config.count * 1000 / elapsedMs,
    failed,
    statuses,
    latency_ms: { p50: percentile(latencies, 0.50), p95: percentile(latencies, 0.95), p99: percentile(latencies, 0.99) },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const result = await run(await configuration(process.env));
    console.log(JSON.stringify(result, null, 2));
    if (result.failed) process.exitCode = 1;
  } catch (error) {
    console.error(`Load test configuration failed: ${error.message}`);
    process.exitCode = 1;
  }
}
