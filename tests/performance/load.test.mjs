import { createServer } from "node:http";
import { once } from "node:events";
import { mkdtemp, rm, rmdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";

import { configuration, run } from "./load.mjs";

let server;
let origin;
const received = [];

before(async () => {
  server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    received.push({ url: req.url, body, authorization: req.headers.authorization });
    if (req.url.includes("/auth/otp/email/send")) {
      res.writeHead(202, { "content-type": "application/json" });
      res.end('{"accepted":true,"message":"ok"}');
    } else if (req.url.includes("/auth/otp/email/verify")) {
      const payload = JSON.parse(body);
      res.writeHead(payload.code === "12345678" ? 200 : 403, { "content-type": "application/json" });
      res.end(JSON.stringify({ verified: payload.code === "12345678" }));
    } else if (req.url.includes("/oauth/introspect")) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ active: new URLSearchParams(body).get("token") === "active" }));
    } else if (req.url.includes("/oauth/token")) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end('{"error":"authorization_pending"}');
    } else if (req.url.startsWith("/callback")) {
      res.writeHead(302, { location: "/complete" });
      res.end();
    } else if (req.url.endsWith("/openid-configuration")) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"issuer":"issuer","jwks_uri":"jwks","authorization_endpoint":"authorize"}');
    } else {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"keys":[]}');
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  origin = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  server.close();
  await once(server, "close");
});

function env(scenario) {
  return {
    RCIAM_LOAD_SCENARIO: scenario,
    RCIAM_LOAD_ORIGINS: origin,
    RCIAM_LOAD_TENANT: "test",
    RCIAM_LOAD_REQUESTS: "5",
    RCIAM_LOAD_CONCURRENCY: "2",
    RCIAM_LOAD_CLIENT_ID: "client",
    RCIAM_LOAD_CLIENT_SECRET: "secret",
    RCIAM_LOAD_TOKEN: "active",
  };
}

test("introspection uses active tokens and includes the hint only when requested", async () => {
  received.length = 0;
  const result = await run(await configuration(env("introspection-hint")));
  assert.equal(result.failed, 0);
  assert.equal(result.statuses["200"], 5);
  assert.equal(received.length, 5);
  for (const item of received) {
    assert.equal(new URLSearchParams(item.body).get("token_type_hint"), "access_token");
    assert.equal(item.authorization, `Basic ${Buffer.from("client:secret").toString("base64")}`);
  }
  received.length = 0;
  await run(await configuration(env("introspection")));
  assert.equal(new URLSearchParams(received[0].body).has("token_type_hint"), false);
  const inactive = { ...env("introspection"), RCIAM_LOAD_TOKEN: "inactive" };
  assert.equal((await run(await configuration(inactive))).failed, 5);
});

test("discovery, JWKS and device scenarios use their intended endpoints", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rciam-load-"));
  const file = join(directory, "devices.json");
  try {
    await writeFile(file, JSON.stringify(["device1", "device2", "device3", "device4", "device5"]));
    for (const [scenario, path] of [
      ["discovery", "/t/test/.well-known/openid-configuration"],
      ["jwks", "/t/test/.well-known/jwks.json"],
      ["device", "/t/test/oauth/token"],
    ]) {
      received.length = 0;
      const options = { ...env(scenario), RCIAM_LOAD_DEVICE_FIXTURES: file };
      assert.equal((await run(await configuration(options))).failed, 0);
      assert.ok(received.every((item) => item.url === path));
    }
    assert.equal(new Set(received.map((item) => new URLSearchParams(item.body).get("device_code"))).size, 5);
    received.length = 0;
    const publicClient = { ...env("device"), RCIAM_LOAD_CLIENT_SECRET: "", RCIAM_LOAD_DEVICE_FIXTURES: file };
    assert.equal((await run(await configuration(publicClient))).failed, 0);
    assert.ok(received.every((item) => item.authorization === undefined));
    assert.ok(received.every((item) => new URLSearchParams(item.body).get("client_id") === "client"));
  } finally {
    await rm(file);
    await rmdir(directory);
  }
});

test("federation fixtures execute once without following redirects", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rciam-load-"));
  const file = join(directory, "fixtures.json");
  try {
    const fixtures = Array.from({ length: 5 }, (_, i) => ({
      method: "GET", path: `/callback?state=${i}`, expectedStatus: 302, expectedLocationPrefix: "/complete",
    }));
    await writeFile(file, JSON.stringify(fixtures));
    received.length = 0;
    const config = await configuration({ ...env("federation"), RCIAM_LOAD_FIXTURES: file });
    assert.equal((await run(config)).failed, 0);
    assert.equal(new Set(received.map((item) => item.url)).size, 5);
    await assert.rejects(configuration({
      ...env("federation"), RCIAM_LOAD_FIXTURES: file, RCIAM_LOAD_REQUESTS: "6",
    }), /fixture per request/);
    await writeFile(file, JSON.stringify(Array(5).fill(fixtures[0])));
    await assert.rejects(configuration({
      ...env("federation"), RCIAM_LOAD_FIXTURES: file,
    }), /must be unique/);
  } finally {
    await rm(file);
    await rmdir(directory);
  }
});

test("email-otp-send and email-otp-verify scenarios use JSON payloads and expected statuses", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rciam-load-otp-"));
  const file = join(directory, "otp.json");
  try {
    const fixtures = Array.from({ length: 5 }, (_, i) => ({
      email: `user${i}@example.com`,
      code: "12345678",
      purpose: "login_otp",
    }));
    await writeFile(file, JSON.stringify(fixtures));
    received.length = 0;
    const sendCfg = await configuration({ ...env("email-otp-send"), RCIAM_LOAD_OTP_FIXTURES: file });
    const sendRes = await run(sendCfg);
    assert.equal(sendRes.failed, 0);
    assert.equal(sendRes.statuses["202"], 5);
    assert.ok(received.every((item) => item.url === "/t/test/auth/otp/email/send"));
    assert.equal(JSON.parse(received[0].body).purpose, "login_otp");
    assert.equal(JSON.parse(received[0].body).code, undefined);

    received.length = 0;
    const verifyCfg = await configuration({ ...env("email-otp-verify"), RCIAM_LOAD_OTP_FIXTURES: file });
    const verifyRes = await run(verifyCfg);
    assert.equal(verifyRes.failed, 0);
    assert.equal(verifyRes.statuses["200"], 5);
    assert.ok(received.every((item) => item.url === "/t/test/auth/otp/email/verify"));
    assert.equal(JSON.parse(received[0].body).code, "12345678");
  } finally {
    await rm(file);
    await rmdir(directory);
  }
});

test("invalid inputs are rejected before starting a load test", async () => {
  await assert.rejects(configuration({ ...env("jwks"), RCIAM_LOAD_REQUESTS: "0" }), /RCIAM_LOAD_REQUESTS/);
  await assert.rejects(configuration({ ...env("jwks"), RCIAM_LOAD_ORIGINS: `${origin}/path` }), /origins/i);
});
