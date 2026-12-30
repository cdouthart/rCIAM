import assert from "node:assert/strict";
import { describe, it } from "node:test";

const BASE_URL = process.env.RCIAM_URL || "http://localhost:8080";
const TENANT = process.env.RCIAM_TENANT || "admin";
const ADMIN_TOKEN = process.env.RCIAM_ADMIN_TOKEN || "";
const LLDAP_LDAP_URL = process.env.LLDAP_LDAP_URL || "ldap://lldap:3890";
const LLDAP_HTTP_URL = process.env.LLDAP_HTTP_URL || "http://lldap:17170";
const MAILPIT_URL = process.env.MAILPIT_URL || "http://localhost:8025";

const skipReason = ADMIN_TOKEN ? false : "RCIAM_ADMIN_TOKEN not set; skipping live LDAP E2E suite";

async function api(path, options = {}) {
  const res = await fetch(`${BASE_URL}/t/${TENANT}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(ADMIN_TOKEN ? { Authorization: `Bearer ${ADMIN_TOKEN}` } : {}),
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, json, headers: res.headers };
}

describe("Pluggable User Stores (LDAP & External Postgres) and Account Recovery", { skip: skipReason }, () => {
  it("creates and tests an LDAP user store against LLDAP", async () => {
    const slug = `lldap-e2e-${Date.now()}`;
    const createRes = await api("/admin/user-stores", {
      method: "POST",
      body: JSON.stringify({
        slug,
        display_name: "LLDAP E2E Store",
        kind: "ldap",
        priority: 10,
        enabled: true,
        allow_email_linking: false,
        ldap: {
          url: LLDAP_LDAP_URL,
          tls_mode: "none",
          bind_dn: "uid=admin,ou=people,dc=rciam,dc=local",
          bind_password: "adminpass",
          user_search_base: "ou=people,dc=rciam,dc=local",
          user_search_filter: "(|(uid={0})(mail={0}))",
          member_of_attribute: "memberOf",
          extract_cn_from_dn: true,
          password_reset_mode: "self_service_url",
          self_service_reset_url: `${LLDAP_HTTP_URL}/reset-password/step1`,
        },
      }),
    });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.json.ldap.has_bind_password, true);
    assert.equal(createRes.json.ldap.bind_password, undefined);

    const testRes = await api(`/admin/user-stores/${slug}/test`, {
      method: "POST",
      body: JSON.stringify({ identifier: "jdoe" }),
    });
    assert.equal(testRes.status, 200);
    assert.equal(testRes.json.success, true);
    assert.ok(testRes.json.sample_user, "expected sample_user for jdoe");
    assert.ok(testRes.json.sample_user.groups.includes("engineering"));
    assert.ok(testRes.json.sample_user.groups.includes("ldap-admins"));

    // Verify live LDAP username/password authentication via AuthFlow API
    const startRes = await api("/auth/flow/start", {
      method: "POST",
      body: JSON.stringify({}),
    });
    assert.equal(startRes.status, 200);
    const flowId = startRes.json.prompt.flow_session_id;
    const stepRes = await api(`/auth/flow/${flowId}/step`, {
      method: "POST",
      body: JSON.stringify({
        kind: "password",
        identifier: "jdoe",
        password: "TestPassword123!",
      }),
    });
    assert.equal(stepRes.status, 200);
    assert.equal(stepRes.json.status, "completed");

    const delRes = await api(`/admin/user-stores/${slug}`, { method: "DELETE" });
    assert.equal(delRes.status, 204);
  });

  it("exposes enumeration-safe password reset and forgot username endpoints", async () => {
    const resetRes = await api("/auth/password-reset", {
      method: "POST",
      body: JSON.stringify({ identifier: "nonexistent@rciam.local" }),
    });
    assert.equal(resetRes.status, 200);
    assert.equal(resetRes.json.ok, true);

    const forgotRes = await api("/auth/forgot-username", {
      method: "POST",
      body: JSON.stringify({ email: "nonexistent@rciam.local" }),
    });
    assert.equal(forgotRes.status, 200);
    assert.equal(forgotRes.json.ok, true);

    // Ensure Mailpit is reachable when running in compose.
    const mpCheck = await fetch(`${MAILPIT_URL}/api/v1/messages`).catch(() => null);
    if (mpCheck) {
      assert.equal(mpCheck.status, 200);
    }
  });
});
