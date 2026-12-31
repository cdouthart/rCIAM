import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  TENANTS,
  TIMEOUTS,
  tenantUrl,
} from "../lib/config.mjs";
import {
  launchBrowser,
  loginAdminBff,
  newIsolatedContext,
  switchAdminTenant,
} from "../lib/browser.mjs";

const LOCKOUT_EMAIL = "lockout-e2e@ft-primary.test";
const LOCKOUT_PASSWORD = "FtLockoutPassword123!";
const WRONG_PASSWORD = "WrongLockoutPassword999!";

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

describe("09 - Persistent Account Lockout, Distributed Valkey Rate Limiting & HIBP", () => {
  let browser;
  let adminSession;
  let originalSettings;
  let lockoutUserId;

  before(async () => {
    browser = await launchBrowser();
    adminSession = await newIsolatedContext(browser);
    await loginAdminBff(adminSession.page);
    await switchAdminTenant(adminSession.page, TENANTS.primary);

    const settingsRes = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/tenant/settings`,
    );
    assert.equal(settingsRes.status, 200);
    originalSettings = settingsRes.json.settings ?? settingsRes.json;
  });

  after(async () => {
    if (originalSettings && adminSession?.page) {
      await switchAdminTenant(adminSession.page, TENANTS.primary);
      await bffApi(
        adminSession.page,
        `/t/${TENANTS.primary}/admin/tenant/settings`,
        {
          method: "PUT",
          body: JSON.stringify(originalSettings),
        },
      );
    }
    await adminSession?.close();
    await browser?.close();
  });

  it("persists lockout_policy and breached_password_policy and rejects invalid values", async () => {
    const valid = structuredClone(originalSettings);
    valid.lockout_policy = {
      enabled: true,
      max_failed_attempts: 3,
      base_lockout_secs: 60,
      max_lockout_secs: 300,
      exponential_backoff: true,
      reset_window_secs: 300,
    };
    valid.breached_password_policy = {
      enabled: false,
      mode: "block",
      timeout_ms: 2000,
      fail_open: true,
    };

    const saveRes = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/tenant/settings`,
      { method: "PUT", body: JSON.stringify(valid) },
    );
    assert.equal(saveRes.status, 200, JSON.stringify(saveRes.json));
    assert.equal(saveRes.json.lockout_policy.max_failed_attempts, 3);
    assert.equal(saveRes.json.lockout_policy.base_lockout_secs, 60);
    assert.equal(saveRes.json.breached_password_policy.timeout_ms, 2000);

    const badAttempts = structuredClone(valid);
    badAttempts.lockout_policy.max_failed_attempts = 0;
    const badRes1 = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/tenant/settings`,
      { method: "PUT", body: JSON.stringify(badAttempts) },
    );
    assert.equal(badRes1.status, 400);

    const badTimeout = structuredClone(valid);
    badTimeout.breached_password_policy.timeout_ms = 10;
    const badRes2 = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/tenant/settings`,
      { method: "PUT", body: JSON.stringify(badTimeout) },
    );
    assert.equal(badRes2.status, 400);
  });

  it("locks user persistently after repeated failed logins and unlocks via Admin Console", async () => {
    const createRes = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/users`,
      {
        method: "POST",
        body: JSON.stringify({
          email: LOCKOUT_EMAIL,
          display_name: "Lockout E2E User",
          password: LOCKOUT_PASSWORD,
          email_verified: true,
          enabled: true,
        }),
      },
    );
    assert.ok(
      createRes.status === 201 || createRes.status === 200,
      `failed to create lockout test user: ${createRes.status} ${JSON.stringify(createRes.json)}`,
    );
    lockoutUserId = createRes.json.id;

    // 3 separate failed password logins should persist counter and lock the account.
    for (let i = 0; i < 3; i += 1) {
      const failRes = await fetch(tenantUrl(TENANTS.primary, "/auth/login"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: LOCKOUT_EMAIL, password: WRONG_PASSWORD }),
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      assert.equal(failRes.status, 403, `expected 403 on failed login attempt ${i + 1}`);
    }

    // 4th attempt WITH THE CORRECT PASSWORD must still be rejected as locked.
    const lockedRes = await fetch(tenantUrl(TENANTS.primary, "/auth/login"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: LOCKOUT_EMAIL, password: LOCKOUT_PASSWORD }),
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(lockedRes.status, 403);
    const lockedBody = await lockedRes.text();
    // Locked accounts must be indistinguishable from wrong-password failures (no oracle).
    assert.doesNotMatch(lockedBody.toLowerCase(), /locked/);

    // Verify Admin API reports locked=true and failed_login_attempts >= 3.
    const getUser = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/users/${lockoutUserId}`,
    );
    assert.equal(getUser.status, 200);
    assert.equal(getUser.json.locked, true);
    assert.ok(getUser.json.failed_login_attempts >= 3);
    assert.ok(getUser.json.locked_until);

    // Verify Account.Locked audit event exists (allow brief async audit consumer lag).
    let foundLockedAudit = false;
    let lockedAuditStatus = 0;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const lockedAudit = await bffApi(
        adminSession.page,
        `/t/${TENANTS.primary}/admin/audit/events?event_type=Account.Locked&target_user_id=${lockoutUserId}&limit=5`,
      );
      lockedAuditStatus = lockedAudit.status;
      if (lockedAudit.status === 200) {
        const lockedEvents = Array.isArray(lockedAudit.json)
          ? lockedAudit.json
          : lockedAudit.json?.events || [];
        if (lockedEvents.some((ev) => ev.event_type === "Account.Locked")) {
          foundLockedAudit = true;
          break;
        }
      }
      await adminSession.page.waitForTimeout(250);
    }
    assert.equal(lockedAuditStatus, 200);
    assert.equal(foundLockedAudit, true, "expected Account.Locked audit event");

    // Reload console so newly created & locked user is fetched fresh into Users view.
    const { page } = adminSession;
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForSelector("#appShell", { state: "visible" });
    await switchAdminTenant(page, TENANTS.primary);
    await page.locator('[data-view="users"], .nav-item:has-text("Users")').first().click();
    await page.waitForSelector(`button[data-action="unlock-user"][data-user-id="${lockoutUserId}"]`, {
      timeout: TIMEOUTS.ui,
    });
    const userRow = page.locator("tr", { hasText: LOCKOUT_EMAIL }).first();
    await assert.doesNotReject(() =>
      userRow.locator(".badge-red", { hasText: "Locked" }).waitFor({ timeout: TIMEOUTS.ui }),
    );
    await userRow.locator(`button[data-action="unlock-user"][data-user-id="${lockoutUserId}"]`).click();

    await page.waitForFunction(
      (uid) =>
        !document.querySelector(
          `button[data-action="unlock-user"][data-user-id="${uid}"]`,
        ),
      lockoutUserId,
      { timeout: TIMEOUTS.ui },
    );

    // Verify Admin API now shows unlocked with 0 failed attempts.
    const afterUnlock = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/users/${lockoutUserId}`,
    );
    assert.equal(afterUnlock.status, 200);
    assert.equal(afterUnlock.json.locked, false);
    assert.equal(afterUnlock.json.failed_login_attempts, 0);

    // Verify Account.Unlocked audit event exists (allow brief async audit consumer lag).
    let foundUnlockedAudit = false;
    let unlockedAuditStatus = 0;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const unlockedAudit = await bffApi(
        adminSession.page,
        `/t/${TENANTS.primary}/admin/audit/events?event_type=Account.Unlocked&target_user_id=${lockoutUserId}&limit=5`,
      );
      unlockedAuditStatus = unlockedAudit.status;
      if (unlockedAudit.status === 200) {
        const unlockedEvents = Array.isArray(unlockedAudit.json)
          ? unlockedAudit.json
          : unlockedAudit.json?.events || [];
        if (unlockedEvents.some((ev) => ev.event_type === "Account.Unlocked")) {
          foundUnlockedAudit = true;
          break;
        }
      }
      await adminSession.page.waitForTimeout(250);
    }
    assert.equal(unlockedAuditStatus, 200);
    assert.equal(foundUnlockedAudit, true, "expected Account.Unlocked audit event");

    // Valid password login succeeds again after unlock.
    const okRes = await fetch(tenantUrl(TENANTS.primary, "/auth/login"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: LOCKOUT_EMAIL, password: LOCKOUT_PASSWORD }),
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(okRes.status, 200);
  });

  it("saves and persists lockout and breached-password policy controls in the Admin Console UI", async () => {
    const { page } = adminSession;
    await page.locator('[data-view="registration"], .nav-item:has-text("Registration")').first().click();
    await page.waitForSelector("#polLockoutMaxAttempts", { timeout: TIMEOUTS.ui });

    await page.fill("#polLockoutMaxAttempts", "4");
    await page.fill("#polLockoutBaseSecs", "120");
    await page.fill("#polLockoutMaxSecs", "600");
    await page.fill("#polLockoutResetWindowSecs", "420");
    await page.check("#polBreachEnabled");
    await page.selectOption("#polBreachMode", "warn");
    await page.fill("#polBreachTimeoutMs", "2500");
    const [saveResp] = await Promise.all([
      page.waitForResponse(
        (res) =>
          res.url().includes(`/admin/tenant/settings`) &&
          res.request().method() === "PUT",
        { timeout: TIMEOUTS.http },
      ),
      page.locator('button[data-action="save-registration-policy"]').first().click(),
    ]);
    assert.equal(saveResp.status(), 200);
    const checkRes = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/tenant/settings`,
    );
    assert.equal(checkRes.status, 200);
    const saved = checkRes.json.settings ?? checkRes.json;
    assert.equal(saved.lockout_policy.max_failed_attempts, 4);
    assert.equal(saved.lockout_policy.base_lockout_secs, 120);
    assert.equal(saved.lockout_policy.max_lockout_secs, 600);
    assert.equal(saved.lockout_policy.reset_window_secs, 420);
    assert.equal(saved.breached_password_policy.enabled, true);
    assert.equal(saved.breached_password_policy.mode, "warn");
    assert.equal(saved.breached_password_policy.timeout_ms, 2500);
  });

  it("enforces distributed Valkey HTTP rate limiting with 429 and Retry-After", async () => {
    let saw429 = false;
    let retryAfterHeader = null;
    const url = tenantUrl(TENANTS.idp, "/auth/forgot-username");
    for (let i = 0; i < 130; i += 1) {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "ratelimit-probe@example.com" }),
        signal: AbortSignal.timeout(TIMEOUTS.http),
      });
      if (res.status === 429) {
        saw429 = true;
        retryAfterHeader = res.headers.get("retry-after");
        break;
      }
    }
    assert.equal(saw429, true, "expected 429 Too Many Requests within 130 requests");
    assert.ok(retryAfterHeader && Number(retryAfterHeader) >= 1, "expected valid Retry-After header");

    await switchAdminTenant(adminSession.page, TENANTS.idp);
    let foundRateLimitAudit = false;
    let lastAuditStatus = 0;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const auditRes = await bffApi(
        adminSession.page,
        `/t/${TENANTS.idp}/admin/audit/events?event_type=RateLimit.Exceeded&limit=5`,
      );
      lastAuditStatus = auditRes.status;
      if (auditRes.status === 200) {
        const events = Array.isArray(auditRes.json) ? auditRes.json : auditRes.json?.events || [];
        if (events.some((ev) => ev.event_type === "RateLimit.Exceeded")) {
          foundRateLimitAudit = true;
          break;
        }
      }
      await adminSession.page.waitForTimeout(250);
    }
    await switchAdminTenant(adminSession.page, TENANTS.primary);
    assert.equal(lastAuditStatus, 200);
    assert.equal(foundRateLimitAudit, true, "expected RateLimit.Exceeded audit event");
  });

  it("screens passwords against live HIBP when reachable (gracefully skips if offline)", async (t) => {
    let reachable = false;
    try {
      const probe = await fetch("https://api.pwnedpasswords.com/range/5BAA6", {
        headers: { "Add-Padding": "true" },
        signal: AbortSignal.timeout(2000),
      });
      reachable = probe.ok;
    } catch {
      reachable = false;
    }
    if (!reachable) {
      t.skip("HIBP API unreachable in this environment");
      return;
    }

    // Enable block mode on ft-primary.
    const cur = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/tenant/settings`,
    );
    const blockSettings = structuredClone(cur.json.settings ?? cur.json);
    blockSettings.breached_password_policy = {
      enabled: true,
      mode: "block",
      timeout_ms: 4000,
      fail_open: false,
    };
    const saveBlock = await bffApi(
      adminSession.page,
      `/t/${TENANTS.primary}/admin/tenant/settings`,
      { method: "PUT", body: JSON.stringify(blockSettings) },
    );
    assert.equal(saveBlock.status, 200);

    // Log in as the lockout test user to capture a session cookie.
    const loginRes = await fetch(tenantUrl(TENANTS.primary, "/auth/login"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: LOCKOUT_EMAIL, password: LOCKOUT_PASSWORD }),
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.get("set-cookie")?.split(";")[0];
    assert.ok(cookie);

    const breachRes = await fetch(tenantUrl(TENANTS.primary, "/account/password"), {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookie,
      },
      body: new URLSearchParams({
        current_password: LOCKOUT_PASSWORD,
        new_password: "Password123!",
      }).toString(),
      signal: AbortSignal.timeout(TIMEOUTS.http),
    });
    assert.equal(breachRes.status, 200);
    const breachBody = await breachRes.text();
    assert.match(breachBody.toLowerCase(), /breach/);
  });
});
