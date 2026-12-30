import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  CLIENTS,
  IDPS,
  OAUTH_REDIRECT_URI,
  RCIAM_IDP_BASE_URL,
  TENANTS,
  USERS,
} from "../lib/config.mjs";
import {
  launchBrowser,
  loginAdminBff,
  newIsolatedContext,
  switchAdminTenant,
} from "../lib/browser.mjs";

async function switchConsoleView(page, viewName) {
  await page.click(`.nav-item[data-view="${viewName}"]`);
  await page.waitForSelector(`#view-${viewName}`, { state: "visible" });
}

describe("02 - Admin UI Configuration (Headless Browser)", () => {
  let browser;
  let session;
  let page;

  before(async () => {
    browser = await launchBrowser();
    session = await newIsolatedContext(browser);
    page = session.page;
  });

  after(async () => {
    await session?.close();
    await browser?.close();
  });

  it("authenticates as Global Admin via BFF PKCE flow", async () => {
    await loginAdminBff(page);
    const visible = await page.isVisible("#appShell");
    assert.equal(visible, true);
  });

  it("switches to ft-primary tenant and verifies seeded clients, users, and IdPs", async () => {
    await switchAdminTenant(page, TENANTS.primary);
    const switcherVal = await page.inputValue("#tenantSwitcher");
    assert.equal(switcherVal, TENANTS.primary);
    const discoveryHref = await page.getAttribute("#discoveryLink", "href");
    assert.ok(
      discoveryHref.endsWith(`/t/${TENANTS.primary}/.well-known/openid-configuration`),
      `unexpected discoveryHref: ${discoveryHref}`,
    );

    await switchConsoleView(page, "clients");
    const clientsText = await page.textContent("#clientsTable");
    assert.ok(clientsText.includes(CLIENTS.webConsent.id));
    assert.ok(clientsText.includes(CLIENTS.m2mJwt.id));

    await switchConsoleView(page, "users");
    const usersText = await page.textContent("#usersTable");
    assert.ok(usersText.includes(USERS.local.email));

    await switchConsoleView(page, "idps");
    const idpsText = await page.textContent("#idpsTable");
    assert.ok(idpsText.includes(IDPS.oidcSlug));
    assert.ok(idpsText.includes(IDPS.samlSlug));
  });

  it("creates group ft-ui-group, creates user ft-ui-user@example.com, and assigns group", async () => {
    await switchConsoleView(page, "groups");
    await page.click('#view-groups button:has-text("+ New Group")');
    await page.waitForSelector("#groupModal.open");
    await page.fill("#gName", "ft-ui-group");
    await page.fill("#gDesc", "Created via Admin UI functional test");
    await page.click('#groupModal button:has-text("Create Group")');
    await page.waitForSelector("#groupModal.open", { state: "hidden" });
    await page.waitForFunction(() =>
      document.getElementById("groupsTable")?.textContent?.includes("ft-ui-group"),
    );

    await switchConsoleView(page, "users");
    await page.click('#view-users button:has-text("+ Create User")');
    await page.waitForSelector("#userModal.open");
    await page.fill("#uEmail", "ft-ui-user@example.com");
    await page.fill("#uName", "UI Created User");
    await page.fill("#uPass", "FtPassword123!");
    await page.click('#userModal button:has-text("Create User")');
    await page.waitForSelector("#userModal.open", { state: "hidden" });
    await page.waitForFunction(() =>
      document
        .getElementById("usersTable")
        ?.textContent?.includes("ft-ui-user@example.com"),
    );

    const userRow = page.locator("#usersTable tr", {
      hasText: "ft-ui-user@example.com",
    });
    const rowText = await userRow.textContent();
    assert.ok(rowText.includes("Verified"), `expected Verified badge in row: ${rowText}`);

    await userRow.locator('button:has-text("Groups")').click();
    await page.waitForSelector("#userGroupsModal.open");
    await page
      .locator('#ugList label', { hasText: "ft-ui-group" })
      .locator('input[type="checkbox"]')
      .check();
    await page.click('#userGroupsModal button:has-text("Save Groups")');
    await page.waitForSelector("#userGroupsModal.open", { state: "hidden" });
    await page.waitForFunction(() => {
      const rows = Array.from(document.querySelectorAll("#usersTable tr"));
      const target = rows.find((r) =>
        r.textContent?.includes("ft-ui-user@example.com"),
      );
      return target?.textContent?.includes("ft-ui-group");
    });
  });

  it("creates OAuth client ft-ui-spa via Admin UI", async () => {
    await switchConsoleView(page, "clients");
    await page.click('#view-clients button:has-text("+ New Client")');
    await page.waitForSelector("#clientModal.open");

    await page.fill("#cId", "ft-ui-spa");
    await page.fill("#cName", "UI Created SPA");
    await page.selectOption("#cAuth", "none");
    await page.selectOption("#cKind", "public");
    await page.fill("#cRedirects", OAUTH_REDIRECT_URI);
    await page.fill(
      "#cScopes",
      "openid profile email offline_access tools:read",
    );

    await page.click('#clientModalTabs button[data-client-tab="advanced"]');
    const grantCheckboxes = page.locator('#cGrantsGrid input[type="checkbox"]');
    const count = await grantCheckboxes.count();
    for (let i = 0; i < count; i += 1) {
      const cb = grantCheckboxes.nth(i);
      const val = await cb.getAttribute("value");
      if (val === "authorization_code" || val === "refresh_token") {
        await cb.check();
      } else {
        await cb.uncheck();
      }
    }
    await page.uncheck("#cConsentRequired");
    await page.fill("#cPostLogoutRedirectUris", "http://127.0.0.1:18081/signed-out");
    await page.fill("#cBackchannelLogoutUri", "https://rp.example.com/backchannel-logout");
    await page.check("#cBackchannelLogoutSessionRequired");
    await page.fill("#cFrontchannelLogoutUri", "https://rp.example.com/frontchannel-logout");
    await page.check("#cFrontchannelLogoutSessionRequired");

    await page.click('#clientModal button:has-text("Save Client")');
    await page.waitForSelector("#clientModal.open", { state: "hidden" });
    await page.waitForFunction(() => {
      const rows = Array.from(document.querySelectorAll("#clientsTable tr"));
      const target = rows.find((r) => r.textContent?.includes("ft-ui-spa"));
      return target?.textContent?.includes("No Consent");
    });

    // Reopen Edit modal and verify all 5 OIDC Single Logout fields persisted.
    await page.locator("#clientsTable tr", { hasText: "ft-ui-spa" }).locator('button:has-text("Edit")').click();
    await page.waitForSelector("#clientModal.open");
    await page.click('#clientModalTabs button[data-client-tab="advanced"]');
    assert.equal(await page.inputValue("#cPostLogoutRedirectUris"), "http://127.0.0.1:18081/signed-out");
    assert.equal(await page.inputValue("#cBackchannelLogoutUri"), "https://rp.example.com/backchannel-logout");
    assert.equal(await page.isChecked("#cBackchannelLogoutSessionRequired"), true);
    assert.equal(await page.inputValue("#cFrontchannelLogoutUri"), "https://rp.example.com/frontchannel-logout");
    assert.equal(await page.isChecked("#cFrontchannelLogoutSessionRequired"), true);
    await page.keyboard.press("Escape");
    await page.waitForSelector("#clientModal.open", { state: "hidden" });
  });

  it("updates Tenant Settings access TTL and persists across reload", async () => {
    await switchConsoleView(page, "policies");
    assert.equal(await page.isChecked("#polGroupsAccess"), true);
    assert.equal(await page.isChecked("#polGroupsId"), true);
    assert.equal(await page.inputValue("#polAccessTtl"), "15m");

    await page.fill("#polAccessTtl", "16m");
    await page.click('#view-policies button:has-text("Save Tenant Settings")');
    await page.waitForSelector("#tokenPolicyReviewModal.open");
    const reviewSummary = await page.textContent("#tokenPolicyReviewSummary");
    assert.ok(
      reviewSummary.includes("16m"),
      `expected 16m in review summary: ${reviewSummary}`,
    );
    await page.click("#confirmTokenPolicyBtn");
    await page.waitForFunction(
      () =>
        document
          .getElementById("toast")
          ?.textContent?.includes("Tenant settings updated."),
    );

    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForSelector("#appShell", { state: "visible" });
    await switchAdminTenant(page, TENANTS.primary);
    await switchConsoleView(page, "policies");
    assert.equal(await page.inputValue("#polAccessTtl"), "16m");
  });

  it("cancels signing key rotation without sending a rotation request", async () => {
    await switchConsoleView(page, "keys");
    let rotationRequests = 0;
    const handler = async (route) => {
      rotationRequests += 1;
      await route.continue();
    };
    await page.route("**/bff/api/**/keys/rotate", handler);
    await page.click('#view-keys button:has-text("Rotate All Keys")');
    await page.waitForSelector("#keyRotationModal.open");
    assert.ok((await page.textContent("#keyRotationTenant")).includes(TENANTS.primary));
    await page.keyboard.press("Escape");
    await page.waitForSelector("#keyRotationModal.open", { state: "hidden" });
    assert.equal(rotationRequests, 0);
    await page.unroute("**/bff/api/**/keys/rotate", handler);
  });

  it("creates custom Email OTP authentication flow ft-email-otp-flow via Raw JSON", async () => {
    await switchConsoleView(page, "auth-flows");
    await page.click('#view-auth-flows button:has-text("+ New Flow")');
    await page.waitForSelector("#authFlowModal.open");

    await page.fill("#afSlug", "ft-email-otp-flow");
    await page.fill("#afDisplayName", "FT Email OTP Flow");
    await page.fill("#afAcrValue", "urn:rciam:ft:email-otp");

    await page.click("#afRawToggleBtn");
    await page.waitForSelector("#afRawJsonSection", { state: "visible" });

    const flowRoot = {
      type: "sub_flow",
      id: "root",
      name: "FT Email OTP Flow",
      requirement: "required",
      steps: [
        {
          type: "sub_flow",
          id: "primary",
          name: "Primary Authentication",
          requirement: "required",
          steps: [
            {
              type: "authenticator",
              id: "pwd",
              kind: "password",
              requirement: "required",
              condition: null,
              config: {
                idp_slugs: [],
                mfa_enforcement: "if_enrolled",
                allowed_mfa_methods: [],
                script_config: null,
              },
            },
          ],
        },
        {
          type: "sub_flow",
          id: "mfa",
          name: "Email OTP Verification",
          requirement: "required",
          steps: [
            {
              type: "authenticator",
              id: "email-otp",
              kind: "email_otp",
              requirement: "required",
              condition: null,
              config: {
                idp_slugs: [],
                mfa_enforcement: "required_with_inline_enrollment",
                allowed_mfa_methods: ["email_otp"],
                script_config: null,
              },
            },
          ],
        },
      ],
    };

    await page.fill("#afRawJson", JSON.stringify(flowRoot, null, 2));
    await page.click('#authFlowModal button:has-text("Save Flow")');
    await page.waitForSelector("#authFlowModal.open", { state: "hidden" });
    await page.waitForFunction(() =>
      document
        .getElementById("authFlowsList")
        ?.textContent?.includes("ft-email-otp-flow"),
    );
    const listText = await page.textContent("#authFlowsList");
    assert.ok(listText.includes("urn:rciam:ft:email-otp"));
  });

  it("runs OIDC Discovery inside the IdP modal and populates endpoints", async () => {
    await switchConsoleView(page, "idps");
    await page.click('#view-idps button:has-text("+ Add Identity Provider")');
    await page.waitForSelector("#idpModal.open");

    const idpIssuer = `${RCIAM_IDP_BASE_URL}/t/${TENANTS.idp}`;
    await page.fill("#iOidcIssuer", idpIssuer);
    await page.click('#idpModal button:has-text("Discover Metadata")');

    await page.waitForFunction(() => {
      const auth = document.getElementById("iOidcAuthUrl")?.value || "";
      const tok = document.getElementById("iOidcTokenUrl")?.value || "";
      const jwks = document.getElementById("iOidcJwksUrl")?.value || "";
      return auth.length > 0 && tok.length > 0 && jwks.length > 0;
    });

    assert.equal(
      await page.inputValue("#iOidcAuthUrl"),
      `${idpIssuer}/oauth/authorize`,
    );
    assert.equal(
      await page.inputValue("#iOidcTokenUrl"),
      `${idpIssuer}/oauth/token`,
    );
    assert.equal(
      await page.inputValue("#iOidcJwksUrl"),
      `${idpIssuer}/.well-known/jwks.json`,
    );

    await page.click('#idpModal button:has-text("Cancel")');
    await page.waitForSelector("#idpModal.open", { state: "hidden" });
  });

  it("updates tenant-level Client Secret Rotation Policy and persists across reload", async () => {
    await switchConsoleView(page, "policies");
    await page.click('#policySubTabs button[data-policy-tab="rotation"]');
    assert.equal(await page.inputValue("#polSecRotPolicy"), "manual");
    assert.equal(await page.inputValue("#polSecRotGrace"), "1d");

    await page.selectOption("#polSecRotPolicy", "90_days");
    await page.fill("#polSecRotGrace", "12h");
    await page.fill("#polSecRotAdminEmail", "secops@example.com");
    await page.click('#view-policies button:has-text("Save Tenant Settings")');
    await page.waitForSelector("#tokenPolicyReviewModal.open");
    const summaryText = await page.textContent("#tokenPolicyReviewSummary");
    assert.ok(
      summaryText.includes("Every 90 days"),
      `expected rotation policy in review summary: ${summaryText}`,
    );
    assert.ok(
      summaryText.includes("12h"),
      `expected 12h grace period in review summary: ${summaryText}`,
    );
    await page.click("#confirmTokenPolicyBtn");
    await page.waitForFunction(
      () =>
        document
          .getElementById("toast")
          ?.textContent?.includes("Tenant settings updated."),
    );

    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForSelector("#appShell", { state: "visible" });
    await switchAdminTenant(page, TENANTS.primary);
    await switchConsoleView(page, "policies");
    await page.click('#policySubTabs button[data-policy-tab="rotation"]');
    assert.equal(await page.inputValue("#polSecRotPolicy"), "90_days");
    assert.equal(await page.inputValue("#polSecRotGrace"), "12h");
    assert.equal(await page.inputValue("#polSecRotAdminEmail"), "secops@example.com");
  });

  it("manages per-client secret rotation policy and performs manual rotation", async () => {
    await switchConsoleView(page, "clients");
    await page.click('#view-clients button:has-text("+ New Client")');
    await page.waitForSelector("#clientModal.open");

    await page.fill("#cId", "ft-ui-confidential");
    await page.fill("#cName", "UI Confidential Client");
    await page.selectOption("#cAuth", "client_secret_basic");
    await page.selectOption("#cKind", "confidential");
    await page.fill("#cRedirects", OAUTH_REDIRECT_URI);
    await page.click('#clientModalTabs button[data-client-tab="credentials"]');
    await page.fill("#cSecret", "ft-ui-initial-secret");
    assert.equal(await page.isVisible("#cSecretRotationPolicy"), true);
    assert.equal(await page.isVisible("#cAdminEmail"), true);

    await page.click('#clientModal button:has-text("Save Client")');
    await page.waitForSelector("#clientModal.open", { state: "hidden" });
    await page.waitForFunction(() =>
      document.getElementById("clientsTable")?.textContent?.includes("ft-ui-confidential"),
    );

    const confRow = page.locator("#clientsTable tr", { hasText: "ft-ui-confidential" });
    const basicRow = page.locator("#clientsTable tr", { hasText: CLIENTS.m2mBasic.id });
    const spaRow = page.locator("#clientsTable tr", { hasText: "ft-ui-spa" });
    const jwtRow = page.locator("#clientsTable tr", { hasText: CLIENTS.m2mJwt.id });

    assert.equal(await confRow.locator('button:has-text("Secret Rotation")').count(), 1);
    assert.equal(await basicRow.locator('button:has-text("Secret Rotation")').count(), 1);
    assert.equal(await spaRow.locator('button:has-text("Secret Rotation")').count(), 0);
    assert.equal(await jwtRow.locator('button:has-text("Secret Rotation")').count(), 0);

    await confRow.locator('button:has-text("Secret Rotation")').click();
    await page.waitForSelector("#clientSecretRotationModal.open");
    const inheritedPolicy = await page.textContent("#csrEffectivePolicy");
    assert.ok(
      inheritedPolicy.includes("Every 90 days"),
      `expected inherited policy Every 90 days, got: ${inheritedPolicy}`,
    );

    await page.selectOption("#csrPolicy", "30_days");
    await page.fill("#csrAdminEmail", "app-owner@example.com");
    await page.click("#csrSaveBtn");
    await page.waitForFunction(() =>
      document.getElementById("csrEffectivePolicy")?.textContent?.includes("Every 30 days"),
    );
    await page.waitForFunction(() =>
      document
        .getElementById("toast")
        ?.textContent?.includes("Client secret rotation settings updated."),
    );

    await page.click("#csrStartRotateBtn");
    await page.waitForSelector("#csrRotateConfirmBox", { state: "visible" });
    await page.click("#csrConfirmRotateBtn");
    await page.waitForSelector("#csrRotatedSecretBox", { state: "visible" });
    const newSecret = await page.inputValue("#csrNewSecretValue");
    assert.ok(
      newSecret.startsWith("cs_") && newSecret.length > 10,
      `expected generated cs_ secret, got length ${newSecret.length}`,
    );

    await page.check("#csrSecretCopiedCheck");
    await page.click('#clientSecretRotationModal .modal-footer button:has-text("Close")');
    await page.waitForSelector("#clientSecretRotationModal.open", { state: "hidden" });
    assert.equal(await page.inputValue("#csrNewSecretValue"), "");
  });

  it("edits an existing group name and description in-place", async () => {
    await switchConsoleView(page, "groups");
    const groupRow = page.locator("#groupsTable tr", { hasText: "ft-ui-group" });
    await groupRow.locator('button:has-text("Edit")').click();
    await page.waitForSelector("#groupModal.open");
    assert.equal(await page.textContent("#groupSubmitBtn"), "Save Group");

    await page.fill("#gName", "ft-ui-group-renamed");
    await page.fill("#gDesc", "Updated via Admin UI functional test");
    await page.click("#groupSubmitBtn");
    await page.waitForSelector("#groupModal.open", { state: "hidden" });
    await page.waitForFunction(() =>
      document.getElementById("groupsTable")?.textContent?.includes("ft-ui-group-renamed"),
    );

    const updatedText = await page.locator("#groupsTable tr", { hasText: "ft-ui-group-renamed" }).textContent();
    assert.ok(updatedText.includes("Updated via Admin UI functional test"));

    // Restore original name so downstream suites see ft-ui-group in token claims.
    await page.locator("#groupsTable tr", { hasText: "ft-ui-group-renamed" }).locator('button:has-text("Edit")').click();
    await page.waitForSelector("#groupModal.open");
    await page.fill("#gName", "ft-ui-group");
    await page.click("#groupSubmitBtn");
    await page.waitForSelector("#groupModal.open", { state: "hidden" });
    await page.waitForFunction(() =>
      document.getElementById("groupsTable")?.textContent?.includes("ft-ui-group"),
    );
  });

  it("persists authentication flow description and Visual Builder stage/MFA settings", async () => {
    await switchConsoleView(page, "auth-flows");
    const flowCard = page.locator("#authFlowsList .flow-card", { hasText: "ft-email-otp-flow" });
    await flowCard.locator('button:has-text("Edit")').click();
    await page.waitForSelector("#authFlowModal.open");

    await page.fill("#afDescription", "Email OTP flow updated via Visual Builder");
    const stageReqSelect = page.locator('#afStagesContainer .flow-stage-card').nth(1).locator('select[data-action="update-stage-requirement"]');
    await stageReqSelect.selectOption("conditional");
    await page.locator('#afStagesContainer .flow-stage-card').nth(1).locator('input[data-action="toggle-step-mfa-method"][value="email_otp"]').check();

    await page.click('#authFlowModal button:has-text("Save Flow")');
    await page.waitForSelector("#authFlowModal.open", { state: "hidden" });
    await page.waitForFunction(() =>
      document.getElementById("authFlowsList")?.textContent?.includes("Email OTP flow updated via Visual Builder"),
    );

    await page.locator("#authFlowsList .flow-card", { hasText: "ft-email-otp-flow" }).locator('button:has-text("Edit")').click();
    await page.waitForSelector("#authFlowModal.open");
    assert.equal(await page.inputValue("#afDescription"), "Email OTP flow updated via Visual Builder");
    assert.equal(
      await page.locator('#afStagesContainer .flow-stage-card').nth(1).locator('select[data-action="update-stage-requirement"]').inputValue(),
      "conditional",
    );
    assert.equal(
      await page.locator('#afStagesContainer .flow-stage-card').nth(1).locator('input[data-action="toggle-step-mfa-method"][value="email_otp"]').isChecked(),
      true,
    );
    await page.click('#authFlowModal button:has-text("Cancel")');
    await page.waitForSelector("#authFlowModal.open", { state: "hidden" });
  });
});
