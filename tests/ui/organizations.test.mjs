import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");

async function loadPureModule(relPath, prelude = "") {
  const src = fs.readFileSync(path.join(repoRoot, relPath), "utf8");
  const pureSrc = prelude + "\n" + src.replace(/^import[\s\S]*?from\s+["'][^"']+["'];\s*$/gm, "");
  return import(
    `data:text/javascript;base64,${Buffer.from(pureSrc, "utf8").toString("base64")}`
  );
}

describe("Organizations & HRD Admin Console UI", () => {
  it("registers organizations views, nav button, modal, client org mode, and HRD controls", () => {
    const html = fs.readFileSync(path.join(repoRoot, "ui/index.html"), "utf8");
    const nav = fs.readFileSync(path.join(repoRoot, "ui/js/nav.js"), "utf8");
    const state = fs.readFileSync(path.join(repoRoot, "ui/js/state.js"), "utf8");
    const authFlows = fs.readFileSync(path.join(repoRoot, "ui/js/views/auth-flows.js"), "utf8");
    const app = fs.readFileSync(path.join(repoRoot, "ui/app.js"), "utf8");

    assert.match(nav, /"organizations"/);
    assert.match(nav, /"organization-detail"/);
    assert.match(html, /data-view="organizations"/);
    assert.match(html, /id="view-organizations"/);
    assert.match(html, /id="view-organization-detail"/);
    assert.match(html, /id="orgModal"/);
    assert.match(html, /id="cOrganizationMode"/);
    assert.match(html, /id="orgInviteSecretBanner"/);
    assert.match(state, /organizations:\s*\[\]/);
    assert.match(authFlows, /enable_email_domain_hrd/);
    assert.match(authFlows, /organization_is/);
    assert.match(authFlows, /has_organization/);
    assert.match(app, /\/js\/views\/organizations\.js/);
    assert.match(app, /Org: Optional/);
    assert.match(app, /Org: Required/);
  });

  it("normalizes domains/roles, builds branding overrides, and maps invitation badges", async () => {
    const mod = await loadPureModule("ui/js/views/organizations.js");

    assert.deepEqual(
      mod.parseVerifiedDomains(" Acme.COM, acme.com.\nsub.acme.test,  "),
      ["acme.com", "sub.acme.test"],
    );
    assert.deepEqual(mod.parseVerifiedDomains(""), []);

    assert.deepEqual(
      mod.parseOrgRoles("org_admin, billing\norg_admin,  viewer "),
      ["org_admin", "billing", "viewer"],
    );
    assert.deepEqual(mod.parseOrgRoles(""), []);

    assert.equal(mod.buildBrandingOverridePayload({}), null);
    assert.equal(mod.buildBrandingOverridePayload({ display_name: "   " }), null);
    assert.deepEqual(
      mod.buildBrandingOverridePayload({
        display_name: " Acme Portal ",
        primary_color: "#0f766e",
        logo_url: "",
      }),
      { display_name: "Acme Portal", primary_color: "#0f766e" },
    );

    assert.deepEqual(mod.formatInvitationStatusBadge("pending"), {
      className: "badge-blue",
      label: "pending",
    });
    assert.deepEqual(mod.formatInvitationStatusBadge("accepted"), {
      className: "badge-green",
      label: "accepted",
    });
    assert.deepEqual(mod.formatInvitationStatusBadge("revoked"), {
      className: "badge-red",
      label: "revoked",
    });
    assert.deepEqual(mod.formatInvitationStatusBadge("expired"), {
      className: "badge-amber",
      label: "expired",
    });
  });

  it("parses #/organizations and #/organizations/<id> hash routes", async () => {
    const mod = await loadPureModule(
      "ui/js/nav.js",
      `const closeMobileNavigation = () => {}; const state = { consoleMode: "global" };`,
    );
    const prev = globalThis.window;
    try {
      globalThis.window = { location: { hash: "#/organizations" } };
      assert.deepEqual(mod.parseHashRoute(), { view: "organizations", param: null });
      globalThis.window = { location: { hash: "#/organizations/acme-b2b" } };
      assert.deepEqual(mod.parseHashRoute(), {
        view: "organization-detail",
        param: "acme-b2b",
      });
    } finally {
      globalThis.window = prev;
    }
  });
});
