import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const rbacJsPath = path.join(repoRoot, "ui/js/views/rbac.js");
const source = fs.readFileSync(rbacJsPath, "utf8");

async function loadPureRbacModule() {
  const stripped = source
    .replace(/^import\s+[\s\S]*?from\s+["'][^"']+["'];\s*$/gm, "")
    .concat("\n");
  const stubPrefix = `
    const api = async () => ({});
    const esc = (s) => String(s ?? "");
    const toast = () => {};
    const closeModal = () => {};
    const confirmDestructiveAction = async () => false;
    const openModal = () => {};
    const state = { roles: [], permissions: [], resources: [], users: [], clients: [] };
  `;
  const dataUrl = `data:text/javascript;base64,${Buffer.from(stubPrefix + stripped).toString("base64")}`;
  return import(dataUrl);
}

test("parseGroupValueMapping and formatGroupValueMapping round-trip", async () => {
  const { parseGroupValueMapping, formatGroupValueMapping } = await loadPureRbacModule();
  const parsed = parseGroupValueMapping("guid-1=sre-admins\n\nguid-2=billing\ninvalidline\n");
  assert.deepEqual(parsed, { "guid-1": "sre-admins", "guid-2": "billing" });
  assert.equal(formatGroupValueMapping(parsed), "guid-1=sre-admins\nguid-2=billing");
  assert.deepEqual(parseGroupValueMapping(""), {});
});

test("parseRoleMappingRules supports shorthand lines and JSON arrays", async () => {
  const { parseRoleMappingRules, formatRoleMappingRules } = await loadPureRbacModule();
  const rules = parseRoleMappingRules("realm_access.roles=admin->tenant_admin\ngroups=ops->operator");
  assert.deepEqual(rules, [
    { source_claim: "realm_access.roles", match_value: "admin", target_role_name: "tenant_admin" },
    { source_claim: "groups", match_value: "ops", target_role_name: "operator" },
  ]);
  assert.equal(
    formatRoleMappingRules(rules),
    "realm_access.roles=admin->tenant_admin\ngroups=ops->operator",
  );
  const fromJson = parseRoleMappingRules(JSON.stringify(rules));
  assert.deepEqual(fromJson, rules);
  assert.throws(() => parseRoleMappingRules("bad-rule-without-arrow"));
});

test("buildEffectiveAccessQuery encodes optional parameters", async () => {
  const { buildEffectiveAccessQuery } = await loadPureRbacModule();
  assert.equal(buildEffectiveAccessQuery({}), "");
  assert.equal(
    buildEffectiveAccessQuery({
      clientId: "web-app",
      organization: "acme-corp",
      resource: "https://api.example/orders",
      scope: "openid orders:read",
    }),
    "?client_id=web-app&organization=acme-corp&resource=https%3A%2F%2Fapi.example%2Forders&scope=openid+orders%3Aread",
  );
});

test("formatRoleScopeBadge distinguishes client, system, and tenant roles", async () => {
  const { formatRoleScopeBadge } = await loadPureRbacModule();
  assert.deepEqual(formatRoleScopeBadge({ client_id: "spa-1" }), {
    className: "badge-blue",
    label: "client: spa-1",
  });
  assert.deepEqual(formatRoleScopeBadge({ is_system: true }), {
    className: "badge-amber",
    label: "system",
  });
  assert.deepEqual(formatRoleScopeBadge({ name: "editor" }), {
    className: "badge-slate",
    label: "tenant",
  });
});

test("UI wires rbac view, nav, auth-flow conditions, policy toggles, and IdP mapping", () => {
  const nav = fs.readFileSync(path.join(repoRoot, "ui/js/nav.js"), "utf8");
  const html = fs.readFileSync(path.join(repoRoot, "ui/index.html"), "utf8");
  const app = fs.readFileSync(path.join(repoRoot, "ui/app.js"), "utf8");
  const flows = fs.readFileSync(path.join(repoRoot, "ui/js/views/auth-flows.js"), "utf8");
  const policy = fs.readFileSync(path.join(repoRoot, "ui/js/views/policy.js"), "utf8");

  assert.match(nav, /"rbac"/);
  assert.match(html, /data-view="rbac"/);
  assert.match(html, /id="view-rbac"/);
  assert.match(html, /id="iRbacGroupClaim"/);
  assert.match(html, /id="polRolesAccess"/);
  assert.match(html, /id="polPermsId"/);
  assert.match(html, /id="polMaxRoles"/);
  assert.match(html, /id="polMaxPerms"/);
  assert.match(app, /loadRbac/);
  assert.match(app, /openAssignRolesModal/);
  assert.match(flows, /has_role/);
  assert.match(flows, /has_permission/);
  assert.match(policy, /include_permissions_in_id_token/);
  assert.match(policy, /max_roles_per_token/);
  assert.match(policy, /max_permissions_per_token/);
});

test("filterAssignableRoles restricts client assignments to tenant-scoped or own client roles", async () => {
  const { filterAssignableRoles } = await loadPureRbacModule();
  const roles = [
    { id: "r1", name: "admin", client_id: null },
    { id: "r2", name: "worker", client_id: "svc-a" },
    { id: "r3", name: "other", client_id: "svc-b" },
  ];
  assert.deepEqual(
    filterAssignableRoles(roles, "client", "svc-a").map((r) => r.id),
    ["r1", "r2"],
  );
  assert.deepEqual(
    filterAssignableRoles(roles, "user", "u1").map((r) => r.id),
    ["r1", "r2", "r3"],
  );
});

test("selectedRoleIdsForOrg scopes pre-checked roles by organization_id", async () => {
  const { selectedRoleIdsForOrg } = await loadPureRbacModule();
  const assignments = [
    { role: { id: "r-global" }, organization_id: null },
    { role: { id: "r-org1" }, organization_id: "org-1" },
    { role: { id: "r-org2" }, organization_id: "org-2" },
  ];
  assert.deepEqual([...selectedRoleIdsForOrg(assignments, "user", "")], ["r-global"]);
  assert.deepEqual([...selectedRoleIdsForOrg(assignments, "user", "org-1")], ["r-org1"]);
  assert.deepEqual([...selectedRoleIdsForOrg(assignments, "user", "org-3")], []);
  assert.deepEqual(
    [...selectedRoleIdsForOrg([{ id: "r-c1" }], "client", "")],
    ["r-c1"],
  );
});
