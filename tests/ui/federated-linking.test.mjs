import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");

test("IdP modal exposes provisioning_mode and email_linking_policy controls", () => {
  const html = fs.readFileSync(path.join(repoRoot, "ui/index.html"), "utf8");
  assert.match(html, /id="iProvisioningMode"/);
  assert.match(html, /value="transient"/);
  assert.match(html, /value="jit_linked"/);
  assert.match(html, /id="iEmailLinkingPolicy"/);
  assert.match(html, /value="require_confirmation"/);
  assert.match(html, /value="auto_link_verified_email"/);
  assert.match(html, /value="reject_conflict"/);

  const appJs = fs.readFileSync(path.join(repoRoot, "ui/app.js"), "utf8");
  assert.match(appJs, /provisioning_mode:/);
  assert.match(appJs, /email_linking_policy:/);
  assert.match(appJs, /iProvisioningMode/);
  assert.match(appJs, /iEmailLinkingPolicy/);
});

test("User detail view renders Linked Federated Identities panel and unlink action", () => {
  const usersJs = fs.readFileSync(path.join(repoRoot, "ui/js/views/users-groups.js"), "utf8");
  assert.match(usersJs, /loadUserIdentitiesPanel\(user\.id\)/);
  assert.match(usersJs, /udIdentitiesPanel/);
  assert.match(usersJs, /\/users\/\$\{encodeURIComponent\(userId\)\}\/identities/);
  assert.match(usersJs, /data-unlink-identity/);
  assert.match(usersJs, /method:\s*"DELETE"/);
});
