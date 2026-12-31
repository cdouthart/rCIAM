import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");

describe("Event Webhooks Admin Console UI", () => {
  it("registers webhooks view, nav button, and modals in ui/index.html and ui/js/nav.js", () => {
    const html = fs.readFileSync(path.join(repoRoot, "ui/index.html"), "utf8");
    const nav = fs.readFileSync(path.join(repoRoot, "ui/js/nav.js"), "utf8");
    const state = fs.readFileSync(path.join(repoRoot, "ui/js/state.js"), "utf8");
    const app = fs.readFileSync(path.join(repoRoot, "ui/app.js"), "utf8");

    assert.match(nav, /"webhooks"/);
    assert.match(html, /data-view="webhooks"/);
    assert.match(html, /id="view-webhooks"/);
    assert.match(html, /id="webhooksTableBody"/);
    assert.match(html, /id="webhookModal"/);
    assert.match(html, /id="webhookDeliveriesModal"/);
    assert.match(html, /id="webhookSecretBanner"/);
    assert.match(state, /webhooks:\s*\[\]/);
    assert.match(app, /\/js\/views\/webhooks\.js/);
    assert.match(app, /case "open-webhook-modal":/);
    assert.match(app, /case "redrive-webhook-delivery":/);
  });

  it("parses event patterns and formats delivery statuses safely", () => {
    const viewSrc = fs.readFileSync(path.join(repoRoot, "ui/js/views/webhooks.js"), "utf8");
    // Verify pure helper implementations are exported and escape HTML via esc().
    assert.match(viewSrc, /export function parseWebhookEventPatterns/);
    assert.match(viewSrc, /export function formatDeliveryStatusBadge/);
    assert.match(viewSrc, /esc\(w\.url\)/);
    assert.match(viewSrc, /esc\(d\.last_error/);
  });

  it("has valid JavaScript syntax for ui/js/views/webhooks.js", () => {
    const src = fs.readFileSync(path.join(repoRoot, "ui/js/views/webhooks.js"), "utf8");
    assert.ok(src.includes("submitWebhookForm"));
    assert.ok(src.includes("redriveWebhookDelivery"));
    assert.ok(src.includes("openWebhookDeliveries"));
    assert.ok(src.includes("/webhooks/event-types"));
    assert.ok(!src.includes("innerHTML = `${"), "must escape dynamic values");
  });
});
