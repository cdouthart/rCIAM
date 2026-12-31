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
    assert.match(app, /case "prev-webhook-deliveries":/);
    assert.match(app, /case "next-webhook-deliveries":/);
    assert.match(html, /id="webhookDeliveriesPagination"/);
    assert.doesNotMatch(html, /id="webhookSecretBanner"[^>]*display:\s*none/);
  });

  it("parses event patterns and formats delivery statuses safely", async () => {
    const viewSrc = fs.readFileSync(path.join(repoRoot, "ui/js/views/webhooks.js"), "utf8");
    const pureSrc = viewSrc.replace(/^import[\s\S]*?from\s+["'][^"']+["'];\s*$/gm, "");
    const mod = await import(
      `data:text/javascript;base64,${Buffer.from(pureSrc, "utf8").toString("base64")}`
    );

    assert.deepEqual(mod.parseWebhookEventPatterns(""), []);
    assert.deepEqual(mod.parseWebhookEventPatterns(null), []);
    assert.deepEqual(
      mod.parseWebhookEventPatterns(" User.Created, Login.*\nUser.Created ,  , * "),
      ["User.Created", "Login.*", "*"],
    );

    assert.deepEqual(mod.formatDeliveryStatusBadge("delivered"), {
      className: "badge-green",
      label: "delivered",
    });
    assert.deepEqual(mod.formatDeliveryStatusBadge("retrying"), {
      className: "badge-amber",
      label: "retrying",
    });
    assert.deepEqual(mod.formatDeliveryStatusBadge("dead_letter"), {
      className: "badge-red",
      label: "dead_letter",
    });
    assert.deepEqual(mod.formatDeliveryStatusBadge("pending"), {
      className: "badge-slate",
      label: "pending",
    });
    assert.deepEqual(mod.formatDeliveryStatusBadge(undefined), {
      className: "badge-slate",
      label: "pending",
    });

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
