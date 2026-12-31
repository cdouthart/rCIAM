# 10. Event Webhooks

Navigate to **Customization → Webhooks** (`#/webhooks`) to subscribe external HTTPS endpoints to asynchronous, HMAC-signed tenant audit events with automatic retries, dead-letter tracking, and one-click redrive.

For full REST API schemas, canonical JSON payload envelopes, and HMAC-SHA256 verification examples, see [General-Purpose Event Webhooks](../webhooks.md).

> **Event Webhooks vs. Lifecycle Hooks:** General-purpose **Event Webhooks** deliver *asynchronous* notifications *after* audit events occur (for CRM sync, alerting, SIEM pipelines, or workflow automation) and cannot modify login or token outcomes. Synchronous *inline* request customization lives under **Customization → Lifecycle Hooks & APIs** (see [9. Token Contracts & Lifecycle Hooks](09-token-contracts-and-hooks.md)).

---

## Viewing Subscriptions

The **Event Webhooks** table lists every subscription configured for the active tenant:

- **Name** — Human-readable label for the subscription.
- **Target URL** — Destination HTTPS endpoint.
- **Event Types** — Configured exact or wildcard patterns (badges).
- **Status** — `Enabled` or `Disabled` (disabled subscriptions stop receiving new events without losing history).
- **Delivery Policy** — Configured retry limit and per-request HTTP timeout (for example `5 retries · 10000 ms`).
- **Actions** — **Test**, **Deliveries**, **Edit**, and **Delete**.

Signing secrets are encrypted at rest and are **never** displayed in the subscriptions table or returned by `GET` API calls.

---

## Creating or Editing a Webhook Subscription

Click **+ Add Webhook** (or **Edit** on an existing row) to open the webhook modal:

- **Name** — Optional display name (up to 128 characters, no control characters).
- **Target URL** — Required destination URL. Production deployments require public `https://` URLs; private, link-local, loopback, metadata (`169.254.169.254`), and `.internal`/`.local` targets are rejected by SSRF policy, and HTTP redirects are never followed. Loopback `http://` is permitted only when `RCIAM_SECURITY__ALLOW_LOCALHOST_OUTBOUND_HTTP=true` is enabled for local development or testing.
- **Event Type Patterns** — Comma- or newline-separated list of patterns (1–100 entries). Click any quick-add preset chip (such as `+ *`, `+ User.*`, `+ Login.*`, `+ Client.*`, `+ Group.*`, or `+ Webhook.*`) to append it:
  - `*` — All audit events in the tenant.
  - `<Prefix>.*` — Prefix wildcard (for example `User.*` matches `User.Created` and `User.Deleted`, but not `UserStore.Created`).
  - Exact event name — For example `Account.Locked` or `Client.SecretRotated`.
- **Max Retries (`0`–`20`, default `5`)** — Number of retry attempts after the initial failed delivery. Setting `0` performs a single attempt and moves straight to `dead_letter` on failure.
- **Timeout ms (`1000`–`30000`, default `10000`)** — Per-request HTTP timeout in milliseconds.
- **Custom Signing Secret (optional)** — Supply a 16–256 character secret if your receiver already expects a specific value. Leave blank when creating to auto-generate a `whsec_...` secret, or leave blank when editing to preserve the existing encrypted secret.
- **Enabled** — Uncheck to pause deliveries without deleting the subscription.
- **Rotate signing secret** *(Edit mode only)* — Check to generate and store a new `whsec_...` signing secret immediately on save.

---

## One-Time Signing Secret Reveal

Immediately after **creating** a webhook or **rotating/replacing** its signing secret, a banner appears at the top of the **Event Webhooks** view displaying the plaintext secret **once**:

- Click **Copy** to copy the secret to your clipboard.
- Click **Dismiss** to clear the secret from the page state once saved in your receiver's secret store.

Every outbound delivery signs `"{X-rCIAM-Timestamp}.{raw_body}"` using HMAC-SHA256 and includes these headers:

| Header | Purpose |
| :--- | :--- |
| `X-rCIAM-Event` | Dotted event name (e.g., `User.Created`, `Webhook.Test`). |
| `X-rCIAM-Delivery-Id` | Stable delivery UUID preserved across all retries and redrives for idempotent receivers. |
| `X-rCIAM-Timestamp` | RFC 3339 timestamp bound into the signature to deter replay attacks. |
| `X-rCIAM-Signature-256` | `sha256=<hex>` HMAC-SHA256 digest verified against the raw request body bytes. |

See [Verifying Signatures](../webhooks.md#verifying-signatures) for a reference verification snippet.

---

## Testing a Webhook

Click **Test** on any subscription row to send a synchronous synthetic `Webhook.Test` event to the configured URL:

- The result is shown immediately in a toast notification (`Test delivered (HTTP 200)` or `Test failed: ...`).
- The attempt is recorded in the subscription's **Deliveries** log (with `max_retries = 0`).
- Remote HTTP error response bodies are **never** stored or displayed to prevent leaking sensitive upstream diagnostics.

---

## Inspecting Deliveries & Dead-Letter Redrive

Click **Deliveries** on any subscription row to open the delivery history modal:

- Use the **Status** dropdown (`All`, `pending`, `delivered`, `retrying`, `dead_letter`) and **Refresh** button to filter results.
- Each row shows **Delivery ID**, **Event Type**, **Status** badge, **Attempts** (`completed / max attempts`), **HTTP** status code, **Last Error** (redacted of remote response bodies), and **Updated** timestamp.

### Retry & Dead-Letter Lifecycle
- Any HTTP `2xx` response marks the delivery `delivered`.
- Failed attempts retry with bounded exponential backoff (`5 * 2^(attempt - 1)` seconds, capped at 1 hour) while `attempt <= max_retries`.
- Once retries are exhausted (or when a subscription is deleted/disabled before processing), the delivery enters `dead_letter`.
- On any `dead_letter` row, click **Redrive** to re-enqueue the delivery immediately while keeping its original `X-rCIAM-Delivery-Id` so downstream receivers can deduplicate cleanly. Redriving a non-`dead_letter` delivery is rejected with HTTP `409 Conflict`.

---

## Deleting a Webhook

Click **Delete** on a subscription row and confirm in the modal dialog. Deleting a webhook permanently removes the subscription and cascades deletion of its delivery history.

---

## CLI, MCP & Observability Parity

- **CLI (`rciam webhook`):** Manage subscriptions, send tests, inspect deliveries, and redrive dead-letter items from the terminal (`event-types`, `list`, `get`, `create`, `update`, `delete --yes`, `test`, `deliveries`, `redrive`) — see [CLI Guide → Event Webhooks](../cli.md#event-webhooks-rciam-webhook).
- **MCP (`rciam-mcp`):** Four read-only tools are always enabled (`list_webhooks`, `get_webhook`, `list_webhook_deliveries`, `list_webhook_event_types`). Mutating routes (create/update/delete/test/redrive) are excluded by safety policy to prevent plaintext signing secret exposure and outbound event redirection — see [MCP Guide](../mcp.md).
- **Observability:** Delivery lifecycle counts are exposed on the internal `/metrics` endpoint as `rciam_webhook_deliveries_total{outcome="enqueued|delivered|retrying|dead_letter"}` — see [Observability Guide](../observability.md).
