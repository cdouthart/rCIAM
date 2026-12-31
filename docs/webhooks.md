# General-Purpose Event Webhooks

rCIAM provides tenant-scoped, HMAC-signed outbound event webhooks backed by PostgreSQL (`migrations/0015_event_webhooks.sql`), Valkey Streams (with automatic fallback to direct PostgreSQL `background_jobs` enqueueing), and the existing SSRF-hardened outbound HTTP client.

---

## Architecture & Delivery Pipeline

```text
Application Service ──▶ AsyncAuditPublisher ──▶ PgChainedAuditTee
                                                   │
                       ┌───────────────────────────┴───────────────────────────┐
                       ▼ (Valkey Streams mode)                                 ▼ (In-memory fallback)
             rciam:audit:events                                       WebhookDirectEnqueueTee
         (consumer group: rciam-webhooks)                                      │
                       │                                                       │
                       └───────────────────────────┬───────────────────────────┘
                                                   ▼
                                   webhook_deliveries (UNIQUE sub, event)
                                                   +
                                   background_jobs (job_type: deliver_webhook)
                                                   │
                                                   ▼ (FOR UPDATE SKIP LOCKED)
                                     spawn_webhook_delivery_worker
                                                   │
                                                   ▼ (SsrfHttpClient, HMAC-SHA256)
                                           Remote HTTPS Endpoint
```

- **At-least-once fan-out with idempotent dedup:** `webhook_deliveries` enforces `UNIQUE (subscription_id, event_id)` so Valkey Streams `XAUTOCLAIM` replays never create duplicate deliveries.
- **No infinite loops:** Individual asynchronous delivery attempts never emit audit events; only admin CRUD, `/test`, and `/redrive` operations are audited (`Webhook.Created`, `Webhook.Updated`, `Webhook.Deleted`, `Webhook.Tested`, `Webhook.DeliveryRedriven`).
- **Dedicated Valkey connection:** The `rciam-webhooks` consumer group uses its own `ValkeyStreamsTransport` connection and is pre-created before `axum::serve` starts accepting requests.
- **Limits & defaults:** Up to 50 subscriptions per tenant, 100 event patterns per subscription, `max_retries` `0..=20` (default `5`), and `timeout_ms` `1000..=30000` (default `10000`).

---

## REST API Endpoints

All endpoints require `Authorization: Bearer <token>` with `rciam:admin` (tenant-scoped) or `rciam:admin:global`.

| Method | Path | Status | Description |
| --- | --- | --- | --- |
| `GET` | `/t/{tenant_slug}/admin/webhooks/event-types` | `200` | List canonical `AuditEventType` names and wildcard prefixes (`User.*`, `Login.*`, etc.) |
| `GET` | `/t/{tenant_slug}/admin/webhooks` | `200` | List subscriptions (`signing_secret` is never returned; `has_signing_secret: true`) |
| `POST` | `/t/{tenant_slug}/admin/webhooks` | `201` | Create subscription; returns `signing_secret` exactly once |
| `GET` | `/t/{tenant_slug}/admin/webhooks/{webhook_id}` | `200` | Get subscription metadata (no secret) |
| `PUT` | `/t/{tenant_slug}/admin/webhooks/{webhook_id}` | `200` | Update subscription; returns `signing_secret` only when replaced or `rotate_signing_secret: true` |
| `DELETE` | `/t/{tenant_slug}/admin/webhooks/{webhook_id}` | `204` | Delete subscription and cascade-delete deliveries |
| `POST` | `/t/{tenant_slug}/admin/webhooks/{webhook_id}/test` | `200` | Execute synchronous `Webhook.Test` delivery and record result |
| `GET` | `/t/{tenant_slug}/admin/webhooks/{webhook_id}/deliveries` | `200` | Paginated delivery log (`status`, `event_type`, `limit` 1–200, `offset`) |
| `POST` | `/t/{tenant_slug}/admin/webhooks/{webhook_id}/deliveries/{delivery_id}/redrive` | `202` | Re-enqueue a `dead_letter` delivery preserving its `X-rCIAM-Delivery-Id` (`409` otherwise) |

### Event Type Patterns

Each entry in `event_types` may be:
- `"*"` — matches all audit events in the tenant
- `"<Prefix>.*"` — wildcard prefix match (for example `"User.*"` matches `"User.Created"`, `"User.Updated"`, etc., but not `"UserStore.Created"`)
- Exact dotted name — for example `"Login.Success"`, `"Account.Locked"`, `"Client.SecretRotated"`

---

## Headers & Canonical Payload Envelope

Outbound requests are `HTTP POST` with `Content-Type: application/json`:

| Header | Description |
| --- | --- |
| `User-Agent` | `rCIAM-Webhook/1.0` |
| `X-rCIAM-Event` | Dotted event name (e.g. `User.Created` or `Webhook.Test`) |
| `X-rCIAM-Delivery-Id` | Stable UUID (`webhook_deliveries.id`) across all retries and redrives for idempotent receivers |
| `X-rCIAM-Timestamp` | RFC 3339 timestamp bound into the HMAC signature |
| `X-rCIAM-Signature-256` | `sha256=<hex>` HMAC-SHA256 over `"{X-rCIAM-Timestamp}.{raw_body}"` |

Example payload:

```json
{
  "delivery_id": "01950f4b-...",
  "event_id": "01950f4a-...",
  "event_type": "User.Created",
  "category": "identity",
  "outcome": "success",
  "timestamp": "2026-12-31T14:00:00Z",
  "tenant": {
    "tenant_id": "01950f00-...",
    "tenant_slug": "acme"
  },
  "actor": {
    "actor_type": "admin",
    "actor_id": "admin-1"
  },
  "correlation": {
    "request_id": "req-123",
    "trace_id": null,
    "flow_id": null,
    "session_id": null,
    "client_id": null
  },
  "data": {
    "type": "user_created",
    "data": {
      "user_id": "01950f49-...",
      "source": "admin",
      "email_verified": true
    }
  }
}
```

---

## Verifying Signatures

Always verify signatures over the **raw request body bytes** and reject stale timestamps (e.g. > 5 minutes skew) to prevent replay attacks:

```js
import crypto from "node:crypto";

export function verifyRciamWebhook({ secret, timestamp, rawBody, signatureHeader }) {
  const expected =
    "sha256=" +
    crypto
      .createHmac("sha256", secret)
      .update(`${timestamp}.`)
      .update(rawBody)
      .digest("hex");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signatureHeader || "", "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

---

## Retries, Dead-Letter & Redrive

- Any HTTP `2xx` response marks the delivery `delivered` and completes its `background_jobs` row.
- Non-`2xx` responses, timeouts, or SSRF/network errors increment `attempt_count`:
  - While `attempt_count <= max_retries`, the delivery moves to `retrying` with bounded exponential backoff: `5 * 2^(attempt_count - 1)` seconds, capped at `3600` seconds (1 hour).
  - Setting `max_retries: 0` performs exactly 1 initial attempt and moves straight to `dead_letter` on failure.
  - Once retries are exhausted, the delivery enters `dead_letter` and the job is marked `failed`.
- Remote HTTP response bodies are **never** stored in `last_error` or exposed through API responses.
- Operators can redrive a `dead_letter` delivery via `POST .../deliveries/{delivery_id}/redrive`, the Admin Console (**Customization → Webhooks → Deliveries**), or `rciam webhook redrive <webhook_id> <delivery_id>`. Redrive clears `last_http_status` and `last_error`, resets `attempt_count` to `0`, and preserves the original `X-rCIAM-Delivery-Id`.
- Background GC automatically reaps stale `running` `deliver_webhook` jobs older than 2 minutes back to `pending`, prunes terminal (`delivered`/`dead_letter`) deliveries after 30 days, and prunes terminal (`done`/`failed`) `background_jobs` rows after 7 days.

---

## Security & Downstream Parity

- **Encryption at rest:** `signing_secret_enc` is encrypted with `SecretCipher` (AES-256-GCM) bound to AAD `webhook_subscriptions.signing_secret_enc`.
- **SSRF protection:** Both subscription validation and outbound delivery use `SsrfHttpClient` (`https://` only, private/link-local/loopback/metadata IPs blocked, redirects rejected). Loopback HTTP is allowed only when `RCIAM_SECURITY__ALLOW_LOCALHOST_OUTBOUND_HTTP=true`.
- **Observability:** Delivery lifecycle events bridge into the Prometheus counter `rciam_webhook_deliveries_total{outcome="enqueued|delivered|retrying|dead_letter"}` (see [observability.md](observability.md)).
- **Admin Console:** **Customization → Webhooks** provides CRUD, one-time secret reveal, wildcard presets, synchronous testing, delivery inspection, and redrive.
- **CLI:** Full management via `rciam webhook` (see [cli.md](cli.md)).
- **MCP:** Read-only inspection tools (`list_webhooks`, `get_webhook`, `list_webhook_deliveries`, `list_webhook_event_types`) are always enabled; mutating routes are excluded by safety policy (see [mcp.md](mcp.md)).
