import { api } from "/js/api.js";
import { esc, formatIsoTimestampText, toast } from "/js/dom.js";
import { closeModal, confirmDestructiveAction, openModal } from "/js/modal.js";
import { state } from "/js/state.js";

/**
 * Splits a comma- or newline-delimited list of webhook event patterns into
 * unique trimmed entries.
 */
export function parseWebhookEventPatterns(raw) {
  if (!raw || typeof raw !== "string") return [];
  const seen = new Set();
  const out = [];
  for (const part of raw.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

/**
 * Maps a webhook delivery lifecycle status to badge CSS class and label.
 */
export function formatDeliveryStatusBadge(status) {
  switch (status) {
    case "delivered":
      return { className: "badge-green", label: "delivered" };
    case "retrying":
      return { className: "badge-amber", label: "retrying" };
    case "dead_letter":
      return { className: "badge-red", label: "dead_letter" };
    default:
      return { className: "badge-slate", label: status || "pending" };
  }
}

const DELIVERIES_PAGE_SIZE = 50;
let webhooksLoadSeq = 0;
let deliveriesLoadSeq = 0;

function showWebhookSecretBanner(secret, contextLabel) {
  state.lastWebhookSigningSecret = secret;
  const banner = document.getElementById("webhookSecretBanner");
  const valueEl = document.getElementById("webhookSecretValue");
  const labelEl = document.getElementById("webhookSecretLabel");
  if (labelEl) {
    labelEl.textContent = contextLabel || "Signing secret (shown once — store it securely):";
  }
  if (valueEl) {
    valueEl.textContent = secret;
  }
  if (banner) {
    banner.classList.remove("hidden");
  }
}

export function dismissWebhookSecretBanner() {
  state.lastWebhookSigningSecret = null;
  const banner = document.getElementById("webhookSecretBanner");
  const valueEl = document.getElementById("webhookSecretValue");
  if (valueEl) valueEl.textContent = "";
  if (banner) {
    banner.classList.add("hidden");
  }
}

export function copyWebhookSecret() {
  const secret = state.lastWebhookSigningSecret || "";
  if (!secret) return;
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(secret).then(
      () => toast("Signing secret copied to clipboard."),
      () => toast("Unable to copy signing secret.", true),
    );
  } else {
    toast("Copy not available in this browser.", true);
  }
}

function renderEventTypePresets() {
  const container = document.getElementById("whEventPresets");
  if (!container) return;
  const presets = ["*", ...(state.webhookWildcardPrefixes || [])];
  if (!presets.length) {
    container.innerHTML = "";
    return;
  }
  container.innerHTML = presets
    .map(
      (p) =>
        `<button type="button" class="btn btn-secondary btn-sm" data-action="add-webhook-event-pattern" data-pattern="${esc(p)}">+ ${esc(p)}</button>`,
    )
    .join(" ");
}

export function addWebhookEventPattern(pattern) {
  const input = document.getElementById("whEventTypes");
  if (!input || !pattern) return;
  const current = parseWebhookEventPatterns(input.value);
  if (!current.includes(pattern)) {
    current.push(pattern);
    input.value = current.join(", ");
  }
}

export async function loadWebhooks() {
  const tbody = document.getElementById("webhooksTableBody");
  if (!tbody) return;
  const seq = ++webhooksLoadSeq;
  tbody.innerHTML = '<tr><td colspan="6" class="text-muted">Loading webhooks...</td></tr>';
  try {
    const [subs, catalog] = await Promise.all([
      api("/webhooks"),
      state.webhookEventTypes?.length
        ? Promise.resolve({
            event_types: state.webhookEventTypes,
            wildcard_prefixes: state.webhookWildcardPrefixes,
          })
        : api("/webhooks/event-types"),
    ]);
    if (seq !== webhooksLoadSeq) return;
    state.webhooks = Array.isArray(subs) ? subs : [];
    state.webhookEventTypes = Array.isArray(catalog?.event_types) ? catalog.event_types : [];
    state.webhookWildcardPrefixes = Array.isArray(catalog?.wildcard_prefixes)
      ? catalog.wildcard_prefixes
      : [];
    renderWebhooksTable(state.webhooks);
    renderEventTypePresets();
  } catch (err) {
    if (seq !== webhooksLoadSeq) return;
    tbody.innerHTML = `<tr><td colspan="6" class="text-danger">Failed to load webhooks: ${esc(err.message || String(err))}</td></tr>`;
  }
}

export function renderWebhooksTable(webhooks) {
  const tbody = document.getElementById("webhooksTableBody");
  if (!tbody) return;
  if (!webhooks.length) {
    tbody.innerHTML =
      '<tr><td colspan="6" class="text-muted">No event webhooks configured for this tenant.</td></tr>';
    return;
  }
  tbody.innerHTML = webhooks
    .map((w) => {
      const patterns = (w.event_types || [])
        .map((p) => `<span class="badge badge-blue">${esc(p)}</span>`)
        .join(" ");
      return `
      <tr>
        <td><strong>${esc(w.name || "Unnamed")}</strong></td>
        <td><code>${esc(w.url)}</code></td>
        <td>${patterns}</td>
        <td><span class="badge ${w.enabled ? "badge-green" : "badge-gray"}">${w.enabled ? "Enabled" : "Disabled"}</span></td>
        <td class="text-xs text-muted">${esc(String(w.max_retries ?? 5))} retries · ${esc(String(w.timeout_ms ?? 10000))} ms</td>
        <td class="actions-cell">
          <button type="button" class="btn btn-sm btn-secondary" data-action="test-webhook" data-id="${esc(w.id)}">Test</button>
          <button type="button" class="btn btn-sm btn-secondary" data-action="open-webhook-deliveries" data-id="${esc(w.id)}">Deliveries</button>
          <button type="button" class="btn btn-sm btn-secondary" data-action="edit-webhook" data-id="${esc(w.id)}">Edit</button>
          <button type="button" class="btn btn-sm btn-danger" data-action="delete-webhook" data-id="${esc(w.id)}">Delete</button>
        </td>
      </tr>`;
    })
    .join("");
}

export function openWebhookModal() {
  state.editingWebhookId = null;
  document.getElementById("webhookModalTitle").textContent = "Add Event Webhook";
  document.getElementById("whSubmitBtn").textContent = "Create Webhook";
  document.getElementById("whName").value = "";
  document.getElementById("whUrl").value = "";
  document.getElementById("whEventTypes").value = "User.*";
  document.getElementById("whEnabled").checked = true;
  document.getElementById("whMaxRetries").value = "5";
  document.getElementById("whTimeoutMs").value = "10000";
  document.getElementById("whSigningSecret").value = "";
  document.getElementById("whRotateSecret").checked = false;
  const rotateGroup = document.getElementById("whRotateSecretGroup");
  if (rotateGroup) rotateGroup.style.display = "none";
  renderEventTypePresets();
  openModal("webhookModal");
}

export function editWebhookById(id) {
  const hook = (state.webhooks || []).find((w) => w.id === id);
  if (!hook) return;
  state.editingWebhookId = hook.id;
  document.getElementById("webhookModalTitle").textContent = `Edit Webhook: ${hook.name || hook.id}`;
  document.getElementById("whSubmitBtn").textContent = "Save Webhook";
  document.getElementById("whName").value = hook.name || "";
  document.getElementById("whUrl").value = hook.url || "";
  document.getElementById("whEventTypes").value = (hook.event_types || []).join(", ");
  document.getElementById("whEnabled").checked = Boolean(hook.enabled);
  document.getElementById("whMaxRetries").value = String(hook.max_retries ?? 5);
  document.getElementById("whTimeoutMs").value = String(hook.timeout_ms ?? 10000);
  document.getElementById("whSigningSecret").value = "";
  document.getElementById("whRotateSecret").checked = false;
  const rotateGroup = document.getElementById("whRotateSecretGroup");
  if (rotateGroup) rotateGroup.style.display = "";
  renderEventTypePresets();
  openModal("webhookModal");
}

export async function submitWebhookForm() {
  const name = document.getElementById("whName").value.trim();
  const url = document.getElementById("whUrl").value.trim();
  const eventTypes = parseWebhookEventPatterns(document.getElementById("whEventTypes").value);
  const enabled = Boolean(document.getElementById("whEnabled").checked);
  const maxRetries = Number.parseInt(document.getElementById("whMaxRetries").value, 10);
  const timeoutMs = Number.parseInt(document.getElementById("whTimeoutMs").value, 10);
  const signingSecret = document.getElementById("whSigningSecret").value.trim();
  const rotateSecret = Boolean(document.getElementById("whRotateSecret").checked);

  if (!url) {
    toast("Target URL is required.", true);
    return;
  }
  if (!eventTypes.length) {
    toast("At least one event type pattern is required.", true);
    return;
  }
  if (state.editingWebhookId && signingSecret && rotateSecret) {
    toast("Choose either a custom signing secret or Rotate signing secret, not both.", true);
    return;
  }

  try {
    if (state.editingWebhookId) {
      const payload = {
        name,
        url,
        event_types: eventTypes,
        enabled,
        max_retries: Number.isNaN(maxRetries) ? 5 : maxRetries,
        timeout_ms: Number.isNaN(timeoutMs) ? 10000 : timeoutMs,
        rotate_signing_secret: rotateSecret,
      };
      if (signingSecret) {
        payload.signing_secret = signingSecret;
      }
      const updated = await api(`/webhooks/${encodeURIComponent(state.editingWebhookId)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      closeModal("webhookModal");
      if (updated?.signing_secret) {
        showWebhookSecretBanner(
          updated.signing_secret,
          `New signing secret for "${updated.name || updated.id}" (shown once):`,
        );
      }
      toast("Webhook updated.");
    } else {
      const payload = {
        name,
        url,
        event_types: eventTypes,
        enabled,
        max_retries: Number.isNaN(maxRetries) ? 5 : maxRetries,
        timeout_ms: Number.isNaN(timeoutMs) ? 10000 : timeoutMs,
      };
      if (signingSecret) {
        payload.signing_secret = signingSecret;
      }
      const created = await api("/webhooks", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      closeModal("webhookModal");
      if (created?.signing_secret) {
        showWebhookSecretBanner(
          created.signing_secret,
          `Signing secret for "${created.name || created.id}" (shown once):`,
        );
      }
      toast("Webhook created.");
    }
    await loadWebhooks();
  } catch (err) {
    toast(err?.message || "Failed to save webhook.", true);
  }
}

export function deleteWebhookById(id) {
  const hook = (state.webhooks || []).find((w) => w.id === id);
  const label = hook?.name || id;
  confirmDestructiveAction({
    title: "Delete Event Webhook",
    message: `Delete webhook "${label}" and its delivery history? This cannot be undone.`,
    confirmLabel: "Delete Webhook",
    onConfirm: async () => {
      await api(`/webhooks/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Webhook deleted.");
      await loadWebhooks();
    },
  });
}

export async function testWebhookById(id) {
  try {
    const res = await api(`/webhooks/${encodeURIComponent(id)}/test`, {
      method: "POST",
    });
    const ok = res?.status === "delivered";
    toast(
      ok
        ? `Test delivered (HTTP ${res.last_http_status ?? 200}).`
        : `Test failed: ${res?.last_error || res?.status || "unknown error"}`,
      !ok,
    );
    if (state.deliveriesWebhookId === id) {
      await loadWebhookDeliveries(id);
    }
  } catch (err) {
    toast(err?.message || "Failed to test webhook.", true);
  }
}

export async function openWebhookDeliveries(id) {
  state.deliveriesWebhookId = id;
  state.deliveriesOffset = 0;
  state.deliveriesTotal = 0;
  const hook = (state.webhooks || []).find((w) => w.id === id);
  const titleEl = document.getElementById("webhookDeliveriesModalTitle");
  if (titleEl) {
    titleEl.textContent = `Deliveries — ${hook?.name || id}`;
  }
  const filterEl = document.getElementById("webhookDeliveriesStatusFilter");
  if (filterEl) filterEl.value = "";
  openModal("webhookDeliveriesModal");
  await loadWebhookDeliveries(id, 0);
}

export function paginateWebhookDeliveries(direction) {
  const nextOffset = Math.max(0, (state.deliveriesOffset || 0) + direction * DELIVERIES_PAGE_SIZE);
  if (direction > 0 && nextOffset >= (state.deliveriesTotal || 0)) return;
  loadWebhookDeliveries(state.deliveriesWebhookId, nextOffset);
}

function updateDeliveriesPaginationControls(offset, total, rowCount) {
  const prevBtn = document.getElementById("webhookDeliveriesPrevBtn");
  const nextBtn = document.getElementById("webhookDeliveriesNextBtn");
  const infoEl = document.getElementById("webhookDeliveriesPageInfo");
  if (prevBtn) prevBtn.disabled = offset <= 0;
  if (nextBtn) nextBtn.disabled = offset + DELIVERIES_PAGE_SIZE >= total;
  if (infoEl) {
    infoEl.textContent =
      total > 0 && rowCount > 0
        ? `Showing ${offset + 1}–${Math.min(offset + rowCount, total)} of ${total}`
        : `0 deliveries`;
  }
}

export async function loadWebhookDeliveries(
  id = state.deliveriesWebhookId,
  offset = state.deliveriesOffset || 0,
) {
  if (!id) return;
  const tbody = document.getElementById("webhookDeliveriesTableBody");
  if (!tbody) return;
  const seq = ++deliveriesLoadSeq;
  const safeOffset = Math.max(0, offset);
  state.deliveriesOffset = safeOffset;
  tbody.innerHTML = '<tr><td colspan="8" class="text-muted">Loading deliveries...</td></tr>';
  const statusFilter = document.getElementById("webhookDeliveriesStatusFilter")?.value || "";
  const params = new URLSearchParams({
    limit: String(DELIVERIES_PAGE_SIZE),
    offset: String(safeOffset),
  });
  if (statusFilter) params.set("status", statusFilter);
  try {
    const page = await api(`/webhooks/${encodeURIComponent(id)}/deliveries?${params.toString()}`);
    if (seq !== deliveriesLoadSeq) return;
    const rows = Array.isArray(page?.deliveries) ? page.deliveries : [];
    const total = Number.isFinite(page?.total) ? page.total : rows.length;
    state.deliveriesTotal = total;
    updateDeliveriesPaginationControls(safeOffset, total, rows.length);
    if (!rows.length) {
      tbody.innerHTML =
        '<tr><td colspan="8" class="text-muted">No webhook deliveries match the current filter.</td></tr>';
      return;
    }
    tbody.innerHTML = rows
      .map((d) => {
        const badge = formatDeliveryStatusBadge(d.status);
        const redriveBtn =
          d.status === "dead_letter"
            ? `<button type="button" class="btn btn-sm btn-secondary" data-action="redrive-webhook-delivery" data-webhook-id="${esc(d.subscription_id)}" data-delivery-id="${esc(d.id)}">Redrive</button>`
            : "";
        return `
        <tr>
          <td><code class="text-xs">${esc(d.id)}</code></td>
          <td><code>${esc(d.event_type)}</code></td>
          <td><span class="badge ${badge.className}">${esc(badge.label)}</span></td>
          <td>${esc(String(d.attempt_count ?? 0))} / ${esc(String((d.max_retries ?? 0) + 1))}</td>
          <td>${d.last_http_status != null ? esc(String(d.last_http_status)) : "—"}</td>
          <td class="text-xs text-muted">${esc(d.last_error || "—")}</td>
          <td class="text-xs text-muted">${esc(formatIsoTimestampText(d.updated_at))}</td>
          <td class="actions-cell">${redriveBtn}</td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    if (seq !== deliveriesLoadSeq) return;
    updateDeliveriesPaginationControls(0, 0, 0);
    tbody.innerHTML = `<tr><td colspan="8" class="text-danger">Failed to load deliveries: ${esc(err.message || String(err))}</td></tr>`;
  }
}

export async function redriveWebhookDelivery(webhookId, deliveryId) {
  try {
    await api(
      `/webhooks/${encodeURIComponent(webhookId)}/deliveries/${encodeURIComponent(deliveryId)}/redrive`,
      { method: "POST" },
    );
    toast("Delivery queued for redrive.");
    await loadWebhookDeliveries(webhookId);
  } catch (err) {
    toast(err?.message || "Failed to redrive delivery.", true);
  }
}
