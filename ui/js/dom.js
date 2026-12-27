import { ALL_GRANTS, SECRET_ROTATION_POLICY_LABELS, state } from "/js/state.js";

let toastTimer = null;

export function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

export function toast(msg, isError = false) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle("toast-error", Boolean(isError));
  el.classList.add("show");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), isError ? 6000 : 3200);
}

export async function withButtonLoading(btn, fn, loadingText = null) {
  if (!btn) {
    return fn();
  }
  if (btn.disabled || btn.getAttribute?.("aria-busy") === "true") {
    return undefined;
  }
  const prevDisabled = Boolean(btn.disabled);
  const prevText = btn.textContent;
  btn.disabled = true;
  if (typeof btn.setAttribute === "function") {
    btn.setAttribute("aria-busy", "true");
  }
  if (loadingText !== null) {
    btn.textContent = loadingText;
  }
  try {
    return await fn();
  } finally {
    btn.disabled = prevDisabled;
    if (typeof btn.removeAttribute === "function") {
      btn.removeAttribute("aria-busy");
    }
    if (loadingText !== null) {
      btn.textContent = prevText;
    }
  }
}

export function formatSecretRotationPolicy(policy) {
  return SECRET_ROTATION_POLICY_LABELS[policy] || policy || "Manual only";
}

export function supportsClientSecretRotation(client) {
  return (
    client?.kind === "confidential" &&
    (client.auth_method === "client_secret_basic" || client.auth_method === "client_secret_post")
  );
}

export function formatIsoTimestampText(iso, fallback = "—") {
  if (!iso) return fallback;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

export function updateInheritPolicyOptionLabel(selectId) {
  const select = document.getElementById(selectId);
  if (!select) return;
  const inheritOption = select.querySelector('option[value=""]');
  if (!inheritOption) return;
  const tenantPolicy = state.settings?.client_secret_rotation?.policy || "manual";
  inheritOption.textContent = `Inherit tenant default (${formatSecretRotationPolicy(tenantPolicy)})`;
}

export function renderGrantCheckboxes(containerId, selected) {
  const container = document.getElementById(containerId);
  if (!container) return;
  const set = new Set(selected || []);
  container.innerHTML = ALL_GRANTS.map((g) => `
    <label class="checkbox-item">
      <input type="checkbox" value="${esc(g)}" ${set.has(g) ? "checked" : ""} /> <span>${esc(g.replace("urn:ietf:params:oauth:grant-type:", ""))}</span>
    </label>
  `).join("");
}

export function getCheckedGrants(containerId) {
  return Array.from(document.querySelectorAll(`#${containerId} input:checked`)).map((i) => i.value);
}

export function formatTags(tags) {
  return Object.entries(tags || {})
    .flatMap(([k, vals]) => (vals || []).map((v) => `${k}=${v}`))
    .join(", ");
}

export function parseTags(raw) {
  const map = {};
  raw.split(",").map((s) => s.trim()).filter(Boolean).forEach((pair) => {
    const idx = pair.indexOf("=");
    if (idx <= 0) return;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (!k || !v) return;
    if (!map[k]) map[k] = [];
    if (!map[k].includes(v)) map[k].push(v);
  });
  return map;
}

export function renderTagBadges(tags) {
  const entries = Object.entries(tags || {});
  if (!entries.length) return "-";
  return entries
    .map(([k, vals]) => `<span class="badge badge-blue" style="margin-right:0.25rem;">${esc(k)}=${esc((vals || []).join(","))}</span>`)
    .join("");
}

export function showTenantAttributesError(fieldId, errorId, message) {
  const field = document.getElementById(fieldId);
  const error = document.getElementById(errorId);
  if (field) {
    field.setAttribute("aria-invalid", "true");
    field.focus?.();
  }
  if (error) {
    error.textContent = message;
    error.style.display = "block";
  }
}

export function clearTenantAttributesError(fieldId, errorId) {
  const field = document.getElementById(fieldId);
  const error = document.getElementById(errorId);
  field?.removeAttribute("aria-invalid");
  if (error) {
    error.textContent = "";
    error.style.display = "none";
  }
}
