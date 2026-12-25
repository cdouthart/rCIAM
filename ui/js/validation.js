import { toast } from "/js/dom.js";

function getDurationApi() {
  const impl = globalThis.rciamDuration || globalThis;
  return {
    formatDurationSecs: impl.formatDurationSecs || ((v) => `${v}s`),
    formatDurationMs: impl.formatDurationMs || ((v) => `${v}ms`),
    parseDurationSecs: impl.parseDurationSecs || ((raw, opts = {}) => {
      const s = String(raw ?? "").trim();
      if (!s) {
        if (opts.defaultValue !== undefined && opts.defaultValue !== null) return { ok: true, value: opts.defaultValue };
        return opts.allowEmpty ? { ok: true, value: null } : { ok: false, error: "Duration is required." };
      }
      const n = Number(s);
      return Number.isFinite(n) ? { ok: true, value: Math.round(n) } : { ok: false, error: `Invalid duration: ${s}` };
    }),
    parseDurationMs: impl.parseDurationMs || ((raw, opts = {}) => {
      const s = String(raw ?? "").trim();
      if (!s) {
        if (opts.defaultValue !== undefined && opts.defaultValue !== null) return { ok: true, value: opts.defaultValue };
        return opts.allowEmpty ? { ok: true, value: null } : { ok: false, error: "Duration is required." };
      }
      const n = Number(s);
      return Number.isFinite(n) ? { ok: true, value: Math.round(n) } : { ok: false, error: `Invalid duration: ${s}` };
    }),
  };
}

export function formatDurationSecs(value, options) {
  return getDurationApi().formatDurationSecs(value, options);
}

export function formatDurationMs(value, options) {
  return getDurationApi().formatDurationMs(value, options);
}

export function parseDurationSecs(raw, options) {
  return getDurationApi().parseDurationSecs(raw, options);
}

export function parseDurationMs(raw, options) {
  return getDurationApi().parseDurationMs(raw, options);
}

export function formatDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "the configured grace period";
  return formatDurationSecs(seconds);
}

export function formatSessionTs(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

export function parseOptionalBool(val) {
  if (val === "true") return true;
  if (val === "false") return false;
  return null;
}

export function isSafeHttpUrl(url) {
  if (!url || typeof url !== "string") return false;
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

/**
 * Mirrors Rust `validate_branding_url`:
 * - Empty/whitespace clears the optional field (allowed in UI validation).
 * - Root-relative paths starting with `/` are allowed ONLY when NOT `//` (protocol-relative).
 * - Absolute URLs allow `https:` (with non-empty hostname) or `http:` ONLY for `localhost` / `127.0.0.1`.
 */
export function isValidBrandingUrl(raw) {
  if (raw === null || raw === undefined) return true;
  const trimmed = String(raw).trim();
  if (!trimmed) return true;
  if (trimmed.startsWith("/")) {
    return !trimmed.startsWith("//");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") {
    return Boolean(parsed.hostname);
  }
  if (parsed.protocol === "http:") {
    const host = parsed.hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1";
  }
  return false;
}

export function isValidHexColor(value) {
  if (!value) return true;
  return /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(value);
}

export function hexToPickerValue(hex, fallback = "#000000") {
  if (!isValidHexColor(hex) || !hex) return fallback;
  if (hex.length === 4) {
    return `#${hex[1]}${hex[1]}${hex[2]}${hex[2]}${hex[3]}${hex[3]}`.toLowerCase();
  }
  return hex.slice(0, 7).toLowerCase();
}

export function clearDurationInputError(el) {
  if (!el) return;
  el.removeAttribute("aria-invalid");
  if (typeof el.setCustomValidity === "function") el.setCustomValidity("");
}

export function syncWebhookSecretClearState(secretInputId, clearCheckboxId, source) {
  const secretEl = document.getElementById(secretInputId);
  const clearEl = document.getElementById(clearCheckboxId);
  if (!secretEl || !clearEl) return;
  if (source === "secret" && secretEl.value) {
    clearEl.checked = false;
  } else if (source === "clear" && clearEl.checked) {
    secretEl.value = "";
  }
}

export function validateWebhookSecretRequiresUrl(urlInputId, secretInputId, label) {
  const urlEl = document.getElementById(urlInputId);
  const secretEl = document.getElementById(secretInputId);
  const urlVal = (urlEl?.value || "").trim();
  const secretVal = secretEl?.value || "";
  if (secretVal && !urlVal) {
    const msg = `${label} is required when setting a webhook signing secret.`;
    if (urlEl) {
      urlEl.setAttribute("aria-invalid", "true");
      if (typeof urlEl.setCustomValidity === "function") urlEl.setCustomValidity(msg);
      urlEl.focus?.();
    }
    toast(msg, true);
    return false;
  }
  clearDurationInputError(urlEl);
  return true;
}

export function normalizeDurationInput(el) {
  if (!el) return;
  const raw = (el.value || "").trim();
  if (!raw) {
    clearDurationInputError(el);
    return;
  }
  const unit = el.dataset.durationUnit || "s";
  const opts = { allowEmpty: true };
  if (el.dataset.durationMin !== undefined && el.dataset.durationMin !== "") {
    const min = Number(el.dataset.durationMin);
    if (Number.isFinite(min)) opts.min = min;
  }
  if (el.dataset.durationMax !== undefined && el.dataset.durationMax !== "") {
    const max = Number(el.dataset.durationMax);
    if (Number.isFinite(max)) opts.max = max;
  }
  const res = unit === "ms"
    ? parseDurationMs(raw, opts)
    : parseDurationSecs(raw, opts);
  if (res.ok && res.value !== null) {
    el.value = unit === "ms" ? formatDurationMs(res.value) : formatDurationSecs(res.value);
    clearDurationInputError(el);
  } else if (!res.ok) {
    el.setAttribute("aria-invalid", "true");
    if (typeof el.setCustomValidity === "function") el.setCustomValidity(res.error);
  }
}

export function readDurationField(id, options = {}) {
  const el = document.getElementById(id);
  const { unit = "s", ...rest } = options;
  const raw = el ? el.value : "";
  const res = unit === "ms" ? parseDurationMs(raw, rest) : parseDurationSecs(raw, rest);
  if (!res.ok) {
    if (el) {
      el.setAttribute("aria-invalid", "true");
      if (typeof el.setCustomValidity === "function") el.setCustomValidity(res.error);
    }
    toast(res.error, true);
    return { ok: false, error: res.error };
  }
  clearDurationInputError(el);
  return { ok: true, value: res.value };
}
