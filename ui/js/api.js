import { toast } from "/js/dom.js";
import { state } from "/js/state.js";

export class ApiError extends Error {
  constructor(message, { status = 0, code = null, reauthRequired = false, tenant = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.reauthRequired = reauthRequired;
    this.tenant = tenant;
    this.displayed = false;
  }
}

export function isAbortError(err) {
  return Boolean(err && (err.name === "AbortError" || err.code === "ABORT_ERR"));
}

export function startBffLogin() {
  if (state.consoleMode === "tenant" && state.routeTenant) {
    window.location.href = `/bff/login?mode=tenant&tenant=${encodeURIComponent(state.routeTenant)}`;
  } else {
    window.location.href = "/bff/login?mode=global";
  }
}

export function reauthenticateBff() {
  if (state.consoleMode === "tenant") {
    const slug = state.reauthTenant || state.routeTenant || state.tenant || state.tenants[0]?.slug || "";
    window.location.href = `/bff/login?mode=tenant&tenant=${encodeURIComponent(slug)}`;
  } else {
    window.location.href = "/bff/login?mode=global";
  }
}

export async function bffLogout() {
  await fetch("/bff/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-Requested-With": "rciam-console" },
  });
  window.location.reload();
}

export function showErrorBanner({ title = "Error", message = "", reauthRequired = false, tenant = null, showRetry = false }) {
  const banner = document.getElementById("errorBanner");
  if (!banner) return;
  state.reauthTenant = reauthRequired ? (tenant || state.tenant || state.tenants[0]?.slug || null) : null;
  document.getElementById("errorBannerTitle").textContent = title;
  document.getElementById("errorBannerMsg").textContent = message;
  document.getElementById("errorBannerReauthBtn").style.display = reauthRequired ? "inline-block" : "none";
  document.getElementById("errorBannerRetryBtn").style.display = showRetry ? "inline-block" : "none";
  banner.style.display = "flex";
}

export function dismissErrorBanner() {
  const banner = document.getElementById("errorBanner");
  if (banner) banner.style.display = "none";
}

export function showError(err, { showRetry = false } = {}) {
  if (isAbortError(err)) return;
  const msg = err?.message || String(err || "An unexpected error occurred.");
  if (err instanceof ApiError && err.reauthRequired) {
    const alreadyShown = document.getElementById("errorBanner")?.style.display === "flex"
      && document.getElementById("errorBannerReauthBtn")?.style.display !== "none";
    showErrorBanner({
      title: "Session Expired — Re-authentication Required",
      message: msg,
      reauthRequired: true,
      tenant: err.tenant || state.tenant,
      showRetry: false,
    });
    if (!alreadyShown && !err.displayed) {
      toast(msg, true);
    }
    err.displayed = true;
    return;
  }
  if (!err?.displayed) {
    toast(msg, true);
    if (err && typeof err === "object") err.displayed = true;
  }
  if (showRetry) {
    showErrorBanner({
      title: "Failed to Load Data",
      message: msg,
      reauthRequired: false,
      showRetry: true,
    });
  }
}

export async function parseApiError(res) {
  const txt = await res.text();
  let json = null;
  try {
    json = txt ? JSON.parse(txt) : null;
  } catch {
    json = null;
  }
  const code = json?.error || null;
  const message = json?.error_description || json?.message || json?.error || txt || `HTTP ${res.status}`;
  const lowerMsg = String(message).toLowerCase();
  const isExpiredForbidden =
    res.status === 403 &&
    code === "access_denied" &&
    !lowerMsg.includes("step-up") &&
    lowerMsg.includes("expired");
  const reauthRequired =
    res.status === 401 || json?.reauth_required === true || isExpiredForbidden;
  return new ApiError(message, {
    status: res.status,
    code,
    reauthRequired,
    tenant: json?.tenant || state.tenant,
  });
}

export function resolveApiUrl(path) {
  const activeTenant = state.tenant || state.tenants[0]?.slug;
  if (path.startsWith("/t/")) return `/bff/api${path}`;
  return activeTenant
    ? `/bff/api/t/${encodeURIComponent(activeTenant)}/admin${path}`
    : `/bff/api${path}`;
}

export async function apiWithMeta(path, options = {}) {
  let res;
  const apiUrl = resolveApiUrl(path);
  try {
    res = await fetch(apiUrl, {
      ...options,
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "rciam-console",
        ...(options.headers || {}),
      },
    });
  } catch (networkErr) {
    if (isAbortError(networkErr)) {
      throw networkErr;
    }
    throw new ApiError(`Network error reaching BFF: ${networkErr.message || networkErr}`, { status: 0 });
  }
  if (!res.ok) {
    const err = await parseApiError(res);
    if (err.reauthRequired && !options.suppressReauthToast) {
      showError(err);
    }
    throw err;
  }
  const rawTotal = typeof res.headers?.get === "function" ? res.headers.get("X-Total-Count") : null;
  const parsedTotal = rawTotal !== null && rawTotal !== "" ? Number(rawTotal) : NaN;
  const totalCount = Number.isFinite(parsedTotal) && parsedTotal >= 0 ? parsedTotal : null;
  let data = null;
  if (res.status !== 204) {
    if (typeof res.text === "function") {
      const text = await res.text();
      data = text.trim() ? JSON.parse(text) : null;
    } else if (typeof res.json === "function") {
      data = await res.json();
    }
  }
  return {
    data,
    totalCount,
    headers: res.headers,
    status: res.status,
  };
}

export async function api(path, options = {}) {
  const result = await apiWithMeta(path, options);
  return result.data;
}
