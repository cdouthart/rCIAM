import { closeMobileNavigation } from "/js/modal.js";
import { state } from "/js/state.js";

let refreshAllHandler = async () => {};

const VIEW_PARENT_MAP = {
  "user-detail": "users",
  "group-detail": "groups",
  "organization-detail": "organizations",
  dcr: "clients",
  cimd: "clients",
  contracts: "scopes",
};

const VALID_VIEWS = new Set([
  "dashboard",
  "tenants",
  "server-settings",
  "clients",
  "dcr",
  "cimd",
  "users",
  "user-detail",
  "groups",
  "group-detail",
  "organizations",
  "organization-detail",
  "rbac",
  "sessions",
  "registration",
  "keys",
  "idps",
  "user-stores",
  "auth-flows",
  "branding",
  "policies",
  "scopes",
  "contracts",
  "resources",
  "hooks",
  "webhooks",
]);

const GLOBAL_ONLY_VIEWS = new Set(["tenants", "server-settings"]);

export function isViewAllowedInMode(view, mode = state.consoleMode) {
  return !(mode === "tenant" && GLOBAL_ONLY_VIEWS.has(view));
}

export function registerRefreshAll(fn) {
  refreshAllHandler = fn;
}

export function refreshAll() {
  return refreshAllHandler();
}

export function parseHashRoute() {
  const raw = typeof window !== "undefined" ? (window.location?.hash || "") : "";
  if (!raw || !raw.startsWith("#/")) return null;
  const parts = raw.slice(2).split("/").filter(Boolean).map((p) => {
    try { return decodeURIComponent(p); } catch { return p; }
  });
  if (!parts.length) return null;
  const [first, second] = parts;
  if (first === "clients" && (second === "dcr" || second === "cimd")) {
    return { view: second, param: null };
  }
  if (first === "scopes" && second === "contracts") {
    return { view: "contracts", param: null };
  }
  if (first === "users" && second) {
    return { view: "user-detail", param: second };
  }
  if (first === "groups" && second) {
    return { view: "group-detail", param: second };
  }
  if (first === "organizations" && second) {
    return { view: "organization-detail", param: second };
  }
  if (first === "policies" && second) {
    return { view: "policies", param: second };
  }
  if (VALID_VIEWS.has(first)) {
    return { view: first, param: second || null };
  }
  return null;
}

function buildHashForView(name, param = null) {
  if (name === "dcr" || name === "cimd") return `#/clients/${name}`;
  if (name === "contracts") return "#/scopes/contracts";
  if (name === "user-detail" && (param || state.selectedDetailUserId)) {
    return `#/users/${encodeURIComponent(param || state.selectedDetailUserId)}`;
  }
  if (name === "group-detail" && (param || state.selectedDetailGroupId)) {
    return `#/groups/${encodeURIComponent(param || state.selectedDetailGroupId)}`;
  }
  if (name === "organization-detail" && (param || state.selectedOrgId)) {
    return `#/organizations/${encodeURIComponent(param || state.selectedOrgId)}`;
  }
  if (name === "policies" && param) {
    return `#/policies/${encodeURIComponent(param)}`;
  }
  return `#/${name}`;
}

export function updateHashForView(name, { param = null, replace = false } = {}) {
  if (typeof window === "undefined" || !window.location) return;
  const nextHash = buildHashForView(name, param);
  if (window.location.hash !== nextHash) {
    if (!replace && typeof window.history?.pushState === "function") {
      window.history.pushState(null, "", nextHash);
    } else if (typeof window.history?.replaceState === "function") {
      window.history.replaceState(null, "", nextHash);
    } else {
      window.location.hash = nextHash;
    }
  }
}

export function switchView(name, opts = {}) {
  let { updateHash = true, replaceHash = false, param = null } = opts || {};
  if (!isViewAllowedInMode(name, state.consoleMode)) {
    name = "dashboard";
    param = null;
    replaceHash = true;
  }
  state.activeView = name;
  document.querySelectorAll(".view").forEach((v) => {
    v.style.display = "none";
    v.classList.add("hidden");
  });
  const target = document.getElementById(`view-${name}`);
  if (target) {
    target.classList.remove("hidden");
    target.style.display = "block";
  }

  const navKey = VIEW_PARENT_MAP[name] || name;
  document.querySelectorAll(".nav-item").forEach((b) => {
    const active = b.dataset.view === navKey;
    b.classList.toggle("active", active);
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });

  if (updateHash) {
    updateHashForView(name, { param, replace: replaceHash });
  }

  closeMobileNavigation();
}
