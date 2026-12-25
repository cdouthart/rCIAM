const ALL_GRANTS = [
  "authorization_code",
  "client_credentials",
  "refresh_token",
  "urn:ietf:params:oauth:grant-type:device_code",
  "urn:ietf:params:oauth:grant-type:token-exchange",
  "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "urn:ietf:params:oauth:grant-type:saml2-bearer",
];

const SECRET_ROTATION_POLICY_LABELS = {
  manual: "Manual only",
  "30_days": "Every 30 days",
  "60_days": "Every 60 days",
  "90_days": "Every 90 days",
  "180_days": "Every 180 days",
  "365_days": "Every 365 days",
};

function formatSecretRotationPolicy(policy) {
  return SECRET_ROTATION_POLICY_LABELS[policy] || policy || "Manual only";
}

function supportsClientSecretRotation(client) {
  return (
    client?.kind === "confidential" &&
    (client.auth_method === "client_secret_basic" || client.auth_method === "client_secret_post")
  );
}

function formatIsoTimestampText(iso, fallback = "—") {
  if (!iso) return fallback;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function updateInheritPolicyOptionLabel(selectId) {
  const select = document.getElementById(selectId);
  if (!select) return;
  const inheritOption = select.querySelector('option[value=""]');
  if (!inheritOption) return;
  const tenantPolicy = state.settings?.client_secret_rotation?.policy || "manual";
  inheritOption.textContent = `Inherit tenant default (${formatSecretRotationPolicy(tenantPolicy)})`;
}

function clearDurationInputError(el) {
  if (!el) return;
  el.removeAttribute("aria-invalid");
  if (typeof el.setCustomValidity === "function") el.setCustomValidity("");
}

function syncWebhookSecretClearState(secretInputId, clearCheckboxId, source) {
  const secretEl = document.getElementById(secretInputId);
  const clearEl = document.getElementById(clearCheckboxId);
  if (!secretEl || !clearEl) return;
  if (source === "secret" && secretEl.value) {
    clearEl.checked = false;
  } else if (source === "clear" && clearEl.checked) {
    secretEl.value = "";
  }
}

function validateWebhookSecretRequiresUrl(urlInputId, secretInputId, label) {
  const urlEl = document.getElementById(urlInputId);
  const secretEl = document.getElementById(secretInputId);
  const urlVal = (urlEl?.value || "").trim();
  const secretVal = secretEl?.value || "";
  if (secretVal && !urlVal) {
    const msg = `${label} is required when setting a webhook signing secret.`;
    if (urlEl) {
      urlEl.setAttribute("aria-invalid", "true");
      if (typeof urlEl.setCustomValidity === "function") urlEl.setCustomValidity(msg);
      urlEl.focus();
    }
    toast(msg, true);
    return false;
  }
  clearDurationInputError(urlEl);
  return true;
}

function normalizeDurationInput(el) {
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

function readDurationField(id, options = {}) {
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

const state = {
  consoleMode: "global",
  routeTenant: null,
  scopes: [],
  tenant: null,
  tenants: [],
  clients: [],
  resources: [],
  users: [],
  selectedUserIds: new Set(),
  sessions: [],
  groups: [],
  editingUserId: null,
  editingUserGroupsId: null,
  selectedDetailUserId: null,
  selectedDetailGroupId: null,
  keys: [],
  idps: [],
  authFlows: [],
  editingAuthFlowSlug: null,
  flowBuilderStages: [],
  flowBuilderRawMode: false,
  contracts: [],
  globalContracts: [],
  editingContractGlobal: false,
  editingContractSlug: null,
  focusedContractSourceInput: null,
  testingContractSlug: null,
  testingContractGlobal: false,
  settings: null,
  serverSettings: null,
  brandingPreviewSimMode: "light",
  hooks: {
    pre_auth: "",
    post_auth: "",
    pre_token_issue: "",
    pre_auth_rest: null,
    post_auth_rest: null,
    pre_token_issue_rest: null,
  },
  editingApiName: null,
  activeHookStage: "pre_auth",
  reauthTenant: null,
  activeIdpDryRun: null,
  idpDryRunPollTimer: null,
  idpDryRunPopup: null,
  idpDryRunPopupBlocked: false,
  idpDryRunPollInFlight: false,
  idpDryRunImmediateRepoll: false,
  editingClientSecretRotationId: null,
  activeClientSecretRotationStatus: null,
  lastRotatedClientSecret: null,
};

let toastTimer = null;
const modalState = {
  opener: null,
  keydownHandler: null,
};

class ApiError extends Error {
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

function detectConsoleContext() {
  const m = window.location.pathname.match(/^\/t\/([^/]+)\/console\/?$/);
  const titleEl = document.getElementById("loginGateTitle");
  const subEl = document.getElementById("loginGateSubtitle");
  const btnEl = document.getElementById("loginGateBtn");
  if (m) {
    state.consoleMode = "tenant";
    state.routeTenant = decodeURIComponent(m[1]);
    state.tenant = state.routeTenant;
    if (titleEl) titleEl.textContent = `Tenant Admin Console — ${state.routeTenant}`;
    if (subEl) subEl.textContent = `Sign in to manage users, applications, and security settings for tenant "${state.routeTenant}".`;
    if (btnEl) btnEl.textContent = `Sign in to administer ${state.routeTenant}`;
  } else {
    state.consoleMode = "global";
    state.routeTenant = null;
    if (titleEl) titleEl.textContent = "Global Admin Console";
    if (subEl) subEl.textContent = "Sign in to manage tenants and platform-wide identity settings.";
    if (btnEl) btnEl.textContent = "Sign in to administer rCIAM";
  }
}

function startBffLogin() {
  if (state.consoleMode === "tenant" && state.routeTenant) {
    window.location.href = `/bff/login?mode=tenant&tenant=${encodeURIComponent(state.routeTenant)}`;
  } else {
    window.location.href = "/bff/login?mode=global";
  }
}

function reauthenticateBff() {
  if (state.consoleMode === "tenant") {
    const slug = state.reauthTenant || state.routeTenant || state.tenant || state.tenants[0]?.slug || "";
    window.location.href = `/bff/login?mode=tenant&tenant=${encodeURIComponent(slug)}`;
  } else {
    window.location.href = "/bff/login?mode=global";
  }
}

async function bffLogout() {
  await fetch("/bff/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-Requested-With": "rciam-console" },
  });
  window.location.reload();
}

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

function toast(msg, isError = false) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle("toast-error", Boolean(isError));
  el.classList.add("show");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), isError ? 6000 : 3200);
}

function showErrorBanner({ title = "Error", message = "", reauthRequired = false, tenant = null, showRetry = false }) {
  const banner = document.getElementById("errorBanner");
  if (!banner) return;
  state.reauthTenant = reauthRequired ? (tenant || state.tenant || state.tenants[0]?.slug || null) : null;
  document.getElementById("errorBannerTitle").textContent = title;
  document.getElementById("errorBannerMsg").textContent = message;
  document.getElementById("errorBannerReauthBtn").style.display = reauthRequired ? "inline-block" : "none";
  document.getElementById("errorBannerRetryBtn").style.display = showRetry ? "inline-block" : "none";
  banner.style.display = "flex";
}

function dismissErrorBanner() {
  const banner = document.getElementById("errorBanner");
  if (banner) banner.style.display = "none";
}

async function retryRefreshAll() {
  dismissErrorBanner();
  try {
    await refreshAll();
  } catch (err) {
    showError(err, { showRetry: true });
  }
}

function showError(err, { showRetry = false } = {}) {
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

async function parseApiError(res) {
  const txt = await res.text();
  let json = null;
  try {
    json = txt ? JSON.parse(txt) : null;
  } catch {
    json = null;
  }
  const code = json?.error || null;
  const message = json?.error_description || json?.message || json?.error || txt || `HTTP ${res.status}`;
  const isExpiredForbidden =
    res.status === 403 &&
    code === "access_denied" &&
    String(message).toLowerCase().includes("expired");
  const reauthRequired =
    res.status === 401 || json?.reauth_required === true || isExpiredForbidden;
  return new ApiError(message, {
    status: res.status,
    code,
    reauthRequired,
    tenant: json?.tenant || state.tenant,
  });
}

window.addEventListener("unhandledrejection", (event) => {
  if (event.reason) {
    showError(event.reason);
    event.preventDefault();
  }
});

async function api(path, options = {}) {
  let res;
  const activeTenant = state.tenant || state.tenants[0]?.slug;
  const apiUrl = path.startsWith("/t/")
    ? `/bff/api${path}`
    : activeTenant
      ? `/bff/api/t/${encodeURIComponent(activeTenant)}/admin${path}`
      : `/bff/api${path}`;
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
    throw new ApiError(`Network error reaching BFF: ${networkErr.message || networkErr}`, { status: 0 });
  }
  if (!res.ok) {
    const err = await parseApiError(res);
    if (err.reauthRequired) {
      showError(err);
    }
    throw err;
  }
  return res.status === 204 || res.status === 201 ? null : res.json();
}

function switchView(name) {
  document.querySelectorAll(".view").forEach((v) => (v.style.display = "none"));
  document.getElementById(`view-${name}`).style.display = "block";
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === name);
  });
  closeMobileNavigation();
}

function toggleMobileNavigation() {
  const sidebar = document.getElementById("adminSidebar");
  const toggle = document.getElementById("mobileNavToggle");
  if (!sidebar || !toggle) return;
  const open = sidebar.classList.toggle("open");
  toggle.setAttribute("aria-expanded", open ? "true" : "false");
}

function closeMobileNavigation() {
  const sidebar = document.getElementById("adminSidebar");
  const toggle = document.getElementById("mobileNavToggle");
  sidebar?.classList.remove("open");
  toggle?.setAttribute("aria-expanded", "false");
}

function openModal(id) {
  const backdrop = document.getElementById(id);
  if (!backdrop) return;
  modalState.opener = document.activeElement;
  backdrop.classList.add("open");
  backdrop.setAttribute("role", "presentation");
  const modal = backdrop.querySelector(".modal");
  if (modal) {
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    const heading = modal.querySelector("h3");
    if (heading) {
      if (!heading.id) heading.id = `${id}Title`;
      modal.setAttribute("aria-labelledby", heading.id);
    }
  }

  backdrop.querySelectorAll("label").forEach((label) => {
    if (label.htmlFor) return;
    const control = label.nextElementSibling;
    const nestedControl = label.parentElement?.querySelector("input, select, textarea");
    const target = control && /^(INPUT|SELECT|TEXTAREA)$/.test(control.tagName)
      ? control
      : nestedControl;
    if (target?.id) {
      label.htmlFor = target.id;
    }
  });

  if (modalState.keydownHandler) {
    document.removeEventListener("keydown", modalState.keydownHandler);
  }
  modalState.keydownHandler = (event) => {
    if (!backdrop.classList.contains("open")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeModal(id);
      return;
    }
    if (event.key !== "Tab" || !modal) return;
    const focusable = Array.from(modal.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
    )).filter((element) => element.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };
  document.addEventListener("keydown", modalState.keydownHandler);
  requestAnimationFrame(() => {
    const initial = modal?.querySelector(
      '[autofocus], input:not([disabled]), textarea:not([disabled]), select:not([disabled]), button:not([disabled])',
    );
    initial?.focus();
  });
}
function closeModal(id) {
  const backdrop = document.getElementById(id);
  if (!backdrop) return;
  backdrop.classList.remove("open");
  if (id === "clientModal") {
    clearGeneratedClientKey();
  }
  if (id === "clientSecretRotationModal") {
    clearRotatedClientSecret();
    hideRotateClientSecretConfirm();
    state.editingClientSecretRotationId = null;
    state.activeClientSecretRotationStatus = null;
  }
  if (id === "idpDryRunModal") {
    stopIdpDryRunPolling();
  }
  if (modalState.keydownHandler) {
    document.removeEventListener("keydown", modalState.keydownHandler);
    modalState.keydownHandler = null;
  }
  if (modalState.opener && typeof modalState.opener.focus === "function") {
    modalState.opener.focus();
  }
}
function openTenantModal(existing = null) {
  document.getElementById("tenantModalTitle").textContent = existing
    ? `Edit Tenant: ${existing.slug}`
    : "Create Tenant";
  const slugEl = document.getElementById("tSlug");
  slugEl.value = existing ? existing.slug : "";
  slugEl.disabled = Boolean(existing);
  document.getElementById("tName").value = existing ? existing.display_name : "";
  document.getElementById("tIssuer").value = existing ? existing.issuer : "";
  document.getElementById("tAttributes").value = JSON.stringify(existing?.settings?.attributes || {}, null, 2);
  clearTenantAttributesError("tAttributes", "tAttributesError");
  document.getElementById("tEnabled").checked = existing ? existing.enabled : true;
  openModal("tenantModal");
}

function editTenant(slug) {
  const found = state.tenants.find((t) => t.slug === slug);
  if (found) openTenantModal(found);
}
const OIDC_PROFILE_ATTRIBUTE_KEYS = [
  "given_name",
  "family_name",
  "middle_name",
  "nickname",
  "preferred_username",
  "profile",
  "picture",
  "website",
  "gender",
  "birthdate",
  "zoneinfo",
  "locale",
];

function openUserModal(userId = null) {
  const user = userId ? state.users.find((u) => u.id === userId) : null;
  state.editingUserId = user ? user.id : null;
  const titleEl = document.getElementById("userModalTitle");
  const submitEl = document.getElementById("userModalSubmitBtn");
  const passEl = document.getElementById("uPass");
  if (user) {
    titleEl.textContent = "Edit User";
    submitEl.textContent = "Save Changes";
    passEl.placeholder = "Leave blank to keep current password";
    document.getElementById("uEmail").value = user.email || "";
    document.getElementById("uName").value = user.display_name || "";
    passEl.value = "";
    document.getElementById("uEmailVerified").checked = Boolean(user.email_verified);
    document.getElementById("uEnabled").checked = Boolean(user.enabled);
    document.getElementById("uTags").value = formatTags(user.tags);
    const attrs = user.attributes && typeof user.attributes === "object" ? user.attributes : {};
    for (const key of OIDC_PROFILE_ATTRIBUTE_KEYS) {
      const el = document.getElementById(`uAttr_${key}`);
      if (el) el.value = attrs[key] != null ? String(attrs[key]) : "";
    }
    const customAttrs = {};
    for (const [k, v] of Object.entries(attrs)) {
      if (!OIDC_PROFILE_ATTRIBUTE_KEYS.includes(k)) customAttrs[k] = v;
    }
    document.getElementById("uCustomAttributes").value =
      Object.keys(customAttrs).length ? JSON.stringify(customAttrs, null, 2) : "";
  } else {
    titleEl.textContent = "Create Local User";
    submitEl.textContent = "Create User";
    passEl.placeholder = "Min 8 characters";
    document.getElementById("uEmail").value = "";
    document.getElementById("uName").value = "";
    passEl.value = "";
    document.getElementById("uEmailVerified").checked = true;
    document.getElementById("uEnabled").checked = true;
    document.getElementById("uTags").value = "";
    for (const key of OIDC_PROFILE_ATTRIBUTE_KEYS) {
      const el = document.getElementById(`uAttr_${key}`);
      if (el) el.value = "";
    }
    document.getElementById("uCustomAttributes").value = "";
  }
  openModal("userModal");
}

function openClientModal(existing = null) {
  document.getElementById("clientModalTitle").textContent = existing
    ? `Edit Client: ${existing.id}`
    : "Register OAuth Client";
  const idEl = document.getElementById("cId");
  idEl.value = existing ? existing.id : "";
  idEl.disabled = Boolean(existing);
  document.getElementById("cName").value = existing ? existing.name : "";
  document.getElementById("cKind").value = existing ? existing.kind : "public";
  document.getElementById("cAuth").value = existing ? existing.auth_method : "none";
  document.getElementById("cSecret").value = "";
  document.getElementById("cSecret").placeholder = existing
    ? "Leave blank to keep existing secret"
    : "Optional";
  updateInheritPolicyOptionLabel("cSecretRotationPolicy");
  document.getElementById("cSecretRotationPolicy").value = existing?.secret_rotation_policy || "";
  document.getElementById("cAdminEmail").value = existing?.admin_email || "";
  document.getElementById("cJwksUri").value = existing?.jwks_uri || "";
  document.getElementById("cJwks").value = existing?.jwks ? JSON.stringify(existing.jwks, null, 2) : "";
  renderClientJwksList();
  document.getElementById("cKeyImportKid").value = "";
  document.getElementById("cKeyImportInput").value = "";
  document.getElementById("cKeyGenKid").value = "";
  document.getElementById("cKeyGenAlg").value = "ES256";
  clearGeneratedClientKey();
  const fileEl = document.getElementById("cKeyImportFile");
  if (fileEl) fileEl.value = "";
  document.getElementById("cRedirects").value = existing ? (existing.redirect_uris || []).join("\n") : "";
  document.getElementById("cScopes").value = existing
    ? existing.allowed_scopes
    : "openid profile email offline_access";
  const resPol = existing?.resource_policy || { mode: "inherit_tenant_default", rules: [] };
  document.getElementById("cResourcePolicyMode").value = resPol.mode || "inherit_tenant_default";
  const rulesContainer = document.getElementById("cResourceRulesContainer");
  rulesContainer.innerHTML = "";
  (resPol.rules || []).forEach((rule) => addClientResourceRuleRow(rule));
  updateClientResourcePolicyVisibility();
  populateClientContractDropdown(existing?.token_contract || "");
  populateClientAuthFlowDropdown(existing?.auth_flow_slug || "");
  document.getElementById("cEnabled").checked = existing ? existing.enabled : true;
  document.getElementById("cConsentRequired").checked = existing ? (existing.consent_required ?? true) : true;
  document.getElementById("cDpopBound").checked = existing ? (existing.dpop_bound_access_tokens ?? false) : false;
  const obo = existing?.obo_policy || {};
  document.getElementById("cOboSubjectClients").value = (obo.allowed_subject_clients || []).join(", ");
  document.getElementById("cOboAllowedAudiences").value = (obo.allowed_audiences || []).join(", ");
  document.getElementById("cOboAllowImpersonation").value =
    obo.allow_impersonation === true ? "true" : obo.allow_impersonation === false ? "false" : "";
  document.getElementById("cOboRequireActorToken").value =
    obo.require_actor_token === true ? "true" : obo.require_actor_token === false ? "false" : "";
  renderGrantCheckboxes(
    "cGrantsGrid",
    existing ? existing.allowed_grants : ["authorization_code", "refresh_token"],
  );
  updateClientAuthFields();
  openModal("clientModal");
}

function updateClientAuthFields() {
  const auth = document.getElementById("cAuth").value;
  const isSecret = auth === "client_secret_basic" || auth === "client_secret_post";
  const isJwt = auth === "private_key_jwt";
  document.getElementById("cSecretSection").style.display = isSecret ? "" : "none";
  document.getElementById("cJwksSection").style.display = isJwt ? "" : "none";
  if (!document.getElementById("cId").disabled) {
    document.getElementById("cKind").value = auth === "none" ? "public" : "confidential";
  }
}

function editClient(clientId) {
  const found = state.clients.find((c) => c.id === clientId);
  if (found) openClientModal(found);
}

function openIdpModal(existing = null) {
  document.getElementById("idpModalTitle").textContent = existing
    ? `Edit Identity Provider: ${existing.slug}`
    : "Add External Identity Provider";
  const slugEl = document.getElementById("iSlug");
  slugEl.value = existing ? existing.slug : "";
  slugEl.disabled = Boolean(existing);
  document.getElementById("iName").value = existing ? existing.display_name : "";
  document.getElementById("iProto").value = existing ? existing.protocol : "oidc";
  document.getElementById("iTags").value = formatTags(existing?.tags);
  document.getElementById("iEnabled").checked = existing ? existing.enabled : true;

  const oidc = existing?.oidc;
  document.getElementById("iOidcIssuer").value = oidc?.issuer_url || "";
  document.getElementById("iOidcClientId").value = oidc?.client_id || "";
  document.getElementById("iOidcAuthMethod").value = oidc?.auth_method || "client_secret_post";
  document.getElementById("iOidcSecret").value = "";
  document.getElementById("iOidcSecret").placeholder = oidc?.has_client_secret
    ? "Configured (leave blank to keep)"
    : "Client secret";
  document.getElementById("iOidcKid").value = oidc?.private_key_kid || "";
  document.getElementById("iOidcPrivKey").value = "";
  document.getElementById("iOidcPrivKey").placeholder = oidc?.has_private_key
    ? "Configured (leave blank to keep)"
    : "-----BEGIN PRIVATE KEY-----";
  document.getElementById("iOidcAuthUrl").value = oidc?.authorization_endpoint || "";
  document.getElementById("iOidcTokenUrl").value = oidc?.token_endpoint || "";
  document.getElementById("iOidcJwksUrl").value = oidc?.jwks_uri || "";
  document.getElementById("iOidcEndSessionUrl").value = oidc?.end_session_endpoint || "";
  document.getElementById("iOidcFrontLogout").checked = Boolean(oidc?.frontchannel_logout_supported);
  document.getElementById("iOidcBackLogout").checked = Boolean(oidc?.backchannel_logout_supported);
  document.getElementById("iOidcScopes").value = oidc?.scopes || "openid profile email";

  const saml = existing?.saml;
  document.getElementById("iSamlEntity").value = saml?.entity_id || "";
  document.getElementById("iSamlSso").value = saml?.sso_url || "";
  document.getElementById("iSamlSlo").value = saml?.slo_url || "";
  document.getElementById("iSamlCert").value = saml?.idp_certificate_pem || "";

  renderIdpClaimMappings(existing?.attribute_mapping || []);

  toggleIdpFields();
  toggleOidcAuthFields();
  openModal("idpModal");
}

function updateIdpClaimMappingsEmptyHint() {
  const emptyEl = document.getElementById("iAttrMappingsEmpty");
  const container = document.getElementById("iAttrMappingsContainer");
  if (!emptyEl || !container) return;
  const hasRows = container.querySelectorAll(".idp-claim-map-row").length > 0;
  emptyEl.style.display = hasRows ? "none" : "block";
}

function renderIdpClaimMappings(mappings = []) {
  const container = document.getElementById("iAttrMappingsContainer");
  if (!container) return;
  container.innerHTML = "";
  for (const rule of mappings || []) {
    addIdpClaimMappingRow(rule);
  }
  updateIdpClaimMappingsEmptyHint();
}

function addIdpClaimMappingRow(rule = null) {
  const container = document.getElementById("iAttrMappingsContainer");
  if (!container) return;
  const row = document.createElement("div");
  row.className = "idp-claim-map-row";
  row.innerHTML = `
    <input type="text" class="idp-map-source" placeholder="Source claim (e.g. department or groups)" value="${esc(rule?.source_claim || "")}" />
    <span class="idp-claim-map-arrow" aria-hidden="true">→</span>
    <input type="text" class="idp-map-target" placeholder="Target attribute (e.g. department or idp_groups)" value="${esc(rule?.target_attribute || "")}" />
    <button type="button" class="btn btn-secondary btn-sm" title="Remove mapping" data-action="remove-idp-claim-mapping">✕</button>
  `;
  container.appendChild(row);
  updateIdpClaimMappingsEmptyHint();
}

function removeIdpClaimMappingRow(btn) {
  btn?.closest(".idp-claim-map-row")?.remove();
  updateIdpClaimMappingsEmptyHint();
}

function collectIdpClaimMappings() {
  const rows = Array.from(document.querySelectorAll("#iAttrMappingsContainer .idp-claim-map-row"));
  const mappings = [];
  for (const row of rows) {
    const source_claim = (row.querySelector(".idp-map-source")?.value || "").trim();
    const target_attribute = (row.querySelector(".idp-map-target")?.value || "").trim();
    if (!source_claim && !target_attribute) continue;
    if (!source_claim || !target_attribute) {
      return {
        mappings: [],
        error: "Each claim mapping row must specify both a source claim and a target user attribute.",
      };
    }
    mappings.push({ source_claim, target_attribute });
  }
  return { mappings, error: null };
}

function editIdp(slug) {
  const found = state.idps.find((i) => i.slug === slug);
  if (found) openIdpModal(found);
}

async function discoverOidcMetadata() {
  const issuer_url = document.getElementById("iOidcIssuer").value.trim();
  if (!issuer_url) {
    toast("Enter an Issuer URL first.", true);
    return;
  }
  const meta = await api("/idps/oidc/discover", {
    method: "POST",
    body: JSON.stringify({ issuer_url }),
  });
  if (meta.issuer) document.getElementById("iOidcIssuer").value = meta.issuer;
  if (meta.authorization_endpoint) document.getElementById("iOidcAuthUrl").value = meta.authorization_endpoint;
  if (meta.token_endpoint) document.getElementById("iOidcTokenUrl").value = meta.token_endpoint;
  if (meta.jwks_uri) document.getElementById("iOidcJwksUrl").value = meta.jwks_uri;
  document.getElementById("iOidcEndSessionUrl").value = meta.end_session_endpoint || "";
  document.getElementById("iOidcFrontLogout").checked = Boolean(meta.frontchannel_logout_supported);
  document.getElementById("iOidcBackLogout").checked = Boolean(meta.backchannel_logout_supported);
  if (meta.recommended_auth_method) {
    document.getElementById("iOidcAuthMethod").value = meta.recommended_auth_method;
    toggleOidcAuthFields();
  }
  if (Array.isArray(meta.scopes_supported) && meta.scopes_supported.length) {
    const preferred = ["openid", "profile", "email"].filter((s) => meta.scopes_supported.includes(s));
    if (preferred.length) {
      document.getElementById("iOidcScopes").value = preferred.join(" ");
    }
  }
  toast("OIDC / OAuth metadata prefilled.");
}

function toggleIdpFields() {
  const proto = document.getElementById("iProto").value;
  document.getElementById("oidcFields").style.display = proto === "oidc" ? "block" : "none";
  document.getElementById("samlFields").style.display = proto === "saml2" ? "block" : "none";
}

function toggleOidcAuthFields() {
  const method = document.getElementById("iOidcAuthMethod").value;
  document.getElementById("oidcSecretGroup").style.display = method === "private_key_jwt" ? "none" : "block";
  document.getElementById("oidcJwtGroup").style.display = method === "private_key_jwt" ? "block" : "none";
}

function renderGrantCheckboxes(containerId, selected) {
  const el = document.getElementById(containerId);
  el.innerHTML = ALL_GRANTS.map((g) => {
    const checked = selected.includes(g) ? "checked" : "";
    return `<label class="checkbox-item"><input type="checkbox" value="${esc(g)}" ${checked}/> <span>${esc(g.replace("urn:ietf:params:oauth:grant-type:", ""))}</span></label>`;
  }).join("");
}

function getCheckedGrants(containerId) {
  return Array.from(document.querySelectorAll(`#${containerId} input:checked`)).map((i) => i.value);
}

async function switchActiveTenant(slug) {
  if (state.consoleMode !== "global" || !slug) return;
  state.tenant = slug;
  document.getElementById("activeTenantBadge").textContent = slug;
  document.getElementById("discoveryLink").href = `/t/${encodeURIComponent(slug)}/.well-known/openid-configuration`;
  await refreshAll();
}

function renderTenantSwitcher() {
  const sel = document.getElementById("tenantSwitcher");
  const badge = document.getElementById("activeTenantBadge");
  if (!sel || !badge) return;
  if (state.consoleMode === "global" && state.tenants.length) {
    sel.innerHTML = state.tenants
      .map((t) => `<option value="${esc(t.slug)}">${esc(t.display_name)} (${esc(t.slug)})</option>`)
      .join("");
    sel.value = state.tenant;
    sel.style.display = "inline-block";
    badge.style.display = "none";
  } else {
    sel.style.display = "none";
    badge.style.display = "inline-block";
    badge.textContent = state.tenant;
  }
}

async function refreshAll() {
  const isGlobal = state.consoleMode === "global";
  const [tenants, serverSettings, clients, resources, users, sessions, groups, keys, idps, authFlows, tenantInfo, globalScopes, contracts, globalContracts] = await Promise.all([
    isGlobal ? api("/tenants") : Promise.resolve([]),
    isGlobal ? api("/settings").catch(() => null) : Promise.resolve(null),
    api("/clients"),
    api("/resources").catch(() => []),
    api("/users"),
    api("/sessions").catch(() => []),
    api("/groups"),
    api("/keys"),
    api("/idps"),
    api("/auth-flows").catch(() => []),
    api("/tenant/settings"),
    isGlobal ? api("/scopes/global") : Promise.resolve([]),
    api("/contracts").catch(() => []),
    isGlobal ? api("/global-contracts").catch(() => []) : Promise.resolve([]),
  ]);
  state.tenants = tenants;
  state.serverSettings = serverSettings;
  renderTenantSwitcher();
  renderServerSettings();
  state.clients = clients;
  state.resources = resources || [];
  state.users = users;
  state.sessions = sessions || [];
  state.groups = groups;
  state.keys = keys;
  state.idps = idps;
  state.authFlows = authFlows || [];
  state.contracts = contracts || [];
  state.globalContracts = globalContracts || [];
  state.settings = tenantInfo.settings;
  state.globalScopes = globalScopes || [];
  state.hooks = {
    pre_auth: tenantInfo.settings.hooks?.pre_auth || "",
    post_auth: tenantInfo.settings.hooks?.post_auth || "",
    pre_token_issue: tenantInfo.settings.hooks?.pre_token_issue || "",
    pre_auth_rest: tenantInfo.settings.hooks?.pre_auth_rest || null,
    post_auth_rest: tenantInfo.settings.hooks?.post_auth_rest || null,
    pre_token_issue_rest: tenantInfo.settings.hooks?.pre_token_issue_rest || null,
  };

  renderDashboard();
  renderTenants();
  renderClients();
  renderResources();
  renderUsers();
  renderUserDetail();
  renderSessions();
  renderGroups();
  renderGroupDetail();
  renderKeys();
  renderIdps();
  renderAuthFlows();
  renderPolicy();
  renderContracts();
  renderExternalApis();
  selectHookStage(state.activeHookStage, false);
}

function renderDashboard() {
  const tenantCard = document.getElementById("kpiTenantsCard");
  const dashboardTitle = document.getElementById("dashboardTitle");
  if (state.consoleMode === "tenant") {
    tenantCard.style.display = "none";
    dashboardTitle.textContent = `Tenant Overview — ${state.tenant || state.routeTenant || ""}`;
  } else {
    tenantCard.style.display = "";
    dashboardTitle.textContent = "Platform Overview";
  }
  document.getElementById("kpiTenants").textContent = state.tenants.length;
  document.getElementById("kpiClients").textContent = state.clients.length;
  document.getElementById("kpiUsers").textContent = state.users.length;
  document.getElementById("kpiKeys").textContent = state.keys.length;
  document.getElementById("kpiIdps").textContent = state.idps.length;
  const t = esc(state.tenant);
  document.getElementById("quickEndpoints").innerHTML = `
    <div><strong>Issuer:</strong> <code>/t/${t}</code></div>
    <div><strong>Discovery:</strong> <code>/t/${t}/.well-known/openid-configuration</code></div>
    <div><strong>JWKS:</strong> <code>/t/${t}/.well-known/jwks.json</code></div>
    <div><strong>Token:</strong> <code>/t/${t}/oauth/token</code></div>
    <div><strong>Authorize:</strong> <code>/t/${t}/oauth/authorize</code></div>
    <div><strong>PAR:</strong> <code>/t/${t}/oauth/par</code></div>
  `;
}

function renderServerSettings() {
  const effectiveEl = document.getElementById("effectiveServerBaseUrl");
  const inputEl = document.getElementById("serverBaseUrlInput");
  const badgeEl = document.getElementById("serverBaseUrlSourceBadge");
  const noticeEl = document.getElementById("serverBaseUrlConfigNotice");
  if (!effectiveEl || !inputEl || !badgeEl || !noticeEl) return;

  const settings = state.serverSettings;
  if (!settings) {
    effectiveEl.value = "";
    inputEl.value = "";
    badgeEl.textContent = "Unset";
    badgeEl.className = "badge badge-slate";
    noticeEl.style.display = "none";
    return;
  }

  effectiveEl.value = settings.effective_server_base_url || "";
  inputEl.value = settings.server_base_url || "";

  if (settings.source === "config") {
    badgeEl.textContent = "Config Override";
    badgeEl.className = "badge badge-blue";
    noticeEl.style.display = "block";
    noticeEl.textContent =
      `Active value is overridden by server configuration (RCIAM_SERVER__BASE_URL = ${settings.config_server_base_url}). Remove the static override to use the persisted database value.`;
  } else if (settings.source === "database") {
    badgeEl.textContent = "Database";
    badgeEl.className = "badge badge-green";
    noticeEl.style.display = "none";
  } else {
    badgeEl.textContent = "Unset";
    badgeEl.className = "badge badge-slate";
    noticeEl.style.display = "none";
  }
}

async function saveServerSettings() {
  const raw = document.getElementById("serverBaseUrlInput")?.value.trim() || "";
  try {
    const updated = await api("/settings", {
      method: "PUT",
      body: JSON.stringify({ server_base_url: raw || null }),
    });
    state.serverSettings = updated;
    renderServerSettings();
    const tenants = await api("/tenants");
    state.tenants = tenants;
    renderTenants();
    toast(
      updated.source === "config"
        ? "Server settings saved (static config override remains active)."
        : "Server settings saved."
    );
  } catch (err) {
    showError(err);
  }
}

async function clearServerBaseUrl() {
  const inputEl = document.getElementById("serverBaseUrlInput");
  if (inputEl) inputEl.value = "";
  await saveServerSettings();
}

function renderTenants() {
  document.getElementById("tenantsTable").innerHTML = state.tenants.map((t) => {
    const s = t.settings || {};
    const caps = [];
    if (s.dpop?.enabled) caps.push('<span class="badge badge-blue">DPoP</span>');
    if (s.par?.enabled) caps.push('<span class="badge badge-blue">PAR</span>');
    if (s.dcr?.enabled) caps.push('<span class="badge badge-green">DCR</span>');
    if (s.cimd?.enabled) caps.push('<span class="badge badge-amber">CIMD</span>');
    if ((s.allowed_grants || []).includes("urn:ietf:params:oauth:grant-type:token-exchange")) {
      caps.push('<span class="badge badge-slate">OBO</span>');
    }
    return `
    <tr>
      <td><code>${esc(t.slug)}</code></td>
      <td>${esc(t.display_name)}</td>
      <td><code>${esc(t.issuer)}</code></td>
      <td>${caps.join(" ") || "-"}</td>
      <td><code>${Object.keys(s.attributes || {}).length ? esc(JSON.stringify(s.attributes)) : "-"}</code></td>
      <td><span class="badge ${t.enabled ? "badge-green" : "badge-slate"}">${t.enabled ? "Enabled" : "Disabled"}</span></td>
      <td>${esc(formatDurationSecs(s.access_token_ttl_secs ?? 900))}</td>
      <td style="white-space:nowrap;">
        <button class="btn btn-secondary btn-sm" data-action="edit-tenant" data-slug="${esc(t.slug)}">Edit</button>
        <button class="btn btn-secondary btn-sm" data-action="export-config" data-format="yaml" data-slug="${esc(t.slug)}">YAML</button>
        <button class="btn btn-secondary btn-sm" data-action="export-config" data-format="json" data-slug="${esc(t.slug)}">JSON</button>
      </td>
    </tr>
  `;
  }).join("");
}

function renderClients() {
  const q = (document.getElementById("clientSearch").value || "").toLowerCase();
  const rows = state.clients.filter((c) => c.id.toLowerCase().includes(q) || c.name.toLowerCase().includes(q));
  document.getElementById("clientsTable").innerHTML = rows.map((c) => {
    const keyCount = c.jwks?.keys?.length || 0;
    const canRotateSecret = supportsClientSecretRotation(c);
    let authDetail;
    if (c.auth_method === "private_key_jwt") {
      authDetail = `<div><code>${esc(c.auth_method)}</code></div><div style="font-size:0.75rem;color:var(--muted);">${keyCount ? `${keyCount} JWK(s)` : ""}${keyCount && c.jwks_uri ? " · " : ""}${c.jwks_uri ? "jwks_uri" : ""}</div>`;
    } else if (canRotateSecret) {
      const effectivePolicy = c.effective_secret_rotation_policy || "manual";
      const scopeNote = c.secret_rotation_policy ? "override" : "tenant";
      const expDate = c.client_secret_expires_at ? new Date(c.client_secret_expires_at) : null;
      const nextDate = expDate && !Number.isNaN(expDate.getTime())
        ? ` · next ${expDate.toLocaleDateString()}`
        : "";
      authDetail = `<div><code>${esc(c.auth_method)}</code></div><div style="font-size:0.75rem;color:var(--muted);">Rotation: ${esc(formatSecretRotationPolicy(effectivePolicy))} (${scopeNote})${esc(nextDate)}</div>`;
    } else {
      authDetail = `<code>${esc(c.auth_method)}</code>`;
    }
    const resPol = c.resource_policy || { mode: "inherit_tenant_default", rules: [] };
    const modeLabel = (resPol.mode || "inherit_tenant_default").replace(/_/g, " ");
    const rulesHtml = (resPol.rules || []).length
      ? resPol.rules.map((r) => `<div><code>${esc(r.resource_identifier)}</code></div>`).join("")
      : "";
    const resources = `<div><span class="badge badge-slate">${esc(modeLabel)}</span></div>${rulesHtml}`;
    const flags = [
      `<span class="badge ${c.enabled ? "badge-green" : "badge-slate"}">${c.enabled ? "Enabled" : "Disabled"}</span>`,
    ];
    if (c.dpop_bound_access_tokens) flags.push('<span class="badge badge-blue">DPoP</span>');
    if (c.consent_required === false) flags.push('<span class="badge badge-amber">No Consent</span>');
    if (c.obo_policy && ((c.obo_policy.allowed_subject_clients || []).length || (c.obo_policy.allowed_audiences || []).length)) {
      flags.push('<span class="badge badge-slate">OBO</span>');
    }
    const authFlowLabel = c.auth_flow_slug
      ? `<span class="badge badge-blue">${esc(c.auth_flow_slug)}</span>`
      : `<span class="badge badge-slate">Tenant default</span>`;
    const supportsUserAssignments = (c.allowed_grants || []).some(
      (g) => g === "authorization_code" || g === "urn:ietf:params:oauth:grant-type:device_code"
    );
    const accessBtn = supportsUserAssignments
      ? `<button class="btn btn-secondary btn-sm" data-action="open-client-assignments" data-client-id="${esc(c.id)}">Access</button>`
      : "";
    const rotationBtn = canRotateSecret
      ? `<button class="btn btn-secondary btn-sm" data-action="open-client-secret-rotation" data-client-id="${esc(c.id)}">Secret Rotation</button>`
      : "";
    return `
    <tr>
      <td><code>${esc(c.id)}</code></td>
      <td>${esc(c.name)}</td>
      <td><span class="badge ${c.kind === "confidential" ? "badge-amber" : "badge-blue"}">${esc(c.kind)}</span></td>
      <td>${authDetail}</td>
      <td>${authFlowLabel}</td>
      <td>${c.allowed_grants.map((g) => `<code>${esc(g.replace("urn:ietf:params:oauth:grant-type:", ""))}</code>`).join(" ")}</td>
      <td><code>${esc(c.allowed_scopes || "-")}</code></td>
      <td>${resources}</td>
      <td>${c.redirect_uris.map((u) => `<div><code>${esc(u)}</code></div>`).join("") || "-"}</td>
      <td>${flags.join(" ")}</td>
      <td class="actions-col">${accessBtn}${rotationBtn}<button class="btn btn-secondary btn-sm" data-action="edit-client" data-client-id="${esc(c.id)}">Edit</button></td>
    </tr>
  `;
  }).join("");
}

function formatTags(tags) {
  if (!tags || typeof tags !== "object") return "";
  return Object.entries(tags)
    .map(([k, vals]) => `${k}=${(vals || []).join(",")}`)
    .join("\n");
}

function parseTags(raw) {
  const out = {};
  for (const line of (raw || "").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.includes("=")) continue;
    const idx = trimmed.indexOf("=");
    const key = trimmed.slice(0, idx).trim();
    const vals = trimmed.slice(idx + 1).split(",").map((s) => s.trim()).filter(Boolean);
    if (key && vals.length) out[key] = vals;
  }
  return out;
}

function renderTagBadges(tags) {
  const entries = Object.entries(tags || {});
  if (!entries.length) return "-";
  return entries
    .map(([k, vals]) => `<span class="badge badge-blue" style="margin-right:0.25rem;">${esc(k)}=${esc((vals || []).join(","))}</span>`)
    .join("");
}

function renderUsers() {
  const q = (document.getElementById("userSearch").value || "").toLowerCase();
  const rows = state.users.filter((u) => u.email.toLowerCase().includes(q) || (u.display_name || "").toLowerCase().includes(q));
  document.getElementById("usersTable").innerHTML = rows.map((u) => `
    <tr>
      <td><input type="checkbox" aria-label="Select ${esc(u.email)}"
        ${state.selectedUserIds.has(u.id) ? "checked" : ""}
        data-action="toggle-selected-user" data-user-id="${esc(u.id)}" /></td>
      <td><button type="button" class="link-btn" data-action="open-user-detail" data-user-id="${esc(u.id)}">${esc(u.email)}</button></td>
      <td>${esc(u.display_name || "-")}</td>
      <td>${(u.groups || []).map((g) => `<span class="badge badge-slate" style="margin-right:0.25rem;">${esc(g)}</span>`).join("") || "-"}</td>
      <td>${renderTagBadges(u.tags)}</td>
      <td><span class="badge ${u.email_verified ? "badge-green" : "badge-amber"}">${u.email_verified ? "Verified" : "Pending"}</span></td>
      <td><span class="badge ${u.enabled ? "badge-green" : "badge-slate"}">${u.enabled ? "Active" : "Disabled"}</span></td>
      <td><code>${esc(u.id)}</code></td>
      <td>
        <button class="btn btn-secondary btn-sm" data-action="edit-user" data-user-id="${esc(u.id)}">Edit</button>
        <button class="btn btn-secondary btn-sm" data-action="open-user-groups" data-user-id="${esc(u.id)}">Groups</button>
        <button class="btn btn-secondary btn-sm" data-action="open-user-tags" data-user-id="${esc(u.id)}">Tags</button>
      </td>
    </tr>
  `).join("");
}

function openUserDetail(userId) {
  state.selectedDetailUserId = userId;
  renderUserDetail();
  switchView("user-detail");
}

function openCurrentUserEdit() {
  if (state.selectedDetailUserId) openUserModal(state.selectedDetailUserId);
}

function openCurrentUserTags() {
  if (state.selectedDetailUserId) openUserTagsModal(state.selectedDetailUserId);
}

function openCurrentUserGroups() {
  if (state.selectedDetailUserId) openUserGroupsModal(state.selectedDetailUserId);
}

function renderUserDetail() {
  if (!state.selectedDetailUserId) return;
  const user = state.users.find((u) => u.id === state.selectedDetailUserId);
  if (!user) return;
  document.getElementById("udTitle").textContent = user.display_name || user.email;
  document.getElementById("udSubtitle").textContent = user.email;
  document.getElementById("udBadges").innerHTML = `
    <span class="badge ${user.email_verified ? "badge-green" : "badge-amber"}">${user.email_verified ? "Email Verified" : "Email Pending"}</span>
    <span class="badge ${user.enabled ? "badge-green" : "badge-slate"}">${user.enabled ? "Active" : "Disabled"}</span>
  `;
  document.getElementById("udCoreFields").innerHTML = `
    <dt>User ID</dt><dd><code>${esc(user.id)}</code></dd>
    <dt>Email</dt><dd>${esc(user.email)}</dd>
    <dt>Email Verified</dt><dd>${user.email_verified ? "Yes" : "No"}</dd>
    <dt>Display Name (name)</dt><dd>${esc(user.display_name || "—")}</dd>
    <dt>Account Enabled</dt><dd>${user.enabled ? "Yes" : "No"}</dd>
  `;
  const attrs = user.attributes && typeof user.attributes === "object" ? user.attributes : {};
  document.getElementById("udProfileAttrs").innerHTML = OIDC_PROFILE_ATTRIBUTE_KEYS
    .map((k) => `<dt>${esc(k)}</dt><dd>${attrs[k] != null && attrs[k] !== "" ? esc(String(attrs[k])) : "—"}</dd>`)
    .join("");
  const customEntries = Object.entries(attrs).filter(([k]) => !OIDC_PROFILE_ATTRIBUTE_KEYS.includes(k));
  document.getElementById("udCustomAttrs").innerHTML = customEntries.length
    ? `<dl class="kv-grid">${customEntries.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(typeof v === "object" ? JSON.stringify(v) : String(v))}</dd>`).join("")}</dl>`
    : `<span class="subtitle">No custom attributes set.</span>`;
  document.getElementById("udTags").innerHTML = renderTagBadges(user.tags);

  const memberGroupIds = new Set(user.group_ids || []);
  const memberGroups = state.groups.filter((g) => memberGroupIds.has(g.id));
  document.getElementById("udGroupCount").textContent = String(memberGroups.length);
  document.getElementById("udGroupChips").innerHTML = memberGroups.length
    ? memberGroups.map((g) => `
      <span class="chip-item">
        <button type="button" class="link-btn" data-action="open-group-detail" data-group-id="${esc(g.id)}">${esc(g.name)}</button>
        <button type="button" class="chip-remove" title="Remove from ${esc(g.name)}" aria-label="Remove from ${esc(g.name)}"
          data-action="remove-current-user-from-group" data-group-id="${esc(g.id)}">&times;</button>
      </span>
    `).join("")
    : `<span class="subtitle">Not a member of any groups yet.</span>`;

  const availableGroups = state.groups.filter((g) => !memberGroupIds.has(g.id));
  const selectEl = document.getElementById("udAddGroupSelect");
  if (!availableGroups.length) {
    selectEl.innerHTML = `<option value="">${state.groups.length ? "User belongs to all groups" : "No groups defined"}</option>`;
    selectEl.disabled = true;
  } else {
    selectEl.disabled = false;
    selectEl.innerHTML = availableGroups.map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join("");
  }
}

async function addCurrentUserToSelectedGroup() {
  if (!state.selectedDetailUserId) return;
  const user = state.users.find((u) => u.id === state.selectedDetailUserId);
  const groupId = document.getElementById("udAddGroupSelect").value;
  if (!user || !groupId) return;
  const nextGroupIds = Array.from(new Set([...(user.group_ids || []), groupId]));
  await api(`/users/${encodeURIComponent(user.id)}/groups`, {
    method: "PUT",
    body: JSON.stringify({ group_ids: nextGroupIds }),
  });
  toast("User added to group.");
  await refreshAll();
}

async function removeCurrentUserFromGroup(groupId) {
  if (!state.selectedDetailUserId) return;
  const user = state.users.find((u) => u.id === state.selectedDetailUserId);
  if (!user) return;
  const nextGroupIds = (user.group_ids || []).filter((id) => id !== groupId);
  await api(`/users/${encodeURIComponent(user.id)}/groups`, {
    method: "PUT",
    body: JSON.stringify({ group_ids: nextGroupIds }),
  });
  toast("User removed from group.");
  await refreshAll();
}

function toggleSelectedUser(userId, selected) {
  if (selected) state.selectedUserIds.add(userId);
  else state.selectedUserIds.delete(userId);
}

function openBatchUserTagsModal() {
  const count = state.selectedUserIds.size;
  document.getElementById("batchUserTagsCount").textContent =
    count ? `${count} user${count === 1 ? "" : "s"} selected. Applying tags replaces each selected user's current tags.` :
      "No users selected.";
  document.getElementById("batchUserTagsInput").value = "";
  openModal("batchUserTagsModal");
}

async function applyBatchUserTags() {
  const ids = Array.from(state.selectedUserIds);
  if (!ids.length) {
    toast("Select at least one user first.", true);
    return;
  }
  const tags = parseTags(document.getElementById("batchUserTagsInput").value);
  const outcomes = [];
  for (const userId of ids) {
    try {
      await api(`/users/${encodeURIComponent(userId)}/tags`, {
        method: "PUT",
        body: JSON.stringify({ tags }),
      });
      outcomes.push({ userId, ok: true });
    } catch (error) {
      outcomes.push({ userId, ok: false, error });
    }
  }
  const failures = outcomes.filter((outcome) => !outcome.ok);
  state.selectedUserIds.clear();
  closeModal("batchUserTagsModal");
  await refreshAll();
  if (failures.length) {
    toast(`${outcomes.length - failures.length} updated; ${failures.length} failed.`, true);
  } else {
    toast(`${outcomes.length} user${outcomes.length === 1 ? "" : "s"} updated.`);
  }
}

function openUserTagsModal(userId) {
  const user = state.users.find((u) => u.id === userId);
  if (!user) return;
  state.editingUserTagsId = userId;
  document.getElementById("utUserEmail").textContent = user.email;
  document.getElementById("utInput").value = formatTags(user.tags);
  openModal("userTagsModal");
}

async function submitUserTags() {
  if (!state.editingUserTagsId) return;
  const tags = parseTags(document.getElementById("utInput").value);
  await api(`/users/${state.editingUserTagsId}/tags`, {
    method: "PUT",
    body: JSON.stringify({ tags }),
  });
  closeModal("userTagsModal");
  toast("User tags updated.");
  await refreshAll();
}

function renderGroups() {
  document.getElementById("groupsTable").innerHTML = state.groups.map((g) => {
    const count = typeof g.member_count === "number"
      ? g.member_count
      : state.users.filter((u) => (u.group_ids || []).includes(g.id)).length;
    return `
    <tr>
      <td><button type="button" class="link-btn" data-action="open-group-detail" data-group-id="${esc(g.id)}">${esc(g.name)}</button></td>
      <td>${esc(g.description || "-")}</td>
      <td><span class="badge badge-blue">${count}</span></td>
      <td><code>${esc(g.id)}</code></td>
      <td><button class="btn btn-secondary btn-sm" data-action="open-group-detail" data-group-id="${esc(g.id)}">Details</button></td>
    </tr>
  `;
  }).join("");
}

function openGroupDetail(groupId) {
  state.selectedDetailGroupId = groupId;
  const searchEl = document.getElementById("gdUserSearch");
  if (searchEl) searchEl.value = "";
  renderGroupDetail();
  switchView("group-detail");
}

function renderGroupDetail() {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  const members = state.users.filter((u) => (u.group_ids || []).includes(group.id));
  document.getElementById("gdTitle").textContent = group.name;
  document.getElementById("gdSubtitle").textContent = group.description || "No description";
  document.getElementById("gdMemberCountBadge").textContent = `${members.length} member${members.length === 1 ? "" : "s"}`;
  document.getElementById("gdMeta").innerHTML = `
    <dt>Group ID</dt><dd><code>${esc(group.id)}</code></dd>
    <dt>Name</dt><dd>${esc(group.name)}</dd>
    <dt>Description</dt><dd>${esc(group.description || "—")}</dd>
    <dt>Members</dt><dd>${members.length}</dd>
  `;
  document.getElementById("gdMembersTable").innerHTML = members.length
    ? members.map((u) => `
      <tr>
        <td><button type="button" class="link-btn" data-action="open-user-detail" data-user-id="${esc(u.id)}">${esc(u.email)}</button></td>
        <td>${esc(u.display_name || "-")}</td>
        <td><span class="badge ${u.enabled ? "badge-green" : "badge-slate"}">${u.enabled ? "Active" : "Disabled"}</span></td>
        <td><code>${esc(u.id)}</code></td>
        <td>
          <button class="btn btn-secondary btn-sm" data-action="open-user-detail" data-user-id="${esc(u.id)}">View</button>
          <button class="btn btn-secondary btn-sm" data-action="remove-user-from-current-group" data-user-id="${esc(u.id)}">Remove</button>
        </td>
      </tr>
    `).join("")
    : `<tr><td colspan="5" class="subtitle" style="text-align:center;">No users in this group yet.</td></tr>`;
  renderGroupDetailAvailableUsers();
}

function renderGroupDetailAvailableUsers() {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  const q = (document.getElementById("gdUserSearch")?.value || "").toLowerCase();
  const available = state.users.filter((u) =>
    !(u.group_ids || []).includes(group.id) &&
    (u.email.toLowerCase().includes(q) || (u.display_name || "").toLowerCase().includes(q))
  );
  const container = document.getElementById("gdAvailableUsers");
  if (!available.length) {
    container.innerHTML = `<span class="subtitle">${q ? "No matching users available to add." : "All tenant users are already members of this group."}</span>`;
    return;
  }
  container.innerHTML = available.map((u) => `
    <label class="checkbox-item">
      <input type="checkbox" value="${esc(u.id)}" />
      <span>${esc(u.email)}${u.display_name ? ` <span class="subtitle">(${esc(u.display_name)})</span>` : ""}</span>
    </label>
  `).join("");
}

async function addSelectedUsersToCurrentGroup() {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  const selectedIds = Array.from(document.querySelectorAll("#gdAvailableUsers input[type=checkbox]:checked")).map((cb) => cb.value);
  if (!selectedIds.length) {
    toast("Select at least one user to add.", true);
    return;
  }
  const existingIds = state.users.filter((u) => (u.group_ids || []).includes(group.id)).map((u) => u.id);
  const nextUserIds = Array.from(new Set([...existingIds, ...selectedIds]));
  await api(`/groups/${encodeURIComponent(group.id)}/members`, {
    method: "PUT",
    body: JSON.stringify({ user_ids: nextUserIds }),
  });
  toast(`${selectedIds.length} user${selectedIds.length === 1 ? "" : "s"} added to ${group.name}.`);
  await refreshAll();
}

async function removeUserFromCurrentGroup(userId) {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  const nextUserIds = state.users
    .filter((u) => (u.group_ids || []).includes(group.id) && u.id !== userId)
    .map((u) => u.id);
  await api(`/groups/${encodeURIComponent(group.id)}/members`, {
    method: "PUT",
    body: JSON.stringify({ user_ids: nextUserIds }),
  });
  toast(`User removed from ${group.name}.`);
  await refreshAll();
}

function openGroupModal() {
  document.getElementById("gName").value = "";
  document.getElementById("gDesc").value = "";
  openModal("groupModal");
}

async function submitGroup() {
  const name = document.getElementById("gName").value.trim();
  const description = document.getElementById("gDesc").value.trim() || null;
  if (!name) { toast("Group name is required."); return; }
  await api("/groups", { method: "POST", body: JSON.stringify({ name, description }) });
  closeModal("groupModal");
  toast("Group created.");
  await refreshAll();
}

function openUserGroupsModal(userId) {
  const user = state.users.find((u) => u.id === userId);
  if (!user) return;
  state.editingUserGroupsId = userId;
  document.getElementById("ugUserEmail").textContent = user.email;
  const selected = new Set(user.group_ids || []);
  const container = document.getElementById("ugList");
  if (!state.groups.length) {
    container.innerHTML = `<span class="subtitle">No groups defined for this tenant yet.</span>`;
  } else {
    container.innerHTML = state.groups.map((g) => `
      <label class="checkbox-item">
        <input type="checkbox" value="${esc(g.id)}" ${selected.has(g.id) ? "checked" : ""} /> ${esc(g.name)}
      </label>
    `).join("");
  }
  openModal("userGroupsModal");
}

async function submitUserGroups() {
  if (!state.editingUserGroupsId) return;
  const group_ids = Array.from(document.querySelectorAll("#ugList input[type=checkbox]:checked")).map((cb) => cb.value);
  await api(`/users/${state.editingUserGroupsId}/groups`, {
    method: "PUT",
    body: JSON.stringify({ group_ids }),
  });
  closeModal("userGroupsModal");
  toast("User groups updated.");
  await refreshAll();
}

async function openClientAssignmentsModal(clientId) {
  state.editingClientAssignmentsId = clientId;
  document.getElementById("caClientId").textContent = clientId;
  const current = await api(`/clients/${encodeURIComponent(clientId)}/assignments`);
  const selectedUsers = new Set(current.user_ids || []);
  const selectedGroups = new Set(current.group_ids || []);

  const groupsEl = document.getElementById("caGroupsList");
  if (!state.groups.length) {
    groupsEl.innerHTML = `<span class="subtitle">No groups defined for this tenant yet.</span>`;
  } else {
    groupsEl.innerHTML = state.groups.map((g) => `
      <label class="checkbox-item">
        <input type="checkbox" value="${esc(g.id)}" ${selectedGroups.has(g.id) ? "checked" : ""} /> ${esc(g.name)}
      </label>
    `).join("");
  }

  const usersEl = document.getElementById("caUsersList");
  if (!state.users.length) {
    usersEl.innerHTML = `<span class="subtitle">No local users defined for this tenant yet.</span>`;
  } else {
    usersEl.innerHTML = state.users.map((u) => `
      <label class="checkbox-item">
        <input type="checkbox" value="${esc(u.id)}" ${selectedUsers.has(u.id) ? "checked" : ""} /> ${esc(u.email)}
      </label>
    `).join("");
  }

  openModal("clientAssignmentsModal");
}

function clearClientAssignments() {
  document.querySelectorAll("#caGroupsList input[type=checkbox], #caUsersList input[type=checkbox]")
    .forEach((cb) => { cb.checked = false; });
}

async function submitClientAssignments() {
  if (!state.editingClientAssignmentsId) return;
  const group_ids = Array.from(document.querySelectorAll("#caGroupsList input[type=checkbox]:checked")).map((cb) => cb.value);
  const user_ids = Array.from(document.querySelectorAll("#caUsersList input[type=checkbox]:checked")).map((cb) => cb.value);
  await api(`/clients/${encodeURIComponent(state.editingClientAssignmentsId)}/assignments`, {
    method: "PUT",
    body: JSON.stringify({ user_ids, group_ids }),
  });
  closeModal("clientAssignmentsModal");
  toast("Client access assignments updated.");
}

function populateClientSecretRotationModal(status) {
  state.activeClientSecretRotationStatus = status;
  document.getElementById("csrClientId").textContent = status.client_id;
  document.getElementById("csrEffectivePolicy").textContent =
    `${formatSecretRotationPolicy(status.effective_policy)} (${status.policy ? "client override" : "inherited from tenant"})`;
  const effectiveEmail = status.effective_admin_email;
  document.getElementById("csrEffectiveAdminEmail").textContent = effectiveEmail
    ? `${effectiveEmail}${status.admin_email ? "" : " (inherited from tenant)"}`
    : "None configured";
  document.getElementById("csrLastRotated").textContent = formatIsoTimestampText(status.client_secret_rotated_at);
  document.getElementById("csrNextRotation").textContent = status.next_rotation_at
    ? formatIsoTimestampText(status.next_rotation_at)
    : "Manual / not scheduled";
  document.getElementById("csrPrevSecretExpires").textContent = status.previous_secret_expires_at
    ? formatIsoTimestampText(status.previous_secret_expires_at)
    : "No active grace period";
  document.getElementById("csrNotifiedAt").textContent = formatIsoTimestampText(status.rotation_notified_at);

  updateInheritPolicyOptionLabel("csrPolicy");
  document.getElementById("csrPolicy").value = status.policy || "";
  document.getElementById("csrAdminEmail").value = status.admin_email || "";
  document.getElementById("csrWebhookUrl").value = status.webhook_url || "";
  clearDurationInputError(document.getElementById("csrWebhookUrl"));
  const secretEl = document.getElementById("csrWebhookSecret");
  secretEl.value = "";
  secretEl.placeholder = status.webhook_has_secret
    ? "Configured (leave blank to keep existing)"
    : "Optional HMAC-SHA256 signing secret";
  document.getElementById("csrWebhookSecretBadge").style.display = status.webhook_has_secret ? "inline-block" : "none";
  document.getElementById("csrClearWebhookSecretWrap").style.display = status.webhook_has_secret ? "flex" : "none";
  document.getElementById("csrClearWebhookSecret").checked = false;
  document.getElementById("csrDeleteWebhookBtn").style.display = status.webhook_url ? "inline-block" : "none";

  const graceSecs = state.settings?.client_secret_rotation?.grace_period_secs ?? 86400;
  const graceDesc = graceSecs === 0
    ? "0s (previous secret is invalidated immediately)"
    : `${formatDuration(graceSecs)} (previous secret remains valid during the grace period)`;
  document.getElementById("csrRotateDescription").textContent =
    `Generate a new client secret immediately and notify any configured admin email and webhook. Tenant grace period: ${graceDesc}.`;
}

async function openClientSecretRotationModal(clientId) {
  state.editingClientSecretRotationId = clientId;
  clearRotatedClientSecret();
  hideRotateClientSecretConfirm();
  try {
    const status = await api(`/clients/${encodeURIComponent(clientId)}/secret-rotation`);
    populateClientSecretRotationModal(status);
    openModal("clientSecretRotationModal");
  } catch (err) {
    showError(err);
  }
}

async function saveClientSecretRotation() {
  const id = state.editingClientSecretRotationId;
  if (!id) return;
  if (!validateWebhookSecretRequiresUrl("csrWebhookUrl", "csrWebhookSecret", "Rotation webhook URL")) {
    return;
  }
  const saveBtn = document.getElementById("csrSaveBtn");
  saveBtn.disabled = true;
  saveBtn.textContent = "Saving...";
  try {
    const policyVal = document.getElementById("csrPolicy").value;
    const adminEmail = document.getElementById("csrAdminEmail").value.trim();
    const webhookUrl = document.getElementById("csrWebhookUrl").value.trim();
    const webhookSecret = document.getElementById("csrWebhookSecret").value;
    const clearWebhookSecret = document.getElementById("csrClearWebhookSecret").checked;
    const payload = {
      policy: policyVal || null,
      admin_email: adminEmail || null,
      webhook_url: webhookUrl || null,
    };
    if (webhookSecret) {
      payload.webhook_secret = webhookSecret;
    } else if (clearWebhookSecret) {
      payload.webhook_secret = null;
    }
    const updated = await api(`/clients/${encodeURIComponent(id)}/secret-rotation`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    populateClientSecretRotationModal(updated);
    await refreshAll();
    toast("Client secret rotation settings updated.");
  } catch (err) {
    showError(err);
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = "Save Rotation Config";
  }
}

async function deleteClientSecretWebhook() {
  const id = state.editingClientSecretRotationId;
  if (!id) return;
  const btn = document.getElementById("csrDeleteWebhookBtn");
  btn.disabled = true;
  btn.textContent = "Unregistering...";
  try {
    await api(`/clients/${encodeURIComponent(id)}/secret-rotation/webhook`, {
      method: "DELETE",
    });
    const refreshed = await api(`/clients/${encodeURIComponent(id)}/secret-rotation`);
    populateClientSecretRotationModal(refreshed);
    await refreshAll();
    toast("Rotation webhook unregistered.");
  } catch (err) {
    showError(err);
  } finally {
    btn.disabled = false;
    btn.textContent = "Unregister Webhook";
  }
}

function showRotateClientSecretConfirm() {
  document.getElementById("csrRotateConfirmBox").style.display = "block";
  document.getElementById("csrStartRotateBtn").style.display = "none";
}

function hideRotateClientSecretConfirm() {
  const box = document.getElementById("csrRotateConfirmBox");
  const btn = document.getElementById("csrStartRotateBtn");
  if (box) box.style.display = "none";
  if (btn) btn.style.display = "inline-block";
}

function clearRotatedClientSecret() {
  state.lastRotatedClientSecret = null;
  const valEl = document.getElementById("csrNewSecretValue");
  const metaEl = document.getElementById("csrRotatedSecretMeta");
  const boxEl = document.getElementById("csrRotatedSecretBox");
  if (valEl) valEl.value = "";
  if (metaEl) metaEl.textContent = "";
  if (boxEl) boxEl.style.display = "none";
}

async function confirmRotateClientSecret() {
  const id = state.editingClientSecretRotationId;
  if (!id) return;
  const btn = document.getElementById("csrConfirmRotateBtn");
  btn.disabled = true;
  btn.textContent = "Rotating...";
  try {
    const res = await api(`/clients/${encodeURIComponent(id)}/rotate-secret`, {
      method: "POST",
    });
    hideRotateClientSecretConfirm();
    state.lastRotatedClientSecret = res.client_secret;
    document.getElementById("csrNewSecretValue").value = res.client_secret;
    const parts = [
      `Rotated at: ${formatIsoTimestampText(res.rotated_at)}`,
      res.previous_secret_expires_at
        ? `Previous secret expires: ${formatIsoTimestampText(res.previous_secret_expires_at)}`
        : "Previous secret invalidated immediately",
      res.next_rotation_at
        ? `Next rotation: ${formatIsoTimestampText(res.next_rotation_at)}`
        : "Next rotation: manual",
      `Email notified: ${res.email_notified ? "Yes" : "No"}`,
      `Webhook dispatched: ${res.webhook_dispatched ? "Yes" : "No"}`,
    ];
    document.getElementById("csrRotatedSecretMeta").textContent = parts.join(" · ");
    document.getElementById("csrRotatedSecretBox").style.display = "block";
    toast("Client secret rotated. Copy the new secret now.");
    try {
      const refreshed = await api(`/clients/${encodeURIComponent(id)}/secret-rotation`);
      populateClientSecretRotationModal(refreshed);
      await refreshAll();
    } catch (refreshErr) {
      showError(refreshErr);
    }
  } catch (err) {
    showError(err);
  } finally {
    btn.disabled = false;
    btn.textContent = "Confirm Rotation";
  }
}

async function copyRotatedClientSecret() {
  const secret = state.lastRotatedClientSecret;
  if (!secret) {
    toast("No rotated client secret available.", true);
    return;
  }
  try {
    await navigator.clipboard.writeText(secret);
    toast("Client secret copied to clipboard.");
  } catch {
    const el = document.getElementById("csrNewSecretValue");
    el.select();
    toast("Select and copy the client secret above.", true);
  }
}

function formatSessionTs(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? esc(iso) : d.toLocaleString();
}

async function loadSessions() {
  state.sessions = await api("/sessions").catch(() => []);
  renderSessions();
}

function renderSessions() {
  const summaryEl = document.getElementById("sessionPolicySummary");
  if (summaryEl && state.settings) {
    const sp = state.settings.session_policy || {};
    const maxTtl = sp.max_ttl_secs ?? 43200;
    const idle = sp.inactivity_timeout_secs ? formatDurationSecs(sp.inactivity_timeout_secs) : "Disabled";
    summaryEl.innerHTML = `Max TTL: <strong>${esc(formatDurationSecs(maxTtl))}</strong> &nbsp;|&nbsp; Inactivity Timeout: <strong>${esc(idle)}</strong> &nbsp;|&nbsp; Active Sessions: <strong>${esc(state.sessions.length)}</strong>`;
  }
  const tbody = document.getElementById("sessionsTable");
  if (!tbody) return;
  const q = (document.getElementById("sessionSearch")?.value || "").toLowerCase();
  const rows = (state.sessions || []).filter((s) =>
    !q
    || (s.user_email || "").toLowerCase().includes(q)
    || (s.user_display_name || "").toLowerCase().includes(q)
    || s.id.toLowerCase().includes(q)
  );
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="color:var(--muted);text-align:center;">No active sessions</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map((s) => `
    <tr>
      <td>
        <div><strong>${esc(s.user_email || s.user_id)}</strong></div>
        ${s.user_display_name ? `<div style="font-size:0.8rem;color:var(--muted);">${esc(s.user_display_name)}</div>` : ""}
      </td>
      <td><code title="${esc(s.id)}">${esc(s.id.slice(0, 8))}…</code></td>
      <td>${(s.amr || []).map((a) => `<span class="badge">${esc(a)}</span>`).join(" ") || "—"}</td>
      <td>${formatSessionTs(s.last_activity_at)}</td>
      <td>${formatSessionTs(s.expires_at)}</td>
      <td>${s.idle_expires_at ? formatSessionTs(s.idle_expires_at) : `<span style="color:var(--muted);">None</span>`}</td>
      <td style="white-space:nowrap;">
        <button class="btn btn-secondary btn-sm" data-action="extend-session" data-session-id="${esc(s.id)}">Extend</button>
        <button class="btn btn-danger btn-sm" data-action="revoke-session" data-session-id="${esc(s.id)}">Revoke</button>
      </td>
    </tr>
  `).join("");
}

async function extendSession(sessionId) {
  const secs = Number(document.getElementById("sessionExtendSecs")?.value) || 3600;
  await api(`/sessions/${encodeURIComponent(sessionId)}/extend`, {
    method: "POST",
    body: JSON.stringify({ extend_by_secs: secs }),
  });
  toast(`Session extended by ${formatDurationSecs(secs)}.`);
  await loadSessions();
}

async function revokeSession(sessionId) {
  await api(`/sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE" });
  toast("Session revoked and linked refresh tokens invalidated.");
  await loadSessions();
}

function renderKeys() {
  document.getElementById("keysTable").innerHTML = state.keys.map((k) => `
    <tr>
      <td><code>${esc(k.id)}</code></td>
      <td><code>${esc(k.algorithm)}</code></td>
      <td><span class="badge ${k.status === "active" ? "badge-green" : "badge-amber"}">${esc(k.status)}</span></td>
      <td>${esc(formatSessionTs(k.created_at))}</td>
      <td>${k.retires_at ? esc(formatSessionTs(k.retires_at)) : "-"}</td>
      <td>${k.status === "active" ? `<button class="btn btn-secondary btn-sm" data-action="deactivate-key" data-key-id="${esc(k.id)}">Deactivate</button>` : "-"}</td>
    </tr>
  `).join("");

  const jwtClients = state.clients.filter((c) => c.auth_method === "private_key_jwt");
  const clientKeysTbody = document.getElementById("clientCredentialKeysTable");
  if (!jwtClients.length) {
    clientKeysTbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">No clients configured with <code>private_key_jwt</code>.</td></tr>`;
    return;
  }
  clientKeysTbody.innerHTML = jwtClients.map((c) => {
    const keys = Array.isArray(c.jwks?.keys) ? c.jwks.keys : [];
    const keyBadges = keys.length
      ? keys.map((k) => {
        const alg = k.alg || k.crv || k.kty || "JWK";
        return `<div><code>${esc(k.kid || "(no kid)")}</code> <span class="badge badge-slate">${esc(alg)}</span></div>`;
      }).join("")
      : `<span style="color:var(--muted);">-</span>`;
    return `
      <tr>
        <td><code>${esc(c.id)}</code></td>
        <td>${esc(c.name)}</td>
        <td>${keyBadges}</td>
        <td>${c.jwks_uri ? `<code>${esc(c.jwks_uri)}</code>` : "-"}</td>
        <td><button class="btn btn-secondary btn-sm" data-action="edit-client" data-client-id="${esc(c.id)}">Manage Keys</button></td>
      </tr>
    `;
  }).join("");
}

function renderIdps() {
  const tbody = document.getElementById("idpsTable");
  if (!tbody) return;
  if (!state.idps.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="color:var(--muted);">No external identity providers configured yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = state.idps.map((i) => {
    const protoPath = i.protocol === "saml2" ? "saml" : "oidc";
    const mappingCount = (i.attribute_mapping || []).length;
    const mappingBadge = mappingCount
      ? ` <span class="badge badge-slate" title="${mappingCount} attribute mapping rule(s)">${mappingCount} map${mappingCount === 1 ? "" : "s"}</span>`
      : "";
    return `
    <tr>
      <td><code>${esc(i.slug)}</code></td>
      <td>${esc(i.display_name)}${mappingBadge}</td>
      <td><span class="badge badge-blue">${esc((i.protocol || "").toUpperCase())}</span></td>
      <td>${renderTagBadges(i.tags)}</td>
      <td><span class="badge ${i.enabled ? "badge-green" : "badge-slate"}">${i.enabled ? "Enabled" : "Disabled"}</span></td>
      <td><code>/t/${esc(state.tenant)}/federation/${protoPath}/${esc(i.slug)}/login</code></td>
      <td style="white-space:nowrap;">
        <button class="btn btn-secondary btn-sm" data-action="open-idp-dry-run" data-slug="${esc(i.slug)}">Dry Run</button>
        <button class="btn btn-secondary btn-sm" data-action="edit-idp" data-slug="${esc(i.slug)}">Edit</button>
      </td>
    </tr>
  `;
  }).join("");
}

function renderPolicy() {
  if (!state.settings) return;
  const setDurationField = (id, value, unit = "s") => {
    const el = document.getElementById(id);
    if (!el) return;
    el.value = value === null || value === undefined
      ? ""
      : (unit === "ms" ? formatDurationMs(value) : formatDurationSecs(value));
    clearDurationInputError(el);
  };
  setDurationField("polAccessTtl", state.settings.access_token_ttl_secs ?? 900);
  setDurationField("polIdTtl", state.settings.id_token_ttl_secs ?? 900);
  setDurationField("polRefreshTtl", state.settings.refresh_token_ttl_secs ?? 86400 * 30);
  setDurationField("polKeyGrace", state.settings.key_grace_period_secs ?? 86400);
  const sp = state.settings.session_policy || {};
  setDurationField("polSessionMaxTtl", sp.max_ttl_secs ?? 43200);
  setDurationField("polSessionInactivity", sp.inactivity_timeout_secs ?? null);
  document.getElementById("polRequirePkce").checked = state.settings.require_pkce_for_public_clients;
  document.getElementById("polGroupsAccess").checked = state.settings.include_groups_in_access_token ?? true;
  document.getElementById("polGroupsId").checked = state.settings.include_groups_in_id_token ?? true;
  renderGrantCheckboxes("polGrantsGrid", state.settings.allowed_grants || []);

  const cimd = state.settings.cimd || {};
  document.getElementById("polCimdEnabled").checked = cimd.enabled ?? true;
  document.getElementById("polCimdBlockPrivate").checked = cimd.block_private_networks ?? true;
  document.getElementById("polCimdAllowedDomains").value = (cimd.allowed_domains || []).join(", ");
  document.getElementById("polCimdBlockedDomains").value = (cimd.blocked_domains || []).join(", ");
  document.getElementById("polCimdAllowedScopes").value = (cimd.allowed_scopes || []).join(" ");
  document.getElementById("polCimdBlockedScopes").value =
    (cimd.blocked_scopes || ["rciam:admin", "rciam:admin:global", "rciam:dcr"]).join(" ");
  renderGrantCheckboxes("polCimdGrantsGrid", cimd.allowed_grants || []);
  document.getElementById("polCimdRequireJwtObo").checked = cimd.require_private_key_jwt_for_obo ?? true;
  const cimdRes = cimd.resource_policy || {};
  document.getElementById("polCimdResDefault").value = cimdRes.default_access || "deny_all";
  document.getElementById("polCimdResHonorDoc").checked = cimdRes.honor_document_resources ?? true;
  document.getElementById("polCimdResAllowed").value = (cimdRes.allowed_resources || []).join(", ");
  document.getElementById("polCimdResBlocked").value = (cimdRes.blocked_resources || []).join(", ");

  const te = state.settings.token_exchange || {};
  document.getElementById("polTeEnabled").checked = te.enabled ?? true;
  document.getElementById("polTeDownscope").checked = te.require_scope_downscoping ?? true;
  document.getElementById("polTeAllowImpersonation").checked = te.allow_impersonation ?? false;
  document.getElementById("polTeRequireActorToken").checked = te.require_actor_token ?? false;
  document.getElementById("polTeMaxDepth").value = te.max_delegation_depth ?? 3;
  setDurationField("polTeMaxTtl", te.max_ttl_secs ?? 300);
  document.getElementById("polTeBlockedScopes").value =
    (te.blocked_scopes || ["rciam:admin", "rciam:admin:global", "offline_access"]).join(" ");
  document.getElementById("polTeAllowedAudiences").value = (te.allowed_audiences || []).join(", ");

  const dpop = state.settings.dpop || {};
  document.getElementById("polDpopEnabled").checked = dpop.enabled ?? true;
  document.getElementById("polDpopRequirePublic").checked = dpop.require_dpop_for_public_clients ?? false;
  document.getElementById("polDpopRequireNonce").checked = dpop.require_nonce ?? false;
  setDurationField("polDpopMaxAge", dpop.proof_max_age_secs ?? 60);
  document.getElementById("polDpopAlgs").value = (dpop.allowed_algs || ["ES256", "ES384", "EdDSA", "RS256"]).join(" ");

  const par = state.settings.par || {};
  document.getElementById("polParEnabled").checked = par.enabled ?? true;
  document.getElementById("polParRequire").checked = par.require_pushed_authorization_requests ?? false;
  setDurationField("polParTtl", par.request_uri_ttl_secs ?? 90);

  const csr = state.settings.client_secret_rotation || {};
  document.getElementById("polSecRotPolicy").value = csr.policy || "manual";
  setDurationField("polSecRotGrace", csr.grace_period_secs ?? 86400);
  document.getElementById("polSecRotAdminEmail").value = csr.default_admin_email || "";
  document.getElementById("polSecRotWebhookUrl").value = csr.default_webhook_url || "";
  clearDurationInputError(document.getElementById("polSecRotWebhookUrl"));
  const csrSecretInput = document.getElementById("polSecRotWebhookSecret");
  csrSecretInput.value = "";
  csrSecretInput.placeholder = csr.default_webhook_has_secret
    ? "Configured (leave blank to keep existing)"
    : "Optional HMAC-SHA256 signing secret";
  document.getElementById("polSecRotWebhookSecretBadge").style.display = csr.default_webhook_has_secret ? "inline-block" : "none";
  document.getElementById("polSecRotClearSecretWrap").style.display = csr.default_webhook_has_secret ? "flex" : "none";
  document.getElementById("polSecRotClearSecret").checked = false;

  const resPolicy = state.settings.resource_policy || {};
  document.getElementById("polResRequireRegistered").checked = resPolicy.require_registered_resources ?? true;
  document.getElementById("polResDefaultAccess").value = resPolicy.default_client_access || "deny_by_default";

  const dcr = state.settings.dcr || {};
  document.getElementById("polDcrEnabled").checked = dcr.enabled ?? false;
  document.getElementById("polDcrRequireIat").checked = dcr.require_initial_access_token ?? true;
  document.getElementById("polDcrDefaultConsent").checked = dcr.default_consent_required ?? true;
  document.getElementById("polDcrRequireHttpsRedirect").checked = dcr.require_https_redirect_uris ?? false;
  document.getElementById("polDcrIatScope").value = dcr.required_initial_access_scope ?? "rciam:dcr";
  document.getElementById("polDcrAllowedAuthMethods").value = (dcr.allowed_auth_methods || ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"]).join(" ");
  document.getElementById("polDcrAllowedGrants").value = (dcr.allowed_grants || ["authorization_code", "refresh_token"]).join(" ");
  document.getElementById("polDcrBlockedScopes").value = (dcr.blocked_scopes || ["rciam:admin", "rciam:admin:global"]).join(" ");
  document.getElementById("polDcrAllowedScopes").value = (dcr.allowed_scopes || []).join(" ");
  const dcrRes = dcr.resource_policy || {};
  document.getElementById("polDcrResDefault").value = dcrRes.default_access || "deny_all";
  document.getElementById("polDcrResAllowed").value = (dcrRes.allowed_resources || []).join(", ");
  document.getElementById("polDcrResDefaultResources").value = (dcrRes.default_resources || []).join(", ");
  document.getElementById("polDcrResBlocked").value = (dcrRes.blocked_resources || []).join(", ");
  document.getElementById("polDcrSoftwareJwks").value = dcr.trusted_software_statement_jwks
    ? JSON.stringify(dcr.trusted_software_statement_jwks, null, 2)
    : "";

  const reg = state.settings.self_registration || {};
  document.getElementById("polRegEnabled").checked = reg.enabled ?? false;
  document.getElementById("polRegRequireEmailVerif").checked = reg.require_email_verification ?? true;
  document.getElementById("polRegAllowedDomains").value = (reg.allowed_email_domains || []).join(", ");
  document.getElementById("polRegBlockedDomains").value = (reg.blocked_email_domains || []).join(", ");
  document.getElementById("polRegAllowedCidrs").value = (reg.allowed_ip_cidrs || []).join(", ");
  document.getElementById("polRegBlockedCidrs").value = (reg.blocked_ip_cidrs || []).join(", ");
  document.getElementById("polRegDefaultGroups").value = (reg.default_groups || []).join(", ");
  setDurationField("polRegVerifTtl", reg.verification_token_ttl_secs ?? 86400);
  document.getElementById("polRegRateMax").value = reg.rate_limit_max_requests ?? 10;
  setDurationField("polRegRateWindow", reg.rate_limit_window_secs ?? 300);
  const regCap = reg.captcha || {};
  document.getElementById("polRegCaptchaEnabled").checked = regCap.enabled ?? false;
  document.getElementById("polRegCaptchaProvider").value = regCap.provider || "builtin";
  document.getElementById("polRegCaptchaSiteKey").value = regCap.site_key || "";
  const regCapSecretEl = document.getElementById("polRegCaptchaSecretKey");
  const regCapSecretConfigured = Boolean(regCap.secret_key_configured);
  regCapSecretEl.value = "";
  regCapSecretEl.placeholder = regCapSecretConfigured
    ? "Configured (leave blank to keep existing)"
    : "secret-key";
  const regCapSecretBadge = document.getElementById("polRegCaptchaSecretKeyBadge");
  if (regCapSecretBadge) {
    regCapSecretBadge.style.display = regCapSecretConfigured ? "inline-block" : "none";
  }
  const regBot = reg.bot_detection || {};
  document.getElementById("polRegBotHoneypot").checked = regBot.honeypot_enabled ?? true;
  setDurationField("polRegBotMinSecs", regBot.min_submit_secs ?? 2);
  document.getElementById("polRegBotUa").checked = regBot.block_suspicious_user_agents ?? true;

  const pw = state.settings.password_policy || {};
  document.getElementById("polPwMinLen").value = pw.min_length ?? 8;
  document.getElementById("polPwMaxLen").value = pw.max_length ?? 128;
  document.getElementById("polPwUpper").checked = pw.require_uppercase ?? true;
  document.getElementById("polPwLower").checked = pw.require_lowercase ?? true;
  document.getElementById("polPwDigit").checked = pw.require_digit ?? true;
  document.getElementById("polPwSpecial").checked = pw.require_special ?? true;
  document.getElementById("polPwNoEmail").checked = pw.disallow_email_substring ?? true;
  document.getElementById("polPwForbidden").value = (pw.forbidden_passwords || []).join(", ");

  document.getElementById("polTenantAttrs").value = JSON.stringify(state.settings.attributes || {}, null, 2);

  renderBranding(state.settings.branding || {});
  renderScopes();
}

function renderScopes() {
  const globalScopes = state.globalScopes || [];
  const globalNames = new Set(globalScopes.map((s) => s.name));
  document.getElementById("globalScopesTable").innerHTML = globalScopes.map((s) => `
    <tr>
      <td><code>${esc(s.name)}</code></td>
      <td>${esc(s.description || "-")}</td>
      <td><span class="badge ${s.standard ? "badge-blue" : "badge-green"}">${s.standard ? "Global Standard (OIDC)" : "Global Custom"}</span></td>
      <td>${s.standard ? "-" : `<button class="btn btn-secondary btn-sm" data-action="remove-global-scope" data-scope-name="${esc(s.name)}">Remove</button>`}</td>
    </tr>
  `).join("");

  const tenantScopes = (state.settings?.supported_scopes || []).filter((s) => !globalNames.has(s.name));
  document.getElementById("scopesTable").innerHTML = tenantScopes.length
    ? tenantScopes.map((s) => `
      <tr>
        <td><code>${esc(s.name)}</code></td>
        <td>${esc(s.description || "-")}</td>
        <td><span class="badge badge-amber">Tenant Custom</span></td>
        <td><button class="btn btn-secondary btn-sm" data-action="remove-scope" data-scope-name="${esc(s.name)}">Remove</button></td>
      </tr>
    `).join("")
    : `<tr><td colspan="4" style="color:var(--muted);">No tenant-specific custom scopes defined.</td></tr>`;
}

async function addGlobalScope() {
  const name = document.getElementById("newGlobalScopeName").value.trim();
  const description = document.getElementById("newGlobalScopeDesc").value.trim();
  if (!name) return;
  await api("/scopes/global", {
    method: "POST",
    body: JSON.stringify({ name, description }),
  });
  document.getElementById("newGlobalScopeName").value = "";
  document.getElementById("newGlobalScopeDesc").value = "";
  toast(`Global scope '${name}' saved.`);
  await refreshAll();
}

async function removeGlobalScope(name) {
  await api(`/scopes/global/${encodeURIComponent(name)}`, { method: "DELETE" });
  toast(`Global scope '${name}' removed.`);
  await refreshAll();
}

async function addCustomScope() {
  const name = document.getElementById("newScopeName").value.trim();
  const description = document.getElementById("newScopeDesc").value.trim();
  if (!name) return;
  if ((state.globalScopes || []).some((s) => s.name === name)) {
    toast(`'${name}' is already a global scope.`);
    return;
  }
  const scopes = [...(state.settings.supported_scopes || [])];
  if (!scopes.some((s) => s.name === name)) {
    scopes.push({ name, description, standard: false });
  }
  await api("/tenant/settings", {
    method: "PUT",
    body: JSON.stringify({ ...state.settings, supported_scopes: scopes }),
  });
  document.getElementById("newScopeName").value = "";
  document.getElementById("newScopeDesc").value = "";
  toast(`Tenant scope '${name}' added.`);
  await refreshAll();
}

async function removeScope(name) {
  const scopes = (state.settings.supported_scopes || []).filter((s) => s.name !== name);
  await api("/tenant/settings", {
    method: "PUT",
    body: JSON.stringify({ ...state.settings, supported_scopes: scopes }),
  });
  toast(`Tenant scope '${name}' removed.`);
  await refreshAll();
}

const HOOK_TEMPLATES = {
  pre_auth: `/**
 * ============================================================================
 * rCIAM Lifecycle Hook: pre_auth
 * ============================================================================
 * Runs BEFORE authentication / authorization checks.
 * Use this stage to enforce tenant/client access policies or perform
 * pre-flight risk checks against external REST APIs.
 *
 * Execution model:
 *   - rCIAM passes a mutable \`ctx\` object into your script and reads \`ctx\`
 *     back when the function returns.
 *   - No \`return\` value is required; mutate \`ctx\` in place.
 *
 * ----------------------------------------------------------------------------
 * 1. DATA AVAILABLE ON \`ctx\`
 * ----------------------------------------------------------------------------
 *   ctx.stage          : "pre_auth"
 *   ctx.tenant         : {
 *                          id: string,           // Tenant UUID
 *                          slug: string,         // e.g. "acme"
 *                          display_name: string, // e.g. "Acme Corp"
 *                          issuer: string,       // Tenant issuer URL
 *                          attributes: object    // Custom tenant attributes (e.g. customerId)
 *                        }
 *   ctx.request        : {
 *                          client_id: string,         // OAuth client_id (or CIMD URL)
 *                          grant_type: string | null, // e.g. "authorization_code"
 *                          scopes: string[]           // Requested scopes
 *                        }
 *   ctx.user           : null (user is not authenticated yet at pre_auth)
 *   ctx.groups         : []
 *   ctx.rest_response  : object | null  // Parsed JSON from pre_auth_rest webhook (if configured)
 *
 * ----------------------------------------------------------------------------
 * 2. POSSIBLE MUTATIONS / RESPONSES
 * ----------------------------------------------------------------------------
 *   ctx.denied_reason = "reason"  -> Immediately aborts the flow (OAuth access_denied).
 *
 * ----------------------------------------------------------------------------
 * 3. EXTERNAL REST & RESPONSE HELPERS (\`rciam\`)
 * ----------------------------------------------------------------------------
 *   - Named APIs (uses configured Basic, API Key, or internal client_credentials JWT):
 *       const res = rciam.api.get("api-name", "/path", { query: { ... }, timeout_ms: 2000 });
 *       const res = rciam.api.post("api-name", "/path", { ...payload });
 *   - Direct HTTP:
 *       const res = rciam.http.request({ url, method, headers, json, timeout_ms });
 *   - Response object \`res\`:
 *       res.status, res.ok (2xx), res.isClientError(), res.isServerError()
 *       res.header("Content-Type")  // Case-insensitive header lookup
 *       res.text(), res.json(), res.tryJson(fallback)
 *       res.denyOnError(ctx, "fallback") // Sets ctx.denied_reason on non-2xx; returns false
 * ============================================================================
 */
function onPreAuth(ctx) {
  // Step 1: Validate tenant attributes or request metadata.
  if (ctx.tenant.attributes?.maintenance_mode === true) {
    ctx.denied_reason = "Tenant login is temporarily paused for maintenance";
    return;
  }

  // Step 2: (Optional) Call an external REST policy/risk service.
  // const res = rciam.api.post("risk-api", "/v1/pre-auth", {
  //   tenant_slug: ctx.tenant.slug,
  //   customer_id: ctx.tenant.attributes?.customerId,
  //   client_id: ctx.request.client_id,
  //   scopes: ctx.request.scopes,
  // });
  // if (!res.denyOnError(ctx, "Request blocked by external policy")) {
  //   return;
  // }
}

onPreAuth(ctx);`,

  post_auth: `/**
 * ============================================================================
 * rCIAM Lifecycle Hook: post_auth
 * ============================================================================
 * Runs AFTER local password/MFA authentication or external OIDC/SAML login,
 * and BEFORE issuing an authorization code or session redirect.
 *
 * Execution model:
 *   - Mutate \`ctx\` in place; rCIAM reads \`ctx\` back when the script finishes.
 *
 * ----------------------------------------------------------------------------
 * 1. DATA AVAILABLE ON \`ctx\`
 * ----------------------------------------------------------------------------
 *   ctx.stage           : "post_auth"
 *   ctx.tenant          : { id, slug, display_name, issuer, attributes }
 *   ctx.request         : { client_id, grant_type, scopes }
 *   ctx.user            : {
 *                           id: string,             // User UUID
 *                           email: string,
 *                           email_verified: boolean,
 *                           display_name: string | null,
 *                           attributes: object      // Custom user attributes
 *                         } | null
 *   ctx.groups          : string[]                  // User's current tenant group names
 *   ctx.upstream_claims : object | null             // Claims from upstream OIDC/SAML IdP
 *   ctx.rest_response   : object | null             // Parsed JSON from post_auth_rest webhook
 *
 * ----------------------------------------------------------------------------
 * 2. POSSIBLE MUTATIONS / RESPONSES
 * ----------------------------------------------------------------------------
 *   ctx.groups.push("role")        -> Add dynamic group membership
 *   ctx.denied_reason = "reason"   -> Reject login (OAuth access_denied)
 *
 * ----------------------------------------------------------------------------
 * 3. EXTERNAL REST & RESPONSE HELPERS (\`rciam\`)
 * ----------------------------------------------------------------------------
 *   const res = rciam.api.get("directory-api", "/users", { query: { email: ctx.user?.email } });
 *   if (res.ok) res.applyClaims(ctx, { appendGroups: true });
 *   if (!res.denyOnError(ctx, "User not authorized")) return;
 * ============================================================================
 */
function onPostAuth(ctx) {
  // Step 1: Enforce tenant-specific account rules using ctx.tenant.attributes & ctx.user.
  if (ctx.tenant.attributes?.require_verified_email && ctx.user && !ctx.user.email_verified) {
    ctx.denied_reason = "A verified email address is required for this tenant";
    return;
  }

  // Step 2: (Optional) Enrich groups or verify user standing with an external API.
  // const res = rciam.api.get("crm-api", "/access-check", {
  //   query: { email: ctx.user?.email, customerId: ctx.tenant.attributes?.customerId }
  // });
  // if (!res.denyOnError(ctx, "Account access denied")) return;
  // const body = res.tryJson({});
  // if (Array.isArray(body.roles)) {
  //   for (const r of body.roles) ctx.groups.push(String(r));
  // }
}

onPostAuth(ctx);`,

  pre_token_issue: `/**
 * ============================================================================
 * rCIAM Lifecycle Hook: pre_token_issue
 * ============================================================================
 * Runs immediately BEFORE rCIAM signs and issues Access and ID tokens.
 * Use this stage to add custom claims, map tenant/user attributes, or enrich
 * tokens from an external REST API.
 *
 * Execution model:
 *   - Mutate \`ctx\` in place; rCIAM merges \`ctx.access_token_claims\` and
 *     \`ctx.id_token_claims\` into the signed JWTs.
 *   - Reserved JWT claims (\`iss\`, \`sub\`, \`aud\`, \`exp\`, \`iat\`, \`jti\`) cannot
 *     be overwritten for security.
 *
 * ----------------------------------------------------------------------------
 * 1. DATA AVAILABLE ON \`ctx\`
 * ----------------------------------------------------------------------------
 *   ctx.stage               : "pre_token_issue"
 *   ctx.tenant              : { id, slug, display_name, issuer, attributes }
 *   ctx.request             : { client_id, grant_type, scopes }
 *   ctx.user                : { id, email, email_verified, display_name, attributes } | null
 *   ctx.groups              : string[]      // Tenant group names
 *   ctx.access_token_claims : object        // Claims to merge into Access Token
 *   ctx.id_token_claims     : object        // Claims to merge into ID Token
 *   ctx.rest_response       : object | null // JSON from pre_token_issue_rest webhook
 *
 * ----------------------------------------------------------------------------
 * 2. POSSIBLE MUTATIONS / RESPONSES
 * ----------------------------------------------------------------------------
 *   ctx.access_token_claims.<claim> = value  -> Added to Access Token JWT
 *   ctx.id_token_claims.<claim> = value      -> Added to ID Token JWT
 *   ctx.groups.push("...")                   -> Updates \`groups\` claim (if enabled)
 *   ctx.denied_reason = "reason"             -> Aborts token issuance
 *
 * ----------------------------------------------------------------------------
 * 3. EXTERNAL REST & RESPONSE HELPERS (\`rciam\`)
 * ----------------------------------------------------------------------------
 *   const res = rciam.api.get("entitlements-api", "/claims", { query: { sub: ctx.user?.id } });
 *   if (!res.denyOnError(ctx, "Entitlement lookup failed")) return;
 *   res.applyClaims(ctx, {
 *     appendGroups: true,
 *     map: {
 *       access: { plan: "subscription.plan" }, // dot-path extraction into access_token_claims
 *       id: { org: "organization.name" }       // dot-path extraction into id_token_claims
 *     }
 *   });
 * ============================================================================
 */
function onPreTokenIssue(ctx) {
  // Step 1: Map tenant-level attributes (e.g. customerId) into issued tokens.
  if (ctx.tenant.attributes?.customerId) {
    ctx.access_token_claims.customer_id = ctx.tenant.attributes.customerId;
    ctx.id_token_claims.customer_id = ctx.tenant.attributes.customerId;
  }

  // Step 2: Map user-level attributes if present.
  if (ctx.user?.attributes?.department) {
    ctx.access_token_claims.department = ctx.user.attributes.department;
  }

  // Step 3: (Optional) Fetch dynamic claims from an external REST API.
  // const res = rciam.api.post("entitlements-api", "/resolve", {
  //   user_id: ctx.user?.id,
  //   email: ctx.user?.email,
  //   tenant_slug: ctx.tenant.slug,
  //   customer_id: ctx.tenant.attributes?.customerId,
  // });
  // if (!res.denyOnError(ctx)) return;
  // res.applyClaims(ctx, {
  //   appendGroups: true,
  //   map: { access: { tier: "account.tier" }, id: { org: "org_name" } }
  // });
}

onPreTokenIssue(ctx);`
};

function insertHookTemplate() {
  const editor = document.getElementById("hookEditor");
  const current = (editor.value || "").trim();
  const tpl = HOOK_TEMPLATES[state.activeHookStage] || HOOK_TEMPLATES.pre_token_issue;
  if (current && !confirm("Replace the current hook script in the editor with the starter template?")) {
    return;
  }
  editor.value = tpl;
  state.hooks[state.activeHookStage] = tpl;
  toast(`Inserted ${state.activeHookStage} starter template.`);
}

function captureCurrentHookStage() {
  const stage = state.activeHookStage;
  state.hooks[stage] = document.getElementById("hookEditor").value;
  const restUrl = (document.getElementById("restHookUrl").value || "").trim();
  const restApi = document.getElementById("restHookApi").value || null;
  let restTimeoutMs = null;
  if (restUrl) {
    const timeoutRes = readDurationField("restHookTimeout", {
      unit: "ms",
      min: 1,
      allowEmpty: true,
      label: "REST webhook timeout",
    });
    if (!timeoutRes.ok) return false;
    restTimeoutMs = timeoutRes.value;
  } else {
    clearDurationInputError(document.getElementById("restHookTimeout"));
  }
  const restFailOpen = document.getElementById("restHookFailOpen").checked;
  state.hooks[`${stage}_rest`] = restUrl
    ? {
      url: restUrl,
      api_name: restApi,
      timeout_ms: restTimeoutMs,
      fail_open: restFailOpen,
    }
    : null;
  return true;
}

function selectHookStage(stage, capturePrev = true) {
  if (capturePrev && !captureCurrentHookStage()) {
    return;
  }
  state.activeHookStage = stage;
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.stage === stage));
  document.getElementById("hookEditor").value = state.hooks[stage] || "";

  const rest = state.hooks[`${stage}_rest`] || null;
  document.getElementById("restHookUrl").value = rest?.url || "";
  document.getElementById("restHookApi").value = rest?.api_name || "";
  const restTimeoutEl = document.getElementById("restHookTimeout");
  restTimeoutEl.value = rest?.timeout_ms != null ? formatDurationMs(rest.timeout_ms) : "";
  clearDurationInputError(restTimeoutEl);
  document.getElementById("restHookFailOpen").checked = Boolean(rest?.fail_open);
}

function renderExternalApis() {
  const apis = state.settings?.external_apis || [];
  const tbody = document.getElementById("externalApisTable");
  if (!apis.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">No external REST APIs configured.</td></tr>`;
  } else {
    tbody.innerHTML = apis.map((a) => `
      <tr>
        <td><strong>${esc(a.name)}</strong></td>
        <td><code>${esc(a.base_url)}</code></td>
        <td><span class="badge badge-slate">${esc(a.auth?.type || "none")}</span></td>
        <td>${esc(formatDurationMs(a.timeout_ms ?? 5000))}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-action="open-api-modal" data-api-name="${esc(a.name)}">Edit</button>
          <button class="btn btn-secondary btn-sm" data-action="delete-external-api" data-api-name="${esc(a.name)}">Delete</button>
        </td>
      </tr>
    `).join("");
  }

  const sel = document.getElementById("restHookApi");
  const prev = sel.value;
  sel.innerHTML = `<option value="">(None / Direct URL)</option>` +
    apis.map((a) => `<option value="${esc(a.name)}">${esc(a.name)} (${esc(a.auth?.type || "none")})</option>`).join("");
  sel.value = prev;
}

function toggleApiAuthFields() {
  const t = document.getElementById("apiAuthType").value;
  document.getElementById("apiAuthBasic").style.display = t === "basic" ? "grid" : "none";
  document.getElementById("apiAuthKey").style.display = t === "api_key" ? "grid" : "none";
  document.getElementById("apiAuthCc").style.display = t === "client_credentials" ? "grid" : "none";
}

function openApiModal(name = null) {
  state.editingApiName = name;
  const existing = name ? (state.settings?.external_apis || []).find((a) => a.name === name) : null;
  document.getElementById("apiModalTitle").textContent = existing ? `Edit API: ${name}` : "Add External API Connection";
  document.getElementById("apiName").value = existing?.name || "";
  document.getElementById("apiName").disabled = Boolean(existing);
  document.getElementById("apiBaseUrl").value = existing?.base_url || "";
  const apiTimeoutEl = document.getElementById("apiTimeoutMs");
  apiTimeoutEl.value = formatDurationMs(existing?.timeout_ms ?? 5000);
  clearDurationInputError(apiTimeoutEl);

  const auth = existing?.auth || { type: "none" };
  document.getElementById("apiAuthType").value = auth.type || "none";
  document.getElementById("apiBasicUser").value = auth.username || "";
  const basicPassEl = document.getElementById("apiBasicPass");
  const basicPassConfigured = auth.type === "basic" && Boolean(auth.password_configured);
  basicPassEl.value = "";
  basicPassEl.placeholder = basicPassConfigured
    ? "Configured (leave blank to keep existing)"
    : "Password";
  const basicPassBadge = document.getElementById("apiBasicPassBadge");
  if (basicPassBadge) basicPassBadge.style.display = basicPassConfigured ? "inline-block" : "none";

  document.getElementById("apiKeyHeader").value = auth.header_name || "X-API-Key";
  document.getElementById("apiKeyPrefix").value = auth.prefix || "";
  const apiKeyEl = document.getElementById("apiKeyValue");
  const apiKeyConfigured = auth.type === "api_key" && Boolean(auth.api_key_configured);
  apiKeyEl.value = "";
  apiKeyEl.placeholder = apiKeyConfigured
    ? "Configured (leave blank to keep existing)"
    : "API key secret";
  const apiKeyBadge = document.getElementById("apiKeyValueBadge");
  if (apiKeyBadge) apiKeyBadge.style.display = apiKeyConfigured ? "inline-block" : "none";

  document.getElementById("apiCcClientId").value = auth.client_id || "rciam-hook-client";
  document.getElementById("apiCcAud").value = auth.audience || "";
  document.getElementById("apiCcScopes").value = (auth.scopes || []).join(" ");
  const apiCcTtlEl = document.getElementById("apiCcTtl");
  apiCcTtlEl.value = formatDurationSecs(auth.ttl_secs ?? 300);
  clearDurationInputError(apiCcTtlEl);
  toggleApiAuthFields();
  openModal("apiModal");
}

async function submitExternalApi() {
  const name = document.getElementById("apiName").value.trim();
  const base_url = document.getElementById("apiBaseUrl").value.trim();
  if (!name || !base_url) { toast("Name and Base URL are required."); return; }

  const timeoutRes = readDurationField("apiTimeoutMs", {
    unit: "ms",
    min: 1,
    allowEmpty: true,
    label: "API timeout",
  });
  if (!timeoutRes.ok) return;

  const authType = document.getElementById("apiAuthType").value;
  let auth = { type: "none" };
  if (authType === "basic") {
    auth = {
      type: "basic",
      username: document.getElementById("apiBasicUser").value,
      password: document.getElementById("apiBasicPass").value,
    };
  } else if (authType === "api_key") {
    auth = {
      type: "api_key",
      header_name: document.getElementById("apiKeyHeader").value.trim() || "X-API-Key",
      prefix: document.getElementById("apiKeyPrefix").value.trim() || null,
      api_key: document.getElementById("apiKeyValue").value,
    };
  } else if (authType === "client_credentials") {
    const ccTtlRes = readDurationField("apiCcTtl", {
      unit: "s",
      min: 1,
      defaultValue: 300,
      label: "Client credentials Token TTL",
    });
    if (!ccTtlRes.ok) return;
    const scopes = document.getElementById("apiCcScopes").value.split(/\s+/).filter(Boolean);
    auth = {
      type: "client_credentials",
      client_id: document.getElementById("apiCcClientId").value.trim() || "rciam-hook-client",
      audience: document.getElementById("apiCcAud").value.trim() || null,
      scopes,
      ttl_secs: ccTtlRes.value,
    };
  }

  const entry = {
    name,
    base_url,
    timeout_ms: timeoutRes.value,
    auth,
  };
  const apis = [...(state.settings.external_apis || [])];
  const idx = apis.findIndex((a) => a.name === name);
  if (idx >= 0) apis[idx] = entry;
  else apis.push(entry);

  await api("/tenant/settings", {
    method: "PUT",
    body: JSON.stringify({ ...state.settings, external_apis: apis }),
  });
  closeModal("apiModal");
  toast(`API connection '${name}' saved.`);
  await refreshAll();
}

async function deleteExternalApi(name) {
  const apis = (state.settings.external_apis || []).filter((a) => a.name !== name);
  await api("/tenant/settings", {
    method: "PUT",
    body: JSON.stringify({ ...state.settings, external_apis: apis }),
  });
  toast(`API connection '${name}' deleted.`);
  await refreshAll();
}

async function generateActiveKey() {
  await api("/keys/generate", { method: "POST" });
  toast("New active signing key generated.");
  await refreshAll();
}

async function deactivateKey(keyId) {
  await api(`/keys/${encodeURIComponent(keyId)}/deactivate`, { method: "POST" });
  toast(`Key ${keyId} deactivated (retained in JWKS for grace period).`);
  await refreshAll();
}

async function rotateActiveKey() {
  const tenant = state.tenant || state.routeTenant || state.tenants[0]?.slug || "the active tenant";
  const graceSecs = state.settings?.key_grace_period_secs;
  document.getElementById("keyRotationTenant").textContent =
    `Tenant: ${tenant}`;
  document.getElementById("keyRotationGrace").textContent =
    Number.isFinite(graceSecs)
      ? `Existing signing keys remain published in JWKS for ${formatDuration(graceSecs)} after rotation.`
      : "Existing signing keys remain published in JWKS for the tenant's configured grace period.";
  const confirmButton = document.getElementById("confirmKeyRotationBtn");
  confirmButton.disabled = false;
  confirmButton.textContent = "Rotate Signing Keys";
  openModal("keyRotationModal");
}

function formatDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "the configured grace period";
  return formatDurationSecs(seconds);
}

async function confirmKeyRotation() {
  const confirmButton = document.getElementById("confirmKeyRotationBtn");
  confirmButton.disabled = true;
  confirmButton.textContent = "Rotating...";
  try {
    await api("/keys/rotate", { method: "POST" });
    closeModal("keyRotationModal");
    toast("Signing keys rotated. Previous keys remain available during the configured grace period.");
    await refreshAll();
  } catch (error) {
    confirmButton.disabled = false;
    confirmButton.textContent = "Rotate Signing Keys";
    showError(error);
  }
}

function showTenantAttributesError(fieldId, errorId, message) {
  const field = document.getElementById(fieldId);
  const error = document.getElementById(errorId);
  if (error) {
    error.textContent = message;
    error.style.display = "block";
  }
  if (field) {
    field.setAttribute("aria-invalid", "true");
    field.focus();
  }
}

function clearTenantAttributesError(fieldId, errorId) {
  const field = document.getElementById(fieldId);
  const error = document.getElementById(errorId);
  if (error) {
    error.textContent = "";
    error.style.display = "none";
  }
  if (field) field.removeAttribute("aria-invalid");
}

async function submitTenant() {
  let attributes = {};
  const rawAttrs = (document.getElementById("tAttributes").value || "").trim();
  if (rawAttrs) {
    try {
      const parsed = JSON.parse(rawAttrs);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        attributes = parsed;
      } else {
        showTenantAttributesError(
          "tAttributes",
          "tAttributesError",
          "Tenant attributes must be a JSON object.",
        );
        return;
      }
    } catch (e) {
      showTenantAttributesError(
        "tAttributes",
        "tAttributesError",
        `Invalid JSON: ${e.message}`,
      );
      return;
    }
  }
  await api("/tenants", {
    method: "POST",
    body: JSON.stringify({
      slug: document.getElementById("tSlug").value.trim(),
      display_name: document.getElementById("tName").value.trim(),
      issuer: document.getElementById("tIssuer").value.trim(),
      enabled: document.getElementById("tEnabled").checked,
      attributes,
    }),
  });
  closeModal("tenantModal");
  toast("Tenant saved.");
  await refreshAll();
}

function openConfigImportModal() {
  document.getElementById("impFormat").value = "";
  document.getElementById("impFile").value = "";
  document.getElementById("impOverwrite").checked = false;
  document.getElementById("impPayload").value = "";
  openModal("configImportModal");
}

function loadConfigImportFile(event) {
  const file = event.target.files?.[0];
  if (!file) return;
  const lower = file.name.toLowerCase();
  if (lower.endsWith(".json")) document.getElementById("impFormat").value = "json";
  else if (lower.endsWith(".yaml") || lower.endsWith(".yml")) document.getElementById("impFormat").value = "yaml";
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById("impPayload").value = String(reader.result || "");
  };
  reader.readAsText(file);
}

async function submitConfigImport() {
  const payload = document.getElementById("impPayload").value;
  if (!payload.trim()) return toast("Please provide a JSON or YAML manifest.", true);
  const format = document.getElementById("impFormat").value;
  const overwrite = document.getElementById("impOverwrite").checked;
  const params = new URLSearchParams();
  params.set("overwrite", String(overwrite));
  if (format) params.set("format", format);
  const contentType = format === "yaml"
    ? "application/yaml"
    : format === "json"
      ? "application/json"
      : (payload.trimStart().startsWith("{") ? "application/json" : "application/yaml");
  const res = await fetch(`/bff/api/t/${encodeURIComponent(state.tenant)}/admin/config/import?${params.toString()}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": contentType, "X-Requested-With": "rciam-console" },
    body: payload,
  });
  if (!res.ok) {
    const err = await parseApiError(res);
    showError(err);
    return;
  }
  const summary = await res.json();
  closeModal("configImportModal");
  toast(`Imported: ${summary.tenants} tenant(s), ${summary.clients} client(s), ${summary.users} user(s), ${summary.groups} group(s), ${summary.identity_providers} IdP(s).`);
  await refreshAll();
}

async function exportConfig(format, tenantSlug = null) {
  const params = new URLSearchParams({ format });
  if (tenantSlug) params.set("tenant", tenantSlug);
  const res = await fetch(`/bff/api/t/${encodeURIComponent(state.tenant)}/admin/config/export?${params.toString()}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!res.ok) {
    const err = await parseApiError(res);
    showError(err);
    return;
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = tenantSlug ? `rciam-${tenantSlug}.${format}` : `rciam-config.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  toast(`Exported ${tenantSlug || "all tenants"} as ${format.toUpperCase()}.`);
}

function parseOptionalBool(val) {
  if (val === "true") return true;
  if (val === "false") return false;
  return null;
}

function loadClientKeyFile(event) {
  const file = event.target?.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById("cKeyImportInput").value = String(reader.result || "").trim();
  };
  reader.readAsText(file);
}

async function pemToJwk(pemText) {
  const b64 = pemText
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  if (!b64) throw new Error("Empty PEM key");
  const bin = atob(b64);
  const der = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) der[i] = bin.charCodeAt(i);

  const candidates = [
    { name: "Ed25519" },
    { name: "ECDSA", namedCurve: "P-256" },
    { name: "ECDSA", namedCurve: "P-384" },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
  ];
  for (const alg of candidates) {
    try {
      const key = await crypto.subtle.importKey("spki", der.buffer, alg, true, ["verify"]);
      const jwk = await crypto.subtle.exportKey("jwk", key);
      delete jwk.key_ops;
      delete jwk.ext;
      jwk.use = "sig";
      if (alg.name === "Ed25519") jwk.alg = "EdDSA";
      else if (alg.namedCurve === "P-256") jwk.alg = "ES256";
      else if (alg.namedCurve === "P-384") jwk.alg = "ES384";
      else if (alg.name === "RSASSA-PKCS1-v1_5") jwk.alg = "RS256";
      return jwk;
    } catch {
      // try next algorithm
    }
  }
  throw new Error("Unsupported PEM key (expected SPKI Ed25519, EC P-256/P-384, or RSA public key)");
}

function clearGeneratedClientKey() {
  state.generatedClientPrivateKey = null;
  const box = document.getElementById("cGeneratedKeyBox");
  const pemEl = document.getElementById("cGeneratedPrivKeyPem");
  if (box) box.style.display = "none";
  if (pemEl) pemEl.value = "";
}

function arrayBufferToPkcs8Pem(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 = btoa(binary);
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

function stripPrivateJwkFields(jwk) {
  const pub = { ...jwk };
  for (const field of ["d", "p", "q", "dp", "dq", "qi", "oth"]) {
    delete pub[field];
  }
  return pub;
}

function renderClientJwksList() {
  const container = document.getElementById("cJwksList");
  if (!container) return;
  const raw = document.getElementById("cJwks").value.trim();
  if (!raw) {
    container.innerHTML = `<div style="font-size:0.8rem;color:var(--muted);">No inline public keys registered yet.</div>`;
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    container.innerHTML = `<div style="font-size:0.8rem;color:var(--amber);">Invalid JWKS JSON.</div>`;
    return;
  }
  const keys = Array.isArray(parsed?.keys) ? parsed.keys : [];
  if (!keys.length) {
    container.innerHTML = `<div style="font-size:0.8rem;color:var(--muted);">No inline public keys registered yet.</div>`;
    return;
  }
  container.innerHTML = keys.map((k, idx) => {
    const label = [k.kty, k.crv, k.alg].filter(Boolean).join(" · ") || "JWK";
    return `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;padding:0.4rem 0.6rem;border:1px solid var(--border);border-radius:6px;background:var(--surface);">
        <div style="font-size:0.82rem;min-width:0;overflow:hidden;text-overflow:ellipsis;">
          <code>${esc(k.kid || "(no kid)")}</code>
          <span style="color:var(--muted);margin-left:0.4rem;">${esc(label)}</span>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" data-action="remove-client-jwk" data-index="${idx}">Remove</button>
      </div>
    `;
  }).join("");
}

function removeClientJwk(index) {
  const raw = document.getElementById("cJwks").value.trim();
  if (!raw) return;
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed?.keys)) return;
    const removed = parsed.keys.splice(index, 1)[0];
    document.getElementById("cJwks").value = parsed.keys.length ? JSON.stringify(parsed, null, 2) : "";
    renderClientJwksList();
    toast(`Removed public key ${removed?.kid || `#${index + 1}`} from JWKS.`);
  } catch {
    toast("Unable to update JWKS JSON.", true);
  }
}

function mergeKeysIntoClientJwks(keys, kidOverride = "") {
  const existingRaw = document.getElementById("cJwks").value.trim();
  let jwks = { keys: [] };
  if (existingRaw) {
    const parsedExisting = JSON.parse(existingRaw);
    if (Array.isArray(parsedExisting.keys)) jwks = parsedExisting;
  }
  for (const rawKey of keys) {
    const k = stripPrivateJwkFields(rawKey);
    if (kidOverride && keys.length === 1) k.kid = kidOverride;
    const idx = k.kid ? jwks.keys.findIndex((ex) => ex.kid === k.kid) : -1;
    if (idx >= 0) jwks.keys[idx] = k;
    else jwks.keys.push(k);
  }
  document.getElementById("cJwks").value = JSON.stringify(jwks, null, 2);
  renderClientJwksList();
}

async function generateClientKeypair() {
  try {
    if (!window.crypto?.subtle) {
      throw new Error("WebCrypto is unavailable in this browser context (requires HTTPS or localhost).");
    }
    const algName = document.getElementById("cKeyGenAlg").value;
    const kidInput = document.getElementById("cKeyGenKid").value.trim();
    const kid = kidInput || `key-${Date.now()}`;

    const algParams = {
      ES256: { name: "ECDSA", namedCurve: "P-256" },
      ES384: { name: "ECDSA", namedCurve: "P-384" },
      EdDSA: { name: "Ed25519" },
      RS256: {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
    }[algName];
    if (!algParams) throw new Error(`Unsupported algorithm: ${algName}`);

    const keyPair = await crypto.subtle.generateKey(algParams, true, ["sign", "verify"]);
    const pubJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    delete pubJwk.key_ops;
    delete pubJwk.ext;
    pubJwk.use = "sig";
    pubJwk.alg = algName;
    pubJwk.kid = kid;

    const privJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
    delete privJwk.key_ops;
    delete privJwk.ext;
    privJwk.use = "sig";
    privJwk.alg = algName;
    privJwk.kid = kid;

    const pkcs8 = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);
    const pem = arrayBufferToPkcs8Pem(pkcs8);

    mergeKeysIntoClientJwks([pubJwk]);

    state.generatedClientPrivateKey = { kid, alg: algName, pem, jwk: privJwk };
    document.getElementById("cGeneratedPrivKeyPem").value = pem;
    document.getElementById("cGeneratedKeyBox").style.display = "block";
    document.getElementById("cKeyGenKid").value = "";
    toast(`Generated ${algName} keypair (${kid}). Public key added to JWKS; download your private key now.`);
  } catch (err) {
    toast(err.message || "Failed to generate keypair", true);
  }
}

function downloadGeneratedPrivateKey(format) {
  const generated = state.generatedClientPrivateKey;
  if (!generated) {
    toast("No generated private key available.", true);
    return;
  }
  const clientId = (document.getElementById("cId").value.trim() || "client").replace(/[^a-zA-Z0-9._-]/g, "_");
  const safeKid = generated.kid.replace(/[^a-zA-Z0-9._-]/g, "_");
  const isJwk = format === "jwk";
  const content = isJwk ? `${JSON.stringify(generated.jwk, null, 2)}\n` : generated.pem;
  const mime = isJwk ? "application/json" : "application/x-pem-file";
  const filename = isJwk ? `${clientId}-${safeKid}-private.jwk.json` : `${clientId}-${safeKid}-private.pem`;

  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  toast(`Downloaded ${filename}. Keep this private key secure in your client application.`);
}

async function copyGeneratedPrivateKey() {
  const generated = state.generatedClientPrivateKey;
  if (!generated) {
    toast("No generated private key available.", true);
    return;
  }
  try {
    await navigator.clipboard.writeText(generated.pem);
    toast("Private key PEM copied to clipboard.");
  } catch {
    const el = document.getElementById("cGeneratedPrivKeyPem");
    el.select();
    toast("Select and copy the PEM text above.", true);
  }
}

async function importClientKey() {
  try {
    const raw = document.getElementById("cKeyImportInput").value.trim();
    if (!raw) return toast("Paste a PEM or JWK key first.", true);
    const kidOverride = document.getElementById("cKeyImportKid").value.trim();

    let importedKeys = [];
    if (raw.startsWith("-----BEGIN")) {
      const jwk = await pemToJwk(raw);
      if (kidOverride) jwk.kid = kidOverride;
      else if (!jwk.kid) jwk.kid = `key-${Date.now()}`;
      importedKeys.push(jwk);
    } else {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed.keys)) {
        importedKeys = parsed.keys;
      } else if (parsed.kty) {
        if (kidOverride) parsed.kid = kidOverride;
        importedKeys.push(parsed);
      } else {
        throw new Error("JSON must be a JWK ({ kty }) or JWKS ({ keys: [...] })");
      }
    }

    mergeKeysIntoClientJwks(importedKeys, kidOverride);
    document.getElementById("cKeyImportInput").value = "";
    toast(`Imported ${importedKeys.length} key(s) into JWKS.`);
  } catch (err) {
    toast(err.message || "Failed to import key", true);
  }
}

async function submitClient() {
  const redirects = document.getElementById("cRedirects").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const authMethod = document.getElementById("cAuth").value;
  const isSecret = authMethod === "client_secret_basic" || authMethod === "client_secret_post";
  const isJwt = authMethod === "private_key_jwt";
  const secret = isSecret ? (document.getElementById("cSecret").value || null) : null;
  let jwks = null;
  let jwksUri = null;
  if (isJwt) {
    const jwksRaw = document.getElementById("cJwks").value.trim();
    if (jwksRaw) {
      try {
        jwks = JSON.parse(jwksRaw);
      } catch {
        return toast("Invalid JWKS JSON.", true);
      }
    }
    jwksUri = document.getElementById("cJwksUri").value.trim() || null;
  }
  const payload = {
    id: document.getElementById("cId").value.trim(),
    name: document.getElementById("cName").value.trim(),
    kind: document.getElementById("cKind").value,
    auth_method: authMethod,
    secret,
    jwks,
    jwks_uri: jwksUri,
    redirect_uris: redirects,
    allowed_grants: getCheckedGrants("cGrantsGrid"),
    allowed_scopes: document.getElementById("cScopes").value.trim(),
    resource_policy: collectClientResourcePolicy(),
    token_contract: document.getElementById("cTokenContract").value,
    auth_flow_slug: document.getElementById("cAuthFlowSlug").value,
    consent_required: document.getElementById("cConsentRequired").checked,
    dpop_bound_access_tokens: document.getElementById("cDpopBound").checked,
    enabled: document.getElementById("cEnabled").checked,
    obo_policy: {
      allow_impersonation: parseOptionalBool(document.getElementById("cOboAllowImpersonation").value),
      require_actor_token: parseOptionalBool(document.getElementById("cOboRequireActorToken").value),
      allowed_subject_clients: document.getElementById("cOboSubjectClients").value.split(",").map((s) => s.trim()).filter(Boolean),
      allowed_audiences: document.getElementById("cOboAllowedAudiences").value.split(",").map((s) => s.trim()).filter(Boolean),
    },
  };
  if (isSecret) {
    payload.secret_rotation_policy = document.getElementById("cSecretRotationPolicy").value || null;
    payload.admin_email = document.getElementById("cAdminEmail").value.trim();
  }
  await api("/clients", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  closeModal("clientModal");
  toast("Client saved.");
  await refreshAll();
}

async function submitUser() {
  const email = document.getElementById("uEmail").value.trim();
  if (!email) {
    toast("Email is required.", true);
    return;
  }
  let attributes = {};
  const customRaw = document.getElementById("uCustomAttributes").value.trim();
  if (customRaw) {
    try {
      const parsed = JSON.parse(customRaw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        toast("Custom attributes must be a JSON object.", true);
        return;
      }
      attributes = { ...parsed };
    } catch {
      toast("Custom attributes JSON is invalid.", true);
      return;
    }
  }
  for (const key of OIDC_PROFILE_ATTRIBUTE_KEYS) {
    const el = document.getElementById(`uAttr_${key}`);
    const val = el ? el.value.trim() : "";
    if (val) attributes[key] = val;
    else delete attributes[key];
  }
  const passwordRaw = document.getElementById("uPass").value;
  const payload = {
    email,
    display_name: document.getElementById("uName").value.trim() || (state.editingUserId ? "" : null),
    email_verified: document.getElementById("uEmailVerified").checked,
    enabled: document.getElementById("uEnabled").checked,
    tags: parseTags(document.getElementById("uTags").value),
    attributes,
  };
  if (passwordRaw) payload.password = passwordRaw;

  if (state.editingUserId) {
    await api(`/users/${encodeURIComponent(state.editingUserId)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    toast("User updated.");
  } else {
    payload.password = passwordRaw || null;
    await api("/users", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    toast("User created.");
  }
  state.editingUserId = null;
  closeModal("userModal");
  await refreshAll();
}

async function submitIdp() {
  const slug = document.getElementById("iSlug").value.trim();
  const displayName = document.getElementById("iName").value.trim();
  if (!slug) {
    toast("Identity Provider slug is required.", true);
    return null;
  }
  if (!displayName) {
    toast("Identity Provider display name is required.", true);
    return null;
  }
  const { mappings: attribute_mapping, error: mappingError } = collectIdpClaimMappings();
  if (mappingError) {
    toast(mappingError, true);
    return null;
  }

  const protocol = document.getElementById("iProto").value;
  const authMethod = document.getElementById("iOidcAuthMethod").value;
  const secret = document.getElementById("iOidcSecret").value || null;
  const privKey = document.getElementById("iOidcPrivKey").value.trim() || null;
  const kid = document.getElementById("iOidcKid").value.trim() || null;

  const payload = {
    slug,
    display_name: displayName,
    protocol,
    attribute_mapping,
    tags: parseTags(document.getElementById("iTags").value),
    enabled: document.getElementById("iEnabled").checked,
    oidc: protocol === "oidc" ? {
      issuer_url: document.getElementById("iOidcIssuer").value.trim(),
      client_id: document.getElementById("iOidcClientId").value.trim(),
      auth_method: authMethod,
      client_secret: secret,
      private_key_pem: privKey,
      private_key_kid: kid,
      authorization_endpoint: document.getElementById("iOidcAuthUrl").value.trim(),
      token_endpoint: document.getElementById("iOidcTokenUrl").value.trim(),
      jwks_uri: document.getElementById("iOidcJwksUrl").value.trim(),
      end_session_endpoint: document.getElementById("iOidcEndSessionUrl").value.trim() || null,
      frontchannel_logout_supported: document.getElementById("iOidcFrontLogout").checked,
      backchannel_logout_supported: document.getElementById("iOidcBackLogout").checked,
      scopes: document.getElementById("iOidcScopes").value.trim() || "openid profile email",
    } : null,
    saml: protocol === "saml2" ? {
      entity_id: document.getElementById("iSamlEntity").value.trim(),
      sso_url: document.getElementById("iSamlSso").value.trim(),
      slo_url: document.getElementById("iSamlSlo").value.trim() || null,
      idp_certificate_pem: document.getElementById("iSamlCert").value.trim(),
    } : null,
  };
  await api("/idps", { method: "POST", body: JSON.stringify(payload) });
  closeModal("idpModal");
  toast("Identity Provider saved.");
  await refreshAll();
  return slug;
}

async function saveAndDryRunIdp() {
  const slug = await submitIdp();
  if (slug) {
    await openIdpDryRun(slug);
  }
}

// ---------------------------------------------------------------------------
// Federated IDP Dry-Run Diagnostics
// ---------------------------------------------------------------------------

function isSafeHttpUrl(url) {
  if (!url || typeof url !== "string") return false;
  return /^https?:\/\//i.test(url) || url.startsWith("/");
}

function formatDryRunValue(val) {
  if (val === undefined) return "undefined";
  if (val === null) return "null";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

function stopIdpDryRunPolling() {
  if (state.idpDryRunPollTimer) {
    clearInterval(state.idpDryRunPollTimer);
    state.idpDryRunPollTimer = null;
  }
  state.idpDryRunImmediateRepoll = false;
}

function startIdpDryRunPolling() {
  stopIdpDryRunPolling();
  state.idpDryRunPollTimer = setInterval(() => {
    pollIdpDryRunOnce(false);
  }, 1500);
}

window.addEventListener("message", (event) => {
  if (event.origin !== window.location.origin) return;
  const data = event?.data;
  if (!data || typeof data !== "object" || data.type !== "rciam:idp-dry-run-complete") {
    return;
  }
  const active = state.activeIdpDryRun;
  if (!active) return;
  const activeId = active.dry_run_id || active.id;
  if (data.dry_run_id && activeId && data.dry_run_id !== activeId) {
    return;
  }
  const modal = document.getElementById("idpDryRunModal");
  if (modal && modal.classList.contains("open")) {
    pollIdpDryRunOnce(true);
  }
});

async function pollIdpDryRunOnce(fromMessage = false) {
  const modal = document.getElementById("idpDryRunModal");
  const active = state.activeIdpDryRun;
  if (!modal || !modal.classList.contains("open") || !active) {
    stopIdpDryRunPolling();
    return;
  }
  const dryRunId = active.dry_run_id || active.id;
  const slug = active.idp_slug;
  if (!dryRunId || !slug) {
    stopIdpDryRunPolling();
    return;
  }
  if (state.idpDryRunPollInFlight) {
    if (fromMessage) {
      state.idpDryRunImmediateRepoll = true;
    }
    return;
  }
  state.idpDryRunPollInFlight = true;
  try {
    const updated = await api(
      `/idps/${encodeURIComponent(slug)}/dry-run/${encodeURIComponent(dryRunId)}`,
    );
    if (!updated) return;
    const currentId = state.activeIdpDryRun?.dry_run_id || state.activeIdpDryRun?.id;
    if (currentId && (updated.dry_run_id || updated.id) !== currentId) {
      return;
    }
    state.activeIdpDryRun = updated;
    renderIdpDryRunSession(updated);
    if (updated.status !== "pending") {
      stopIdpDryRunPolling();
    }
  } catch (err) {
    stopIdpDryRunPolling();
    showError(err);
  } finally {
    state.idpDryRunPollInFlight = false;
    if (state.idpDryRunImmediateRepoll && state.activeIdpDryRun?.status === "pending") {
      state.idpDryRunImmediateRepoll = false;
      pollIdpDryRunOnce(false);
    }
  }
}

async function openIdpDryRun(slug) {
  if (!slug) return;
  stopIdpDryRunPolling();
  const idp = (state.idps || []).find((i) => i.slug === slug) || null;
  const proto = (idp?.protocol || "oidc").toLowerCase();

  state.activeIdpDryRun = {
    dry_run_id: null,
    idp_slug: slug,
    protocol: proto,
    status: "initiating",
  };
  state.idpDryRunPopup = null;
  state.idpDryRunPopupBlocked = false;

  document.getElementById("idpDryRunTitle").textContent = idp
    ? `IDP Dry-Run: ${idp.display_name} (${slug})`
    : `IDP Dry-Run: ${slug}`;
  const protoBadge = document.getElementById("idpDryRunProtoBadge");
  protoBadge.textContent = proto === "saml2" ? "SAML 2.0" : "OIDC";
  const statusBadge = document.getElementById("idpDryRunStatusBadge");
  statusBadge.className = "badge badge-blue";
  statusBadge.textContent = "Starting…";
  document.getElementById("idpDryRunCallbackLabel").textContent =
    proto === "saml2" ? "Registered SAML ACS URL" : "Registered OIDC Redirect URI";
  document.getElementById("idpDryRunCallbackUrl").textContent = "Initializing dry-run session…";
  document.getElementById("idpDryRunMetaLine").textContent = "";
  document.getElementById("idpDryRunOpenLink").style.display = "none";
  document.getElementById("idpDryRunRequestDetailsBody").innerHTML = "";
  document.getElementById("idpDryRunRequestDetailsWrap").open = false;
  document.getElementById("idpDryRunBody").innerHTML = `
    <div class="dryrun-banner dryrun-banner-pending">
      <div class="dryrun-banner-title">Preparing dry-run authentication request…</div>
      <div class="dryrun-banner-sub">Creating short-lived state and generating upstream authorization parameters.</div>
    </div>
  `;
  openModal("idpDryRunModal");

  try {
    const session = await api(`/idps/${encodeURIComponent(slug)}/dry-run`, {
      method: "POST",
    });
    state.activeIdpDryRun = session;
    if (isSafeHttpUrl(session?.authorization_url)) {
      const popup = window.open(
        session.authorization_url,
        "rciam_idp_dry_run",
        "width=640,height=740,noopener=no",
      );
      state.idpDryRunPopup = popup || null;
      state.idpDryRunPopupBlocked = !popup;
    } else {
      state.idpDryRunPopup = null;
      state.idpDryRunPopupBlocked = true;
    }
    renderIdpDryRunSession(session);
    if (session?.status === "pending") {
      startIdpDryRunPolling();
    }
  } catch (err) {
    statusBadge.className = "badge badge-red";
    statusBadge.textContent = "Initiation Failed";
    document.getElementById("idpDryRunCallbackUrl").textContent = "—";
    document.getElementById("idpDryRunBody").innerHTML = `
      <div class="dryrun-banner dryrun-banner-error">
        <div class="dryrun-banner-title">Unable to Initiate IDP Dry Run</div>
        <div class="dryrun-banner-sub">${esc(err?.message || String(err))}</div>
      </div>
    `;
    showError(err);
  }
}

function reopenIdpDryRunPopup(event) {
  if (event) event.preventDefault();
  const url = state.activeIdpDryRun?.authorization_url;
  if (!isSafeHttpUrl(url)) {
    toast("No valid authorization URL available for this dry-run session.", true);
    return;
  }
  const popup = window.open(
    url,
    "rciam_idp_dry_run",
    "width=640,height=740,noopener=no",
  );
  state.idpDryRunPopup = popup || null;
  state.idpDryRunPopupBlocked = !popup;
  if (!popup) {
    toast("Popup was blocked by the browser. Allow popups for this site and try again.", true);
  }
  if (state.activeIdpDryRun) {
    renderIdpDryRunSession(state.activeIdpDryRun);
  }
}

async function rerunActiveIdpDryRun() {
  const slug = state.activeIdpDryRun?.idp_slug;
  if (!slug) return;
  await openIdpDryRun(slug);
}

function editIdpFromDryRun() {
  const slug = state.activeIdpDryRun?.idp_slug;
  closeModal("idpDryRunModal");
  if (slug) {
    editIdp(slug);
  }
}

async function copyIdpDryRunCallbackUrl() {
  const url = state.activeIdpDryRun?.callback_or_acs_url;
  if (!url) return;
  try {
    await navigator.clipboard.writeText(url);
    toast("Callback / ACS URL copied to clipboard.");
  } catch {
    toast("Unable to copy URL automatically — select and copy it from the box.", true);
  }
}

async function copyActiveDryRunSamlXml() {
  const xml = state.activeIdpDryRun?.result?.saml?.decoded_xml;
  if (!xml) return;
  try {
    await navigator.clipboard.writeText(xml);
    toast("Decoded SAML XML copied to clipboard.");
  } catch {
    toast("Unable to copy SAML XML automatically.", true);
  }
}

function renderCheckPill(ok, label) {
  return ok
    ? `<span class="badge badge-green">✓ ${esc(label)}</span>`
    : `<span class="badge badge-red">✕ ${esc(label)}</span>`;
}

function renderIdpDryRunSession(session) {
  if (!session) return;
  const slug = session.idp_slug || "";
  const idp = (state.idps || []).find((i) => i.slug === slug) || null;
  const proto = (session.protocol || idp?.protocol || "oidc").toLowerCase();
  const isSaml = proto === "saml2";
  const dryRunId = session.dry_run_id || session.id || "";

  document.getElementById("idpDryRunTitle").textContent = idp
    ? `IDP Dry-Run: ${idp.display_name} (${slug})`
    : `IDP Dry-Run: ${slug}`;
  document.getElementById("idpDryRunProtoBadge").textContent = isSaml ? "SAML 2.0" : "OIDC";
  document.getElementById("idpDryRunCallbackLabel").textContent = isSaml
    ? "Registered SAML ACS URL (Reuses Standard Endpoint)"
    : "Registered OIDC Redirect URI (Reuses Standard Endpoint)";
  document.getElementById("idpDryRunCallbackUrl").textContent = session.callback_or_acs_url || "—";

  const metaParts = [];
  if (dryRunId) metaParts.push(`Session: <code>${esc(dryRunId)}</code>`);
  if (idp && !idp.enabled) {
    metaParts.push('<span class="badge badge-slate">IDP Currently Disabled (Dry-Run Allowed)</span>');
  }
  if (isSaml && session.request_details?.sp_entity_id) {
    metaParts.push(`SP Entity ID: <code>${esc(session.request_details.sp_entity_id)}</code>`);
  }
  if (session.completed_at) {
    metaParts.push(`Completed: ${formatSessionTs(session.completed_at)}`);
  } else if (session.expires_at) {
    metaParts.push(`Expires: ${formatSessionTs(session.expires_at)}`);
  }
  document.getElementById("idpDryRunMetaLine").innerHTML = metaParts.join(" &nbsp;·&nbsp; ");

  const openLink = document.getElementById("idpDryRunOpenLink");
  if (session.status === "pending" && isSafeHttpUrl(session.authorization_url)) {
    openLink.href = session.authorization_url;
    openLink.style.display = "inline-block";
  } else {
    openLink.style.display = "none";
  }

  // Outbound Request Details (pretty JSON + SAML AuthnRequest XML if present)
  const reqDetails = session.request_details || {};
  const authnXml = typeof reqDetails.authn_request_xml === "string" ? reqDetails.authn_request_xml : null;
  const reqMetaCopy = { ...reqDetails };
  if (authnXml) {
    delete reqMetaCopy.authn_request_xml;
  }
  let reqDetailsHtml = `<pre class="dryrun-code-block">${esc(JSON.stringify(reqMetaCopy, null, 2))}</pre>`;
  if (authnXml) {
    reqDetailsHtml += `
      <div class="dryrun-kv-label" style="margin-top:0.65rem;">Outbound SAML &lt;samlp:AuthnRequest&gt; XML</div>
      <pre class="dryrun-code-block">${esc(authnXml)}</pre>
    `;
  }
  document.getElementById("idpDryRunRequestDetailsBody").innerHTML = reqDetailsHtml;

  const statusBadge = document.getElementById("idpDryRunStatusBadge");
  const bodyEl = document.getElementById("idpDryRunBody");

  if (session.status === "pending" && !session.result) {
    statusBadge.className = "badge badge-amber";
    statusBadge.textContent = "Waiting for IDP…";
    const popupStatusHtml = state.idpDryRunPopupBlocked
      ? `<div style="margin-top:0.55rem;padding:0.55rem 0.75rem;border-radius:6px;background:rgba(245,158,11,0.14);border:1px solid rgba(245,158,11,0.45);color:#fde68a;">
           <strong>Browser blocked the popup window.</strong> Click <strong>Open IDP Login Window</strong> below to continue sign-in on the upstream IDP.
         </div>`
      : `<div style="margin-top:0.35rem;color:var(--muted);">
           Popup window opened. If you closed it or don't see it, click <strong>Open IDP Login Window</strong> below.
         </div>`;
    const launchBtnHtml = isSafeHttpUrl(session.authorization_url)
      ? `<div style="margin-top:0.7rem;">
           <button type="button" class="btn btn-sm" data-action="reopen-idp-dry-run-popup">Open IDP Login Window</button>
         </div>`
      : "";
    bodyEl.innerHTML = `
      <div class="dryrun-banner dryrun-banner-pending">
        <div class="dryrun-banner-title">
          <span>Waiting for upstream IDP authentication response…</span>
          <span class="badge badge-blue">Polling Live</span>
        </div>
        <div class="dryrun-banner-sub">
          Complete authentication at your Identity Provider. As soon as the callback/ACS response reaches rCIAM, full token/assertion diagnostics will appear here automatically.
          ${popupStatusHtml}
          ${launchBtnHtml}
        </div>
      </div>
    `;
    return;
  }

  const r = session.result;
  if (!r) {
    statusBadge.className = "badge badge-red";
    statusBadge.textContent = session.status === "failed" ? "Failed" : esc(session.status || "Unknown");
    bodyEl.innerHTML = `
      <div class="dryrun-banner dryrun-banner-error">
        <div class="dryrun-banner-title">Dry-Run Session Ended Without Diagnostic Payload</div>
        <div class="dryrun-banner-sub">The dry-run session may have expired before a callback was received. Click <strong>Run Again</strong> to start a new session.</div>
      </div>
    `;
    return;
  }

  const claimMappings = Array.isArray(r.claim_mappings) ? r.claim_mappings : [];
  const missingMappings = claimMappings.filter((m) => !m.present);
  const warnings = Array.isArray(r.warnings) ? r.warnings : [];
  const advice = Array.isArray(r.advice) ? r.advice : [];
  const hasWarningsOrMissing = missingMappings.length > 0 || warnings.length > 0;

  // 1. Outcome Banner
  let outcomeBannerHtml = "";
  if (r.success && !hasWarningsOrMissing) {
    statusBadge.className = "badge badge-green";
    statusBadge.textContent = "Passed";
    outcomeBannerHtml = `
      <div class="dryrun-banner dryrun-banner-success">
        <div class="dryrun-banner-title">
          <span>✓ Authentication &amp; Verification Succeeded</span>
          <span class="badge badge-green">Zero Side Effects</span>
        </div>
        <div class="dryrun-banner-sub">
          Upstream ${isSaml ? "SAML 2.0 assertion" : "OIDC token exchange & ID token"} verified cleanly${claimMappings.length ? ` and all ${claimMappings.length} configured claim mapping(s) matched` : ""}. No user records or browser sessions were modified.
        </div>
      </div>
    `;
  } else if (r.success && hasWarningsOrMissing) {
    statusBadge.className = "badge badge-amber";
    statusBadge.textContent = "Succeeded with Warnings";
    const summaryBits = [];
    if (missingMappings.length) {
      summaryBits.push(`${missingMappings.length} of ${claimMappings.length} mapped claim(s) missing`);
    }
    if (warnings.length) {
      summaryBits.push(`${warnings.length} warning(s)`);
    }
    outcomeBannerHtml = `
      <div class="dryrun-banner dryrun-banner-warning">
        <div class="dryrun-banner-title">
          <span>⚠ Authentication Succeeded — Review Missing Claims / Warnings</span>
          <span class="badge badge-amber">${esc(summaryBits.join(" · "))}</span>
        </div>
        <div class="dryrun-banner-sub">
          Protocol handshake succeeded, but one or more configured attribute mappings or recommended federation claims need attention below.
        </div>
      </div>
    `;
  } else {
    statusBadge.className = "badge badge-red";
    statusBadge.textContent = "Failed";
    const err = r.error || {};
    const errBadges = [];
    if (r.error_stage) errBadges.push(`<span class="badge badge-red">Stage: ${esc(r.error_stage)}</span>`);
    if (err.code) errBadges.push(`<span class="badge badge-amber">Code: ${esc(err.code)}</span>`);
    if (err.http_status != null) errBadges.push(`<span class="badge badge-slate">HTTP ${esc(err.http_status)}</span>`);
    const errUriHtml = err.error_uri
      ? (isSafeHttpUrl(err.error_uri)
        ? `<div style="margin-top:0.35rem;font-size:0.8rem;">Error URI: <a href="${esc(err.error_uri)}" target="_blank" rel="noopener" style="color:#93c5fd;">${esc(err.error_uri)}</a></div>`
        : `<div style="margin-top:0.35rem;font-size:0.8rem;">Error URI: <code>${esc(err.error_uri)}</code></div>`)
      : "";
    const rawRespHtml = err.raw_response
      ? `<details class="dryrun-details" style="margin-top:0.6rem;">
           <summary>Upstream Raw Error Response</summary>
           <pre class="dryrun-code-block">${esc(err.raw_response)}</pre>
         </details>`
      : "";
    outcomeBannerHtml = `
      <div class="dryrun-banner dryrun-banner-error">
        <div class="dryrun-banner-title">
          <span>✕ Dry-Run Authentication Failed</span>
          <div class="dryrun-checks-row">${errBadges.join("")}</div>
        </div>
        <div class="dryrun-banner-sub">
          <div>${esc(err.description || "Upstream Identity Provider authentication or verification failed.")}</div>
          ${errUriHtml}
          ${rawRespHtml}
        </div>
      </div>
    `;
  }

  // 2. Actionable Advice & Warnings Card
  let adviceSectionHtml = "";
  if (advice.length || warnings.length) {
    const itemsHtml = [
      ...warnings.map(
        (w) => `<li><span class="badge badge-amber" style="margin-right:0.4rem;">Warning</span>${esc(w)}</li>`,
      ),
      ...advice.map(
        (a) => `<li><span class="badge badge-blue" style="margin-right:0.4rem;">Advice</span>${esc(a)}</li>`,
      ),
    ].join("");
    adviceSectionHtml = `
      <div class="dryrun-section">
        <div class="dryrun-section-head">
          <h4 class="dryrun-section-title">Actionable Advice &amp; Warnings</h4>
          <button type="button" class="btn btn-secondary btn-sm" data-action="edit-idp-from-dry-run">Edit IDP &amp; Mappings</button>
        </div>
        <ul class="dryrun-advice-list">${itemsHtml}</ul>
      </div>
    `;
  }

  // 3. Resolved Identity & Claim / Assertion Mapping Evaluation
  const ident = r.resolved_identity;
  let identityHtml = "";
  if (ident) {
    let emailHtml = '<span style="color:var(--muted);">Not provided</span>';
    if (ident.email) {
      emailHtml = `<code>${esc(ident.email)}</code>`;
    } else if (ident.synthesized_fallback_email) {
      emailHtml = `<span class="badge badge-amber">Fallback Synthesized</span> <code>${esc(ident.synthesized_fallback_email)}</code>`;
    }
    const mappedAttrs = ident.mapped_user_attributes && typeof ident.mapped_user_attributes === "object"
      ? ident.mapped_user_attributes
      : {};
    const mappedAttrsKeys = Object.keys(mappedAttrs);
    const mappedAttrsHtml = mappedAttrsKeys.length
      ? `<div style="margin-top:0.65rem;">
           <div class="dryrun-kv-label">Mapped User Attributes (<code>user.attributes</code>)</div>
           <pre class="dryrun-code-block">${esc(JSON.stringify(mappedAttrs, null, 2))}</pre>
         </div>`
      : `<div style="margin-top:0.55rem;font-size:0.8rem;color:var(--muted);">Mapped <code>user.attributes</code>: <code>{}</code> (no attributes populated)</div>`;

    identityHtml = `
      <div class="dryrun-kv-grid">
        <div class="dryrun-kv-item">
          <div class="dryrun-kv-label">Subject / NameID</div>
          <div class="dryrun-kv-val"><code>${esc(ident.subject || "—")}</code></div>
        </div>
        <div class="dryrun-kv-item">
          <div class="dryrun-kv-label">Email</div>
          <div class="dryrun-kv-val">${emailHtml}</div>
        </div>
        <div class="dryrun-kv-item">
          <div class="dryrun-kv-label">Email Verified</div>
          <div class="dryrun-kv-val">
            <span class="badge ${ident.email_verified ? "badge-green" : "badge-slate"}">${ident.email_verified ? "true" : "false"}</span>
          </div>
        </div>
        <div class="dryrun-kv-item">
          <div class="dryrun-kv-label">Display Name</div>
          <div class="dryrun-kv-val">${ident.display_name ? esc(ident.display_name) : '<span style="color:var(--muted);">Not provided</span>'}</div>
        </div>
        <div class="dryrun-kv-item">
          <div class="dryrun-kv-label">Session Index / sid</div>
          <div class="dryrun-kv-val">${ident.session_index ? `<code>${esc(ident.session_index)}</code>` : '<span style="color:var(--muted);">Not provided</span>'}</div>
        </div>
      </div>
      ${mappedAttrsHtml}
    `;
  } else {
    identityHtml = `<div style="font-size:0.83rem;color:var(--muted);">No federated identity could be resolved from this response.</div>`;
  }

  let claimMappingsHtml = "";
  if (claimMappings.length) {
    const rowsHtml = claimMappings.map((m) => {
      const statusPill = m.present
        ? '<span class="badge badge-green">Present</span>'
        : '<span class="badge badge-red">Missing</span>';
      const suggestions = Array.isArray(m.suggested_source_claims) ? m.suggested_source_claims : [];
      const suggestionsHtml = suggestions.length
        ? `<div style="margin-top:0.3rem;font-size:0.79rem;color:var(--muted);">
             Candidate claims in response: ${suggestions.map((s) => `<code>${esc(s)}</code>`).join(" ")}
           </div>`
        : "";
      const adviceHtml = m.advice
        ? `<div style="margin-top:${m.present ? "0.25rem" : "0"};font-size:0.81rem;color:${m.present ? "var(--muted)" : "#fde68a"};">${esc(m.advice)}</div>`
        : (!m.present ? `<div style="font-size:0.81rem;color:#fde68a;">Claim/attribute was not returned by the upstream IDP.</div>` : "");
      const valueHtml = m.present
        ? `<code>${esc(formatDryRunValue(m.value))}</code>`
        : "";
      return `
        <tr>
          <td><code>${esc(m.source_claim)}</code></td>
          <td><code>user.attributes.${esc(m.target_attribute)}</code></td>
          <td>${statusPill}</td>
          <td>${valueHtml}${adviceHtml}${suggestionsHtml}</td>
        </tr>
      `;
    }).join("");
    claimMappingsHtml = `
      <div class="table-wrap" style="margin-top:0.75rem;">
        <table>
          <thead>
            <tr>
              <th>Source Claim / Assertion</th>
              <th>Target User Attribute</th>
              <th>Status</th>
              <th>Extracted Value / Advice</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;
  } else {
    claimMappingsHtml = `
      <div style="margin-top:0.75rem;padding:0.65rem 0.8rem;border:1px dashed var(--border);border-radius:6px;font-size:0.82rem;color:var(--muted);display:flex;justify-content:space-between;align-items:center;gap:0.6rem;flex-wrap:wrap;">
        <span>No custom Attribute / Claim Mappings are configured for this Identity Provider.</span>
        <button type="button" class="btn btn-secondary btn-sm" data-action="edit-idp-from-dry-run">Configure Claim Mappings</button>
      </div>
    `;
  }

  const identityAndMappingsSectionHtml = `
    <div class="dryrun-section">
      <div class="dryrun-section-head">
        <h4 class="dryrun-section-title">Resolved Identity &amp; Claim Mapping Evaluation</h4>
        <button type="button" class="btn btn-secondary btn-sm" data-action="edit-idp-from-dry-run">Edit IDP &amp; Mappings</button>
      </div>
      ${identityHtml}
      ${claimMappingsHtml}
    </div>
  `;

  // 4. OIDC Response & Decoded Token Payloads
  let oidcSectionHtml = "";
  if (r.oidc) {
    const oidc = r.oidc;
    const tok = oidc.oauth_token_response;
    const idt = oidc.id_token;
    const at = oidc.access_token;

    const httpStatus = oidc.token_endpoint_http_status;
    const httpBadge = httpStatus != null
      ? `<span class="badge ${httpStatus >= 200 && httpStatus < 300 ? "badge-green" : "badge-red"}">HTTP ${esc(httpStatus)}</span>`
      : '<span class="badge badge-slate">Not called</span>';

    const cbParamsEntries = Object.entries(oidc.callback_params || {});
    const cbParamsHtml = cbParamsEntries.length
      ? cbParamsEntries.map(([k, v]) => `<code>${esc(k)}=${esc(v)}</code>`).join(" ")
      : '<span style="color:var(--muted);">None</span>';

    let tokenMetaHtml = "";
    if (tok) {
      const extraFields = tok.additional_fields && typeof tok.additional_fields === "object"
        ? tok.additional_fields
        : {};
      const extraHtml = Object.keys(extraFields).length
        ? `<details class="dryrun-details" style="margin-top:0.6rem;">
             <summary>Additional OAuth Token Response Fields</summary>
             <pre class="dryrun-code-block">${esc(JSON.stringify(extraFields, null, 2))}</pre>
           </details>`
        : "";
      tokenMetaHtml = `
        <div class="dryrun-kv-grid" style="margin-top:0.65rem;">
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">Token Type</div>
            <div class="dryrun-kv-val"><code>${esc(tok.token_type || "—")}</code></div>
          </div>
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">Expires In</div>
            <div class="dryrun-kv-val">${tok.expires_in != null ? `${esc(tok.expires_in)}s` : "—"}</div>
          </div>
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">Granted Scope</div>
            <div class="dryrun-kv-val"><code>${esc(tok.scope || "—")}</code></div>
          </div>
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">Tokens Returned</div>
            <div class="dryrun-kv-val dryrun-checks-row">
              <span class="badge ${tok.id_token_present ? "badge-green" : "badge-red"}">id_token: ${tok.id_token_present ? "yes" : "no"}</span>
              <span class="badge ${tok.access_token_present ? "badge-green" : "badge-slate"}">access_token: ${tok.access_token_present ? "yes" : "no"}</span>
              <span class="badge ${tok.refresh_token_present ? "badge-blue" : "badge-slate"}">refresh_token: ${tok.refresh_token_present ? "yes" : "no"}</span>
            </div>
          </div>
        </div>
        ${extraHtml}
      `;
    }

    let idTokenHtml = "";
    if (idt) {
      const checks = [
        renderCheckPill(Boolean(idt.signature_verified), "Signature"),
        renderCheckPill(Boolean(idt.issuer_matched), "Issuer (iss)"),
        renderCheckPill(Boolean(idt.audience_matched), "Audience (aud)"),
        renderCheckPill(Boolean(idt.nonce_matched), "Nonce"),
        renderCheckPill(Boolean(idt.not_expired), "Not Expired"),
      ];
      if (idt.was_encrypted) {
        checks.push('<span class="badge badge-blue">JWE Decrypted</span>');
      }
      const verifErrHtml = idt.verification_error
        ? `<div style="margin-top:0.55rem;padding:0.55rem 0.75rem;border-radius:6px;background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.45);color:#fca5a5;font-size:0.82rem;">
             <strong>Verification Error:</strong> ${esc(idt.verification_error)}
           </div>`
        : "";
      idTokenHtml = `
        <div style="margin-top:0.85rem;padding-top:0.75rem;border-top:1px solid var(--border);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.45rem;">
            <strong style="font-size:0.88rem;">ID Token Verification &amp; Decoded JWT</strong>
            <div class="dryrun-checks-row">${checks.join("")}</div>
          </div>
          ${verifErrHtml}
          <div class="row-2" style="margin-top:0.55rem;">
            <div>
              <div class="dryrun-kv-label">Decoded <code>id_token</code> Header</div>
              <pre class="dryrun-code-block">${esc(idt.header ? JSON.stringify(idt.header, null, 2) : "null")}</pre>
            </div>
            <div>
              <div class="dryrun-kv-label">Decoded <code>id_token</code> Payload (Claims)</div>
              <pre class="dryrun-code-block">${esc(idt.payload ? JSON.stringify(idt.payload, null, 2) : "null")}</pre>
            </div>
          </div>
        </div>
      `;
    }

    let accessTokenHtml = "";
    if (at) {
      const isJwt = at.format === "jwt" || Boolean(at.header || at.payload);
      accessTokenHtml = `
        <div style="margin-top:0.85rem;padding-top:0.75rem;border-top:1px solid var(--border);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <strong style="font-size:0.88rem;">Access Token Inspection</strong>
            <span class="badge ${isJwt ? "badge-blue" : "badge-slate"}">${isJwt ? "JWT Access Token" : "Opaque access token (non-JWT)"}</span>
          </div>
          ${isJwt
            ? `<div class="row-2" style="margin-top:0.55rem;">
                 <div>
                   <div class="dryrun-kv-label">Decoded <code>access_token</code> Header</div>
                   <pre class="dryrun-code-block">${esc(at.header ? JSON.stringify(at.header, null, 2) : "null")}</pre>
                 </div>
                 <div>
                   <div class="dryrun-kv-label">Decoded <code>access_token</code> Payload</div>
                   <pre class="dryrun-code-block">${esc(at.payload ? JSON.stringify(at.payload, null, 2) : "null")}</pre>
                 </div>
               </div>`
            : `<div style="margin-top:0.4rem;font-size:0.82rem;color:var(--muted);">
                 The upstream IDP returned an opaque access token (non-JWT). Raw token values are never stored or displayed.
               </div>`
          }
        </div>
      `;
    }

    oidcSectionHtml = `
      <div class="dryrun-section">
        <div class="dryrun-section-head">
          <h4 class="dryrun-section-title">OIDC / OAuth 2.0 Response &amp; Decoded Tokens</h4>
          <div class="dryrun-checks-row">
            <span class="badge ${oidc.code_received ? "badge-green" : "badge-red"}">Auth Code: ${oidc.code_received ? "Received" : "Missing"}</span>
            ${httpBadge}
          </div>
        </div>
        <div class="dryrun-kv-item">
          <div class="dryrun-kv-label">Authorization Callback Query Parameters</div>
          <div class="dryrun-kv-val" style="display:flex;flex-wrap:wrap;gap:0.35rem;">${cbParamsHtml}</div>
        </div>
        ${tokenMetaHtml}
        ${idTokenHtml}
        ${accessTokenHtml}
      </div>
    `;
  }

  // 5. SAML 2.0 Response & Decoded Assertion
  let samlSectionHtml = "";
  if (r.saml) {
    const saml = r.saml;
    const asrt = saml.assertion;
    const isSuccessStatus = typeof saml.status_code === "string" && saml.status_code.endsWith(":Success");
    const statusCodeBadge = saml.status_code
      ? `<span class="badge ${isSuccessStatus ? "badge-green" : "badge-red"}">${esc(saml.status_code)}</span>`
      : '<span class="badge badge-slate">No StatusCode</span>';

    let assertionHtml = "";
    if (asrt) {
      const sigBadge = asrt.signature_present
        ? '<span class="badge badge-green">✓ XML Signature Present</span>'
        : '<span class="badge badge-amber">⚠ Unsigned Assertion / Response</span>';
      let certBadge = '<span class="badge badge-slate">Certificate: Not Configured</span>';
      if (asrt.certificate_matches_config === true) {
        certBadge = '<span class="badge badge-green">✓ Certificate Matches Config</span>';
      } else if (asrt.certificate_matches_config === false) {
        certBadge = '<span class="badge badge-red">✕ Certificate Mismatch</span>';
      }

      const audiencesHtml = Array.isArray(asrt.audiences) && asrt.audiences.length
        ? asrt.audiences.map((a) => `<code>${esc(a)}</code>`).join(" ")
        : '<span style="color:var(--muted);">None</span>';

      const attrEntries = Object.entries(asrt.attributes || {});
      const attrsHtml = attrEntries.length
        ? `<div class="table-wrap" style="margin-top:0.75rem;">
             <table>
               <thead>
                 <tr>
                   <th>SAML Attribute Name</th>
                   <th>Extracted Value(s)</th>
                 </tr>
               </thead>
               <tbody>
                 ${attrEntries.map(([k, v]) => `
                   <tr>
                     <td><code>${esc(k)}</code></td>
                     <td><code>${esc(formatDryRunValue(v))}</code></td>
                   </tr>
                 `).join("")}
               </tbody>
             </table>
           </div>`
        : `<div style="margin-top:0.65rem;font-size:0.82rem;color:var(--muted);">No <code>&lt;saml:AttributeStatement&gt;</code> attributes found in this assertion.</div>`;

      assertionHtml = `
        <div style="margin-top:0.85rem;padding-top:0.75rem;border-top:1px solid var(--border);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.55rem;">
            <strong style="font-size:0.88rem;">Parsed &lt;saml:Assertion&gt;</strong>
            <div class="dryrun-checks-row">${sigBadge}${certBadge}</div>
          </div>
          <div class="dryrun-kv-grid">
            <div class="dryrun-kv-item">
              <div class="dryrun-kv-label">Assertion Issuer</div>
              <div class="dryrun-kv-val"><code>${esc(asrt.issuer || "—")}</code></div>
            </div>
            <div class="dryrun-kv-item">
              <div class="dryrun-kv-label">Subject NameID</div>
              <div class="dryrun-kv-val">
                <code>${esc(asrt.subject_name_id || "—")}</code>
                ${asrt.name_id_format ? `<div style="font-size:0.74rem;color:var(--muted);margin-top:0.15rem;">Format: ${esc(asrt.name_id_format)}</div>` : ""}
              </div>
            </div>
            <div class="dryrun-kv-item">
              <div class="dryrun-kv-label">SessionIndex</div>
              <div class="dryrun-kv-val"><code>${esc(asrt.session_index || "—")}</code></div>
            </div>
            <div class="dryrun-kv-item">
              <div class="dryrun-kv-label">AuthnInstant &amp; Context</div>
              <div class="dryrun-kv-val">
                <div>${esc(asrt.authn_instant || "—")}</div>
                ${asrt.authn_context_class_ref ? `<div style="font-size:0.74rem;color:var(--muted);margin-top:0.15rem;">${esc(asrt.authn_context_class_ref)}</div>` : ""}
              </div>
            </div>
            <div class="dryrun-kv-item">
              <div class="dryrun-kv-label">Conditions (NotBefore / NotOnOrAfter)</div>
              <div class="dryrun-kv-val">
                <div>NotBefore: <code>${esc(asrt.not_before || "—")}</code></div>
                <div style="margin-top:0.15rem;">NotOnOrAfter: <code>${esc(asrt.not_on_or_after || "—")}</code></div>
              </div>
            </div>
            <div class="dryrun-kv-item">
              <div class="dryrun-kv-label">Audience Restriction</div>
              <div class="dryrun-kv-val">${audiencesHtml}</div>
            </div>
          </div>
          ${attrsHtml}
        </div>
      `;
    }

    const xmlHtml = saml.decoded_xml
      ? `<div style="margin-top:0.85rem;padding-top:0.75rem;border-top:1px solid var(--border);">
           <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
             <div class="dryrun-kv-label">Decoded &lt;samlp:Response&gt; XML</div>
             <button type="button" class="btn btn-secondary btn-sm" data-action="copy-active-dry-run-saml-xml">Copy XML</button>
           </div>
           <pre class="dryrun-code-block">${esc(saml.decoded_xml)}</pre>
         </div>`
      : "";

    samlSectionHtml = `
      <div class="dryrun-section">
        <div class="dryrun-section-head">
          <h4 class="dryrun-section-title">SAML 2.0 Response &amp; Decoded Assertion</h4>
          ${statusCodeBadge}
        </div>
        <div class="dryrun-kv-grid">
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">Response Issuer</div>
            <div class="dryrun-kv-val"><code>${esc(saml.issuer || "—")}</code></div>
          </div>
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">Destination</div>
            <div class="dryrun-kv-val"><code>${esc(saml.destination || "—")}</code></div>
          </div>
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">Response ID / InResponseTo</div>
            <div class="dryrun-kv-val">
              <div>ID: <code>${esc(saml.response_id || "—")}</code></div>
              <div style="margin-top:0.15rem;">InResponseTo: <code>${esc(saml.in_response_to || "—")}</code></div>
            </div>
          </div>
          <div class="dryrun-kv-item">
            <div class="dryrun-kv-label">IssueInstant &amp; StatusMessage</div>
            <div class="dryrun-kv-val">
              <div>${esc(saml.issue_instant || "—")}</div>
              ${saml.status_message ? `<div style="font-size:0.78rem;color:#fde68a;margin-top:0.15rem;">${esc(saml.status_message)}</div>` : ""}
            </div>
          </div>
        </div>
        ${assertionHtml}
        ${xmlHtml}
      </div>
    `;
  }

  bodyEl.innerHTML = `${outcomeBannerHtml}${adviceSectionHtml}${identityAndMappingsSectionHtml}${oidcSectionHtml}${samlSectionHtml}`;
}

function openTokenPolicyReview() {
  const rawAttrs = (document.getElementById("polTenantAttrs").value || "").trim();
  if (rawAttrs) {
    try {
      const parsed = JSON.parse(rawAttrs);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        showTenantAttributesError(
          "polTenantAttrs",
          "polTenantAttrsError",
          "Tenant attributes must be a JSON object.",
        );
        return;
      }
    } catch (error) {
      showTenantAttributesError(
        "polTenantAttrs",
        "polTenantAttrsError",
        `Invalid JSON: ${error.message}`,
      );
      return;
    }
  }

  const accessTtl = readDurationField("polAccessTtl", { min: 1, label: "Access Token TTL" });
  if (!accessTtl.ok) return;
  const idTtl = readDurationField("polIdTtl", { min: 1, label: "ID Token TTL" });
  if (!idTtl.ok) return;
  const refreshTtl = readDurationField("polRefreshTtl", { min: 1, label: "Refresh Token TTL" });
  if (!refreshTtl.ok) return;
  const keyGrace = readDurationField("polKeyGrace", { min: 0, label: "Deactivated Key JWKS Grace" });
  if (!keyGrace.ok) return;
  const sessionMaxTtl = readDurationField("polSessionMaxTtl", { min: 60, defaultValue: 43200, label: "Session Max TTL" });
  if (!sessionMaxTtl.ok) return;
  const sessionInactivity = readDurationField("polSessionInactivity", { min: 1, allowEmpty: true, label: "Session Inactivity Timeout" });
  if (!sessionInactivity.ok) return;
  const teMaxTtl = readDurationField("polTeMaxTtl", { min: 1, defaultValue: 300, label: "Max Exchanged Token TTL" });
  if (!teMaxTtl.ok) return;
  const dpopMaxAge = readDurationField("polDpopMaxAge", { min: 5, defaultValue: 60, label: "DPoP Proof Max Age" });
  if (!dpopMaxAge.ok) return;
  const parTtl = readDurationField("polParTtl", { min: 10, defaultValue: 90, label: "PAR Request URI TTL" });
  if (!parTtl.ok) return;
  const secRotGrace = readDurationField("polSecRotGrace", { min: 0, max: 604800, defaultValue: 86400, label: "Client secret rotation grace period" });
  if (!secRotGrace.ok) return;
  if (!validateWebhookSecretRequiresUrl("polSecRotWebhookUrl", "polSecRotWebhookSecret", "Fallback webhook URL")) {
    return;
  }

  const summary = [
    ["Access token TTL", formatDurationSecs(accessTtl.value)],
    ["ID token TTL", formatDurationSecs(idTtl.value)],
    ["Refresh token TTL", formatDurationSecs(refreshTtl.value)],
    ["Signing key JWKS grace", formatDurationSecs(keyGrace.value)],
    ["Session max TTL", formatDurationSecs(sessionMaxTtl.value)],
    ["Session inactivity timeout", sessionInactivity.value != null ? formatDurationSecs(sessionInactivity.value) : "Disabled"],
    ["Client secret rotation policy", formatSecretRotationPolicy(document.getElementById("polSecRotPolicy").value)],
    ["Client secret rotation grace", formatDurationSecs(secRotGrace.value)],
    ["PKCE for public clients", document.getElementById("polRequirePkce").checked ? "Required" : "Not required"],
    ["Groups in access tokens", document.getElementById("polGroupsAccess").checked ? "Included" : "Not included"],
    ["Groups in ID tokens", document.getElementById("polGroupsId").checked ? "Included" : "Not included"],
  ];
  document.getElementById("tokenPolicyReviewSummary").innerHTML =
    '<dl class="review-list">' +
    summary.map(([label, value]) =>
      `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`,
    ).join("") +
    "</dl>";
  openModal("tokenPolicyReviewModal");
}

async function confirmTenantPolicyReview() {
  const button = document.getElementById("confirmTokenPolicyBtn");
  button.disabled = true;
  button.textContent = "Applying...";
  try {
    const saved = await saveTenantPolicy("Tenant settings updated.");
    if (saved) closeModal("tokenPolicyReviewModal");
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
    button.textContent = "Apply Changes";
  }
}

async function saveTenantPolicy(successMessage = "Tenant settings updated.") {
  let attributes = {};
  const rawAttrs = (document.getElementById("polTenantAttrs").value || "").trim();
  if (rawAttrs) {
    try {
      const parsed = JSON.parse(rawAttrs);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        attributes = parsed;
      } else {
        showTenantAttributesError(
          "polTenantAttrs",
          "polTenantAttrsError",
          "Tenant attributes must be a JSON object.",
        );
        return;
      }
    } catch (e) {
      showTenantAttributesError(
        "polTenantAttrs",
        "polTenantAttrsError",
        `Invalid JSON: ${e.message}`,
      );
      return;
    }
  }
  const swJwksRaw = document.getElementById("polDcrSoftwareJwks").value.trim();
  let swJwks = null;
  if (swJwksRaw) {
    try {
      swJwks = JSON.parse(swJwksRaw);
    } catch {
      return toast("DCR Trusted Software Statement JWKS must be valid JSON.", true);
    }
  }
  const branding = validateAndReadBranding();
  if (!branding) {
    return false;
  }
  const accessTtl = readDurationField("polAccessTtl", { min: 1, label: "Access Token TTL" });
  if (!accessTtl.ok) return false;
  const idTtl = readDurationField("polIdTtl", { min: 1, label: "ID Token TTL" });
  if (!idTtl.ok) return false;
  const refreshTtl = readDurationField("polRefreshTtl", { min: 1, label: "Refresh Token TTL" });
  if (!refreshTtl.ok) return false;
  const keyGrace = readDurationField("polKeyGrace", { min: 0, label: "Deactivated Key JWKS Grace" });
  if (!keyGrace.ok) return false;
  const sessionMaxTtl = readDurationField("polSessionMaxTtl", { min: 60, defaultValue: 43200, label: "Session Max TTL" });
  if (!sessionMaxTtl.ok) return false;
  const sessionInactivity = readDurationField("polSessionInactivity", { min: 1, allowEmpty: true, label: "Session Inactivity Timeout" });
  if (!sessionInactivity.ok) return false;
  const teMaxTtl = readDurationField("polTeMaxTtl", { min: 1, defaultValue: 300, label: "Max Exchanged Token TTL" });
  if (!teMaxTtl.ok) return false;
  const dpopMaxAge = readDurationField("polDpopMaxAge", { min: 5, defaultValue: 60, label: "DPoP Proof Max Age" });
  if (!dpopMaxAge.ok) return false;
  const parTtl = readDurationField("polParTtl", { min: 10, defaultValue: 90, label: "PAR Request URI TTL" });
  if (!parTtl.ok) return false;
  const secRotGrace = readDurationField("polSecRotGrace", { min: 0, max: 604800, defaultValue: 86400, label: "Client secret rotation grace period" });
  if (!secRotGrace.ok) return false;
  const regVerifTtl = readDurationField("polRegVerifTtl", { min: 60, defaultValue: 86400, label: "Verification Token TTL" });
  if (!regVerifTtl.ok) return false;
  const regRateWindow = readDurationField("polRegRateWindow", { min: 1, defaultValue: 300, label: "IP Throttle Window" });
  if (!regRateWindow.ok) return false;
  const regBotMinSecs = readDurationField("polRegBotMinSecs", { min: 0, defaultValue: 0, label: "Min Form Submit Time" });
  if (!regBotMinSecs.ok) return false;
  if (!validateWebhookSecretRequiresUrl("polSecRotWebhookUrl", "polSecRotWebhookSecret", "Fallback webhook URL")) {
    return false;
  }

  const secRotWebhookUrl = document.getElementById("polSecRotWebhookUrl").value.trim() || null;
  const secRotWebhookSecretInput = document.getElementById("polSecRotWebhookSecret").value;
  const secRotClearSecret = document.getElementById("polSecRotClearSecret").checked;
  const clientSecretRotation = {
    policy: document.getElementById("polSecRotPolicy").value || "manual",
    grace_period_secs: secRotGrace.value,
    default_admin_email: document.getElementById("polSecRotAdminEmail").value.trim() || null,
    default_webhook_url: secRotWebhookUrl,
  };
  if (secRotWebhookSecretInput) {
    clientSecretRotation.default_webhook_secret = secRotWebhookSecretInput;
  } else if (secRotClearSecret) {
    clientSecretRotation.default_webhook_secret = "";
  }
  const updated = {
    ...(state.settings || {}),
    access_token_ttl_secs: accessTtl.value,
    id_token_ttl_secs: idTtl.value,
    refresh_token_ttl_secs: refreshTtl.value,
    key_grace_period_secs: keyGrace.value,
    session_policy: {
      max_ttl_secs: sessionMaxTtl.value,
      inactivity_timeout_secs: sessionInactivity.value,
    },
    client_secret_rotation: clientSecretRotation,
    require_pkce_for_public_clients: document.getElementById("polRequirePkce").checked,
    include_groups_in_access_token: document.getElementById("polGroupsAccess").checked,
    include_groups_in_id_token: document.getElementById("polGroupsId").checked,
    allowed_grants: getCheckedGrants("polGrantsGrid"),
    supported_scopes: state.settings.supported_scopes || [],
    resource_policy: {
      require_registered_resources: document.getElementById("polResRequireRegistered").checked,
      default_client_access: document.getElementById("polResDefaultAccess").value || "deny_by_default",
    },
    hooks: state.settings.hooks,
    external_apis: state.settings.external_apis || [],
    attributes,
    cimd: {
      enabled: document.getElementById("polCimdEnabled").checked,
      block_private_networks: document.getElementById("polCimdBlockPrivate").checked,
      allowed_domains: document.getElementById("polCimdAllowedDomains").value.split(",").map((s) => s.trim()).filter(Boolean),
      blocked_domains: document.getElementById("polCimdBlockedDomains").value.split(",").map((s) => s.trim()).filter(Boolean),
      allowed_scopes: document.getElementById("polCimdAllowedScopes").value.split(/\s+/).filter(Boolean),
      blocked_scopes: document.getElementById("polCimdBlockedScopes").value.split(/\s+/).filter(Boolean),
      allowed_grants: getCheckedGrants("polCimdGrantsGrid"),
      require_private_key_jwt_for_obo: document.getElementById("polCimdRequireJwtObo").checked,
      resource_policy: {
        default_access: document.getElementById("polCimdResDefault").value || "deny_all",
        honor_document_resources: document.getElementById("polCimdResHonorDoc").checked,
        allowed_resources: document.getElementById("polCimdResAllowed").value.split(",").map((s) => s.trim()).filter(Boolean),
        blocked_resources: document.getElementById("polCimdResBlocked").value.split(",").map((s) => s.trim()).filter(Boolean),
      },
    },
    token_exchange: {
      enabled: document.getElementById("polTeEnabled").checked,
      allow_impersonation: document.getElementById("polTeAllowImpersonation").checked,
      require_actor_token: document.getElementById("polTeRequireActorToken").checked,
      require_scope_downscoping: document.getElementById("polTeDownscope").checked,
      max_delegation_depth: Number(document.getElementById("polTeMaxDepth").value) || 3,
      max_ttl_secs: teMaxTtl.value,
      blocked_scopes: document.getElementById("polTeBlockedScopes").value.split(/\s+/).filter(Boolean),
      allowed_audiences: document.getElementById("polTeAllowedAudiences").value.split(",").map((s) => s.trim()).filter(Boolean),
    },
    dpop: {
      enabled: document.getElementById("polDpopEnabled").checked,
      require_dpop_for_public_clients: document.getElementById("polDpopRequirePublic").checked,
      require_nonce: document.getElementById("polDpopRequireNonce").checked,
      proof_max_age_secs: dpopMaxAge.value,
      allowed_algs: document.getElementById("polDpopAlgs").value.split(/\s+/).filter(Boolean),
    },
    par: {
      enabled: document.getElementById("polParEnabled").checked,
      require_pushed_authorization_requests: document.getElementById("polParRequire").checked,
      request_uri_ttl_secs: parTtl.value,
    },
    dcr: {
      ...(state.settings.dcr || {}),
      enabled: document.getElementById("polDcrEnabled").checked,
      require_initial_access_token: document.getElementById("polDcrRequireIat").checked,
      required_initial_access_scope: document.getElementById("polDcrIatScope").value.trim() || "rciam:dcr",
      allowed_grants: document.getElementById("polDcrAllowedGrants").value.split(/\s+/).filter(Boolean),
      allowed_auth_methods: document.getElementById("polDcrAllowedAuthMethods").value.split(/\s+/).filter(Boolean),
      allowed_scopes: document.getElementById("polDcrAllowedScopes").value.split(/\s+/).filter(Boolean),
      blocked_scopes: document.getElementById("polDcrBlockedScopes").value.split(/\s+/).filter(Boolean),
      resource_policy: {
        default_access: document.getElementById("polDcrResDefault").value || "deny_all",
        allowed_resources: document.getElementById("polDcrResAllowed").value.split(",").map((s) => s.trim()).filter(Boolean),
        default_resources: document.getElementById("polDcrResDefaultResources").value.split(",").map((s) => s.trim()).filter(Boolean),
        blocked_resources: document.getElementById("polDcrResBlocked").value.split(",").map((s) => s.trim()).filter(Boolean),
      },
      default_consent_required: document.getElementById("polDcrDefaultConsent").checked,
      require_https_redirect_uris: document.getElementById("polDcrRequireHttpsRedirect").checked,
      trusted_software_statement_jwks: swJwks,
    },
    self_registration: {
      enabled: document.getElementById("polRegEnabled").checked,
      allowed_email_domains: document.getElementById("polRegAllowedDomains").value.split(",").map((s) => s.trim()).filter(Boolean),
      blocked_email_domains: document.getElementById("polRegBlockedDomains").value.split(",").map((s) => s.trim()).filter(Boolean),
      allowed_ip_cidrs: document.getElementById("polRegAllowedCidrs").value.split(",").map((s) => s.trim()).filter(Boolean),
      blocked_ip_cidrs: document.getElementById("polRegBlockedCidrs").value.split(",").map((s) => s.trim()).filter(Boolean),
      require_email_verification: document.getElementById("polRegRequireEmailVerif").checked,
      verification_token_ttl_secs: regVerifTtl.value,
      default_groups: document.getElementById("polRegDefaultGroups").value.split(",").map((s) => s.trim()).filter(Boolean),
      rate_limit_max_requests: Number(document.getElementById("polRegRateMax").value) || 10,
      rate_limit_window_secs: regRateWindow.value,
      captcha: {
        enabled: document.getElementById("polRegCaptchaEnabled").checked,
        provider: document.getElementById("polRegCaptchaProvider").value || "builtin",
        site_key: document.getElementById("polRegCaptchaSiteKey").value.trim() || null,
        secret_key: document.getElementById("polRegCaptchaSecretKey").value.trim() || null,
      },
      bot_detection: {
        honeypot_enabled: document.getElementById("polRegBotHoneypot").checked,
        min_submit_secs: regBotMinSecs.value,
        block_suspicious_user_agents: document.getElementById("polRegBotUa").checked,
      },
    },
    password_policy: {
      min_length: Number(document.getElementById("polPwMinLen").value) || 8,
      max_length: Number(document.getElementById("polPwMaxLen").value) || 128,
      require_uppercase: document.getElementById("polPwUpper").checked,
      require_lowercase: document.getElementById("polPwLower").checked,
      require_digit: document.getElementById("polPwDigit").checked,
      require_special: document.getElementById("polPwSpecial").checked,
      disallow_email_substring: document.getElementById("polPwNoEmail").checked,
      forbidden_passwords: document.getElementById("polPwForbidden").value.split(",").map((s) => s.trim()).filter(Boolean),
    },
    branding,
  };
  await api("/tenant/settings", { method: "PUT", body: JSON.stringify(updated) });
  toast(successMessage);
  await refreshAll();
  return true;
}

const BRANDING_PRESET_DEFAULTS = {
  modern: {
    light: { primary: "#f97316", accent: "#3b82f6", background: "#f8fafc", surface: "#ffffff", text: "#0f172a", muted: "#64748b", border: "#e2e8f0" },
    dark: { primary: "#f97316", accent: "#60a5fa", background: "#0b1120", surface: "#111827", text: "#f1f5f9", muted: "#94a3b8", border: "#263248" },
  },
  minimal: {
    light: { primary: "#18181b", accent: "#52525b", background: "#ffffff", surface: "#fafafa", text: "#18181b", muted: "#71717a", border: "#e4e4e7" },
    dark: { primary: "#f4f4f5", accent: "#a1a1aa", background: "#09090b", surface: "#18181b", text: "#fafafa", muted: "#a1a1aa", border: "#27272a" },
  },
  corporate: {
    light: { primary: "#1d4ed8", accent: "#0284c7", background: "#f1f5f9", surface: "#ffffff", text: "#0f172a", muted: "#475569", border: "#cbd5e1" },
    dark: { primary: "#3b82f6", accent: "#38bdf8", background: "#0f172a", surface: "#1e293b", text: "#f8fafc", muted: "#94a3b8", border: "#334155" },
  },
};

const BRANDING_COLOR_TOKENS = [
  { key: "primary_color", suffix: "PrimaryColor", label: "Primary Color", defaultKey: "primary" },
  { key: "accent_color", suffix: "AccentColor", label: "Accent Color", defaultKey: "accent" },
  { key: "background_color", suffix: "BackgroundColor", label: "Background Color", defaultKey: "background" },
  { key: "surface_color", suffix: "SurfaceColor", label: "Surface Color", defaultKey: "surface" },
  { key: "text_color", suffix: "TextColor", label: "Text Color", defaultKey: "text" },
];

const BRANDING_URL_FIELDS = [
  { id: "brandLogoUrl", key: "logo_url", label: "Logo URL" },
  { id: "brandFaviconUrl", key: "favicon_url", label: "Favicon URL" },
  { id: "brandSupportUrl", key: "support_url", label: "Support URL" },
  { id: "brandPrivacyUrl", key: "privacy_url", label: "Privacy Policy URL" },
  { id: "brandTermsUrl", key: "terms_url", label: "Terms of Service URL" },
];

function getEffectiveBrandingPreviewMode(colorMode) {
  if (colorMode === "light" || colorMode === "dark") return colorMode;
  return state.brandingPreviewSimMode || "light";
}

function getBrandingPresetPalette(preset, colorMode) {
  const presetEntry = BRANDING_PRESET_DEFAULTS[preset] || BRANDING_PRESET_DEFAULTS.modern;
  const effMode = getEffectiveBrandingPreviewMode(colorMode);
  return presetEntry[effMode] || presetEntry.light;
}

function isValidBrandingUrl(value) {
  if (!value) return true;
  if (value.startsWith("/")) return true;
  if (value.startsWith("https://")) return true;
  if (value.startsWith("http://localhost") || value.startsWith("http://127.0.0.1")) return true;
  return false;
}

function isValidHexColor(value) {
  if (!value) return true;
  return /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(value);
}

function hexToPickerValue(hex, fallback = "#000000") {
  if (!isValidHexColor(hex) || !hex) return fallback;
  if (hex.length === 4) {
    return `#${hex[1]}${hex[1]}${hex[2]}${hex[2]}${hex[3]}${hex[3]}`.toLowerCase();
  }
  return hex.slice(0, 7).toLowerCase();
}

function showBrandingError(message) {
  const el = document.getElementById("brandingValidationError");
  if (!el) return;
  if (!message) {
    el.textContent = "";
    el.style.display = "none";
  } else {
    el.textContent = message;
    el.style.display = "block";
  }
}

function renderBranding(branding = {}) {
  showBrandingError("");
  document.getElementById("brandDisplayName").value = branding.display_name || "";
  document.getElementById("brandTagline").value = branding.tagline || "";
  document.getElementById("brandLogoUrl").value = branding.logo_url || "";
  document.getElementById("brandLogoAlt").value = branding.logo_alt || "";
  document.getElementById("brandFaviconUrl").value = branding.favicon_url || "";
  document.getElementById("brandSupportUrl").value = branding.support_url || "";
  document.getElementById("brandPrivacyUrl").value = branding.privacy_url || "";
  document.getElementById("brandTermsUrl").value = branding.terms_url || "";
  document.getElementById("brandFooterText").value = branding.footer_text || "";

  document.getElementById("brandPreset").value = branding.preset || "modern";
  document.getElementById("brandColorMode").value = branding.color_mode || "auto";
  document.getElementById("brandLayout").value = branding.layout || "centered";
  document.getElementById("brandBorderRadius").value = branding.border_radius || "rounded";
  document.getElementById("brandFontFamily").value = branding.font_family || "system";

  for (const field of BRANDING_URL_FIELDS) {
    document.getElementById(field.id)?.classList.remove("input-invalid");
  }

  const palette = getBrandingPresetPalette(
    document.getElementById("brandPreset").value,
    document.getElementById("brandColorMode").value
  );
  for (const token of BRANDING_COLOR_TOKENS) {
    const val = branding[token.key] || "";
    const hexEl = document.getElementById(`brand${token.suffix}Hex`);
    const pickerEl = document.getElementById(`brand${token.suffix}Picker`);
    if (hexEl) {
      hexEl.value = val;
      hexEl.placeholder = `Default (${palette[token.defaultKey]})`;
      hexEl.classList.remove("input-invalid");
    }
    if (pickerEl) {
      pickerEl.value = hexToPickerValue(val, palette[token.defaultKey]);
    }
  }

  updateBrandingPreview();
}

function syncColorFromPicker(suffix) {
  const pickerEl = document.getElementById(`brand${suffix}Picker`);
  const hexEl = document.getElementById(`brand${suffix}Hex`);
  if (!pickerEl || !hexEl) return;
  hexEl.value = pickerEl.value;
  hexEl.classList.remove("input-invalid");
  showBrandingError("");
  updateBrandingPreview();
}

function syncColorFromHex(suffix) {
  const pickerEl = document.getElementById(`brand${suffix}Picker`);
  const hexEl = document.getElementById(`brand${suffix}Hex`);
  if (!pickerEl || !hexEl) return;
  const raw = hexEl.value.trim();
  if (!raw) {
    hexEl.classList.remove("input-invalid");
    const token = BRANDING_COLOR_TOKENS.find((t) => t.suffix === suffix);
    const palette = getBrandingPresetPalette(
      document.getElementById("brandPreset").value,
      document.getElementById("brandColorMode").value
    );
    if (token) pickerEl.value = palette[token.defaultKey];
    showBrandingError("");
    updateBrandingPreview();
    return;
  }
  if (isValidHexColor(raw)) {
    hexEl.classList.remove("input-invalid");
    pickerEl.value = hexToPickerValue(raw, pickerEl.value);
    showBrandingError("");
    updateBrandingPreview();
  } else {
    hexEl.classList.add("input-invalid");
  }
}

function resetBrandColor(suffix) {
  const hexEl = document.getElementById(`brand${suffix}Hex`);
  if (!hexEl) return;
  hexEl.value = "";
  syncColorFromHex(suffix);
}

function clearAllBrandColors() {
  for (const token of BRANDING_COLOR_TOKENS) {
    const hexEl = document.getElementById(`brand${token.suffix}Hex`);
    if (hexEl) hexEl.value = "";
  }
  onBrandingThemeOptionChange();
}

function onBrandingThemeOptionChange() {
  const preset = document.getElementById("brandPreset").value;
  const colorMode = document.getElementById("brandColorMode").value;
  const palette = getBrandingPresetPalette(preset, colorMode);
  for (const token of BRANDING_COLOR_TOKENS) {
    const hexEl = document.getElementById(`brand${token.suffix}Hex`);
    const pickerEl = document.getElementById(`brand${token.suffix}Picker`);
    if (hexEl) {
      hexEl.placeholder = `Default (${palette[token.defaultKey]})`;
      if (!hexEl.value.trim() && pickerEl) {
        pickerEl.value = palette[token.defaultKey];
      }
    }
  }
  updateBrandingPreview();
}

function setBrandingPreviewSimMode(mode) {
  state.brandingPreviewSimMode = mode === "dark" ? "dark" : "light";
  onBrandingThemeOptionChange();
}

function resetBrandingToDefaults() {
  renderBranding({
    preset: "modern",
    color_mode: "auto",
    layout: "centered",
    border_radius: "rounded",
    font_family: "system",
  });
}

function validateAndReadBranding() {
  showBrandingError("");
  const errors = [];

  for (const field of BRANDING_URL_FIELDS) {
    const el = document.getElementById(field.id);
    if (!el) continue;
    const val = el.value.trim();
    if (!isValidBrandingUrl(val)) {
      el.classList.add("input-invalid");
      errors.push(`${field.label} must start with https://, http://localhost, http://127.0.0.1, or /`);
    } else {
      el.classList.remove("input-invalid");
    }
  }

  const colors = {};
  for (const token of BRANDING_COLOR_TOKENS) {
    const hexEl = document.getElementById(`brand${token.suffix}Hex`);
    const val = (hexEl?.value || "").trim();
    if (!isValidHexColor(val)) {
      hexEl?.classList.add("input-invalid");
      errors.push(`${token.label} must be a valid CSS hex color (#RGB, #RRGGBB, or #RRGGBBAA).`);
    } else {
      hexEl?.classList.remove("input-invalid");
      colors[token.key] = val || null;
    }
  }

  if (errors.length > 0) {
    const msg = errors[0];
    showBrandingError(msg);
    toast(msg, true);
    return null;
  }

  const opt = (id) => {
    const v = (document.getElementById(id)?.value || "").trim();
    return v || null;
  };

  return {
    display_name: opt("brandDisplayName"),
    logo_url: opt("brandLogoUrl"),
    logo_alt: opt("brandLogoAlt"),
    favicon_url: opt("brandFaviconUrl"),
    tagline: opt("brandTagline"),
    support_url: opt("brandSupportUrl"),
    privacy_url: opt("brandPrivacyUrl"),
    terms_url: opt("brandTermsUrl"),
    footer_text: opt("brandFooterText"),
    preset: document.getElementById("brandPreset")?.value || "modern",
    color_mode: document.getElementById("brandColorMode")?.value || "auto",
    layout: document.getElementById("brandLayout")?.value || "centered",
    border_radius: document.getElementById("brandBorderRadius")?.value || "rounded",
    font_family: document.getElementById("brandFontFamily")?.value || "system",
    ...colors,
  };
}

async function saveBrandingSettings() {
  showBrandingError("");
  try {
    const saved = await saveTenantPolicy("Branding & theme settings updated.");
    if (saved) {
      showBrandingError("");
    }
  } catch (err) {
    const msg = err?.message || "Failed to save branding & theme settings.";
    showBrandingError(msg);
    showError(err);
  }
}

function updateBrandingPreview() {
  const stage = document.getElementById("brandingPreviewStage");
  const metaEl = document.getElementById("brandingPreviewMeta");
  const modeToggle = document.getElementById("brandingPreviewModeToggle");
  if (!stage) return;

  const preset = document.getElementById("brandPreset")?.value || "modern";
  const colorMode = document.getElementById("brandColorMode")?.value || "auto";
  const layout = document.getElementById("brandLayout")?.value || "centered";
  const radius = document.getElementById("brandBorderRadius")?.value || "rounded";
  const font = document.getElementById("brandFontFamily")?.value || "system";

  const effMode = getEffectiveBrandingPreviewMode(colorMode);
  const palette = getBrandingPresetPalette(preset, colorMode);

  if (modeToggle) {
    modeToggle.style.display = colorMode === "auto" ? "inline-flex" : "none";
    modeToggle.querySelectorAll(".preview-mode-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === effMode);
    });
  }
  if (metaEl) {
    metaEl.textContent = `${preset} · ${colorMode}${colorMode === "auto" ? ` (${effMode})` : ""} · ${layout.replace("_", " ")}`;
  }

  const pickColor = (suffix, fallback) => {
    const raw = (document.getElementById(`brand${suffix}Hex`)?.value || "").trim();
    return raw && isValidHexColor(raw) ? raw : fallback;
  };

  const primary = pickColor("PrimaryColor", palette.primary);
  const accent = pickColor("AccentColor", palette.accent);
  const bg = pickColor("BackgroundColor", palette.background);
  const surface = pickColor("SurfaceColor", palette.surface);
  const text = pickColor("TextColor", palette.text);

  const radiusMap = {
    sharp: { card: "3px", btn: "3px" },
    rounded: { card: "12px", btn: "8px" },
    pill: { card: "20px", btn: "999px" },
  };
  const r = radiusMap[radius] || radiusMap.rounded;

  const fontMap = {
    system: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
    sans: '"Inter", "Helvetica Neue", Arial, sans-serif',
    serif: 'Georgia, "Times New Roman", Times, serif',
    mono: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
  };

  const shadow = preset === "minimal"
    ? "none"
    : preset === "corporate"
      ? "0 4px 14px rgba(15, 23, 42, 0.08)"
      : "0 12px 28px -6px rgba(15, 23, 42, 0.14)";

  stage.style.setProperty("--prev-primary", primary);
  stage.style.setProperty("--prev-accent", accent);
  stage.style.setProperty("--prev-bg", bg);
  stage.style.setProperty("--prev-surface", surface);
  stage.style.setProperty("--prev-text", text);
  stage.style.setProperty("--prev-muted", palette.muted);
  stage.style.setProperty("--prev-border", palette.border);
  stage.style.setProperty("--prev-radius", r.card);
  stage.style.setProperty("--prev-btn-radius", r.btn);
  stage.style.setProperty("--prev-font", fontMap[font] || fontMap.system);
  stage.style.setProperty("--prev-shadow", shadow);

  const tenantObj = (state.tenants || []).find((t) => t.slug === state.tenant);
  const displayName = (document.getElementById("brandDisplayName")?.value || "").trim()
    || tenantObj?.display_name
    || state.tenant
    || "rCIAM";
  const tagline = (document.getElementById("brandTagline")?.value || "").trim()
    || "Sign in to continue to your account";
  const logoUrl = (document.getElementById("brandLogoUrl")?.value || "").trim();
  const logoAlt = (document.getElementById("brandLogoAlt")?.value || "").trim() || `${displayName} logo`;
  const footerText = (document.getElementById("brandFooterText")?.value || "").trim();
  const supportUrl = (document.getElementById("brandSupportUrl")?.value || "").trim();
  const privacyUrl = (document.getElementById("brandPrivacyUrl")?.value || "").trim();
  const termsUrl = (document.getElementById("brandTermsUrl")?.value || "").trim();

  const monogram = esc(displayName.charAt(0).toUpperCase() || "R");
  const safeLogoUrl = logoUrl && isValidBrandingUrl(logoUrl) ? logoUrl : "";
  const brandVisual = safeLogoUrl
    ? `<img class="prev-logo-img" src="${esc(safeLogoUrl)}" alt="${esc(logoAlt)}" /><div class="prev-monogram" style="display:none;">${monogram}</div>`
    : `<div class="prev-monogram">${monogram}</div>`;

  const brandHeaderHtml = `
    <div class="prev-brand-head">
      ${brandVisual}
      <div class="prev-display-name">${esc(displayName)}</div>
      <div class="prev-tagline">${esc(tagline)}</div>
    </div>
  `;

  const footerLinks = [
    supportUrl && isValidBrandingUrl(supportUrl) ? `<a class="prev-link" href="${esc(supportUrl)}" target="_blank" rel="noopener">Support</a>` : "",
    privacyUrl && isValidBrandingUrl(privacyUrl) ? `<a class="prev-link" href="${esc(privacyUrl)}" target="_blank" rel="noopener">Privacy</a>` : "",
    termsUrl && isValidBrandingUrl(termsUrl) ? `<a class="prev-link" href="${esc(termsUrl)}" target="_blank" rel="noopener">Terms</a>` : "",
  ].filter(Boolean);

  const footerHtml = (footerText || footerLinks.length > 0)
    ? `
      <div class="prev-footer">
        ${footerText ? `<div>${esc(footerText)}</div>` : ""}
        ${footerLinks.length > 0 ? `<div class="prev-footer-links">${footerLinks.join("")}</div>` : ""}
      </div>
    `
    : "";

  const formHtml = `
    <div class="prev-form-group">
      <label class="prev-label">Email address</label>
      <input class="prev-input" type="email" value="alex@example.com" aria-label="Preview email" />
    </div>
    <div class="prev-form-group">
      <label class="prev-label">Password</label>
      <div class="prev-input-wrap">
        <input id="prevSamplePassword" class="prev-input" type="password" value="••••••••••••" aria-label="Preview password" style="padding-right:3rem;" />
        <button type="button" class="prev-eye-btn" data-action="toggle-preview-password">Show</button>
      </div>
    </div>
    <button type="button" class="prev-btn-primary" data-action="trigger-preview-sign-in">Sign In</button>
    <div class="prev-link-row">
      <a class="prev-link" href="#preview-passkey" data-action="trigger-preview-sign-in" data-msg="Passkey prompt simulated">Use a passkey</a>
      <a class="prev-link" href="#preview-forgot" data-action="prevent-default">Forgot password?</a>
    </div>
    <div id="prevActionFeedback" class="prev-feedback"></div>
  `;

  if (layout === "split_screen") {
    stage.innerHTML = `
      <div class="prev-shell prev-layout-split">
        <div class="prev-split-aside">
          ${brandHeaderHtml}
          <div style="font-size:0.72rem;opacity:0.8;">Protected by rCIAM Identity</div>
        </div>
        <div class="prev-split-main">
          <div class="prev-card">
            <div style="font-weight:700;font-size:0.95rem;margin-bottom:0.75rem;">Sign in</div>
            ${formHtml}
          </div>
          ${footerHtml}
        </div>
      </div>
    `;
  } else {
    stage.innerHTML = `
      <div class="prev-shell prev-layout-centered">
        <div class="prev-card">
          ${brandHeaderHtml}
          ${formHtml}
        </div>
        ${footerHtml}
      </div>
    `;
  }

  const previewLogoImg = stage.querySelector(".prev-logo-img");
  if (previewLogoImg) {
    previewLogoImg.addEventListener("error", () => {
      previewLogoImg.style.display = "none";
      if (previewLogoImg.nextElementSibling) {
        previewLogoImg.nextElementSibling.style.display = "grid";
      }
    });
  }
}

function togglePreviewPassword(btn) {
  const input = document.getElementById("prevSamplePassword");
  if (!input) return;
  const isPw = input.type === "password";
  input.type = isPw ? "text" : "password";
  btn.textContent = isPw ? "Hide" : "Show";
}

function triggerPreviewSignIn(customMsg = "Sign-in preview submitted") {
  const el = document.getElementById("prevActionFeedback");
  if (!el) return;
  el.textContent = customMsg;
  el.style.display = "block";
  clearTimeout(el._timer);
  el._timer = setTimeout(() => {
    el.style.display = "none";
  }, 2000);
}

async function saveHooks() {
  if (!captureCurrentHookStage()) return;
  await api("/hooks", {
    method: "PUT",
    body: JSON.stringify({
      pre_auth: state.hooks.pre_auth || null,
      post_auth: state.hooks.post_auth || null,
      pre_token_issue: state.hooks.pre_token_issue || null,
      pre_auth_rest: state.hooks.pre_auth_rest || null,
      post_auth_rest: state.hooks.post_auth_rest || null,
      pre_token_issue_rest: state.hooks.pre_token_issue_rest || null,
    }),
  });
  toast("Lifecycle hooks saved.");
  await refreshAll();
}

function populateClientContractDropdown(selected) {
  const sel = document.getElementById("cTokenContract");
  if (!sel) return;
  const opts = ['<option value="">Default (Tenant / Global)</option>'];
  for (const gc of state.globalContracts) {
    const ref = `global:${gc.slug}`;
    opts.push(`<option value="${esc(ref)}">${esc(ref)} — ${esc(gc.display_name || gc.slug)}</option>`);
  }
  for (const tc of state.contracts) {
    const ref = `tenant:${tc.slug}`;
    opts.push(`<option value="${esc(ref)}">${esc(ref)} — ${esc(tc.display_name || tc.slug)}</option>`);
  }
  if (selected && !opts.some((o) => o.includes(`value="${esc(selected)}"`))) {
    opts.push(`<option value="${esc(selected)}">${esc(selected)}</option>`);
  }
  sel.innerHTML = opts.join("");
  sel.value = selected || "";
}

function renderContracts() {
  const tenantBody = document.getElementById("tenantContractsTable");
  if (tenantBody) {
    tenantBody.innerHTML = state.contracts.length
      ? state.contracts
        .map(
          (c) => `<tr>
              <td><code>${esc(c.slug)}</code></td>
              <td>${esc(c.display_name || "")}</td>
              <td>${c.extends ? `<code>${esc(c.extends)}</code>` : '<span style="color:var(--muted);">—</span>'}</td>
              <td><span class="badge badge-blue">${(c.claims || []).length} rules</span></td>
              <td>v${esc(c.version || 1)}</td>
              <td style="display:flex;gap:0.4rem;">
                <button class="btn btn-secondary btn-sm" data-action="edit-contract" data-slug="${esc(c.slug)}" data-global="false">Edit</button>
                <button class="btn btn-secondary btn-sm" data-action="test-contract" data-slug="${esc(c.slug)}" data-global="false">Test</button>
                <button class="btn btn-danger btn-sm" data-action="delete-contract" data-slug="${esc(c.slug)}" data-global="false">Delete</button>
              </td>
            </tr>`,
        )
        .join("")
      : '<tr><td colspan="6" style="color:var(--muted);">No tenant contracts defined yet.</td></tr>';
  }

  const globalBody = document.getElementById("globalContractsTable");
  if (globalBody) {
    globalBody.innerHTML = state.globalContracts.length
      ? state.globalContracts
        .map(
          (c) => `<tr>
              <td><code>global:${esc(c.slug)}</code></td>
              <td>${esc(c.display_name || "")}</td>
              <td><span class="badge badge-slate">${(c.claims || []).length} rules</span></td>
              <td>v${esc(c.version || 1)}</td>
              <td style="display:flex;gap:0.4rem;">
                ${state.consoleMode === "global" ? `<button class="btn btn-secondary btn-sm" data-action="edit-contract" data-slug="${esc(c.slug)}" data-global="true">Edit</button>` : ""}
                <button class="btn btn-secondary btn-sm" data-action="test-contract" data-slug="${esc(c.slug)}" data-global="true">Test</button>
                ${state.consoleMode === "global" ? `<button class="btn btn-danger btn-sm" data-action="delete-contract" data-slug="${esc(c.slug)}" data-global="true">Delete</button>` : ""}
              </td>
            </tr>`,
        )
        .join("")
      : '<tr><td colspan="5" style="color:var(--muted);">No global contracts visible (requires <code>rciam:admin:global</code>).</td></tr>';
  }
}

function editContract(slug, isGlobal) {
  const list = isGlobal ? state.globalContracts : state.contracts;
  const existing = list.find((c) => c.slug === slug) || null;
  openContractModal(existing, isGlobal);
}

function openContractModal(existing = null, isGlobal = false) {
  state.editingContractGlobal = isGlobal;
  state.editingContractSlug = existing ? existing.slug : null;
  state.focusedContractSourceInput = null;
  document.getElementById("contractModalTitle").textContent = existing
    ? `Edit ${isGlobal ? "Global" : "Tenant"} Contract: ${existing.slug}`
    : `New ${isGlobal ? "Global" : "Tenant"} Token Contract`;
  const slugEl = document.getElementById("tcSlug");
  slugEl.value = existing ? existing.slug : "";
  slugEl.disabled = Boolean(existing);
  document.getElementById("tcDisplayName").value = existing ? existing.display_name || "" : "";

  const extEl = document.getElementById("tcExtends");
  const extOpts = ['<option value="">None</option>'];
  if (!isGlobal) {
    for (const gc of state.globalContracts) {
      const ref = `global:${gc.slug}`;
      extOpts.push(`<option value="${esc(ref)}">${esc(ref)}</option>`);
    }
  }
  extEl.innerHTML = extOpts.join("");
  extEl.value = existing?.extends || "";
  extEl.disabled = isGlobal;

  const list = document.getElementById("tcRulesList");
  list.innerHTML = "";
  const rules = existing?.claims || [];
  if (rules.length === 0) {
    addContractRuleRow();
  } else {
    for (const r of rules) {
      addContractRuleRow(r);
    }
  }
  renderAttributeAssistant();
  openModal("contractModal");
}

function addContractRuleRow(rule = null) {
  const list = document.getElementById("tcRulesList");
  const row = document.createElement("div");
  row.className = "tc-rule-row";
  row.style.cssText =
    "display:grid;grid-template-columns:1.1fr 0.85fr 0.85fr 0.75fr 0.7fr 1.8fr auto;gap:0.4rem;align-items:center;padding:0.45rem;border:1px solid var(--border);border-radius:6px;background:var(--bg);";

  const srcKind = rule?.source?.kind || "path";
  let srcVal = "";
  if (rule?.source) {
    srcVal =
      srcKind === "static"
        ? JSON.stringify(rule.source.value)
        : String(rule.source.value ?? "");
  }

  row.innerHTML = `
    <input class="tc-r-name" type="text" placeholder="claim_name" value="${esc(rule?.name || "")}" />
    <select class="tc-r-target">
      <option value="access_token" ${rule?.target === "access_token" || !rule?.target ? "selected" : ""}>access_token</option>
      <option value="id_token" ${rule?.target === "id_token" ? "selected" : ""}>id_token</option>
      <option value="both" ${rule?.target === "both" ? "selected" : ""}>both</option>
    </select>
    <select class="tc-r-type">
      <option value="string" ${rule?.claim_type === "string" || !rule?.claim_type ? "selected" : ""}>string</option>
      <option value="bool" ${rule?.claim_type === "bool" ? "selected" : ""}>bool</option>
      <option value="int" ${rule?.claim_type === "int" ? "selected" : ""}>int</option>
      <option value="string_list" ${rule?.claim_type === "string_list" ? "selected" : ""}>string_list</option>
      <option value="json" ${rule?.claim_type === "json" ? "selected" : ""}>json</option>
    </select>
    <input class="tc-r-scope" type="text" placeholder="scope (opt)" value="${esc(rule?.required_scope || "")}" />
    <select class="tc-r-kind">
      <option value="path" ${srcKind === "path" ? "selected" : ""}>path</option>
      <option value="cel" ${srcKind === "cel" ? "selected" : ""}>cel</option>
      <option value="static" ${srcKind === "static" ? "selected" : ""}>static</option>
    </select>
    <input class="tc-r-val" type="text" placeholder="user.attributes.dept or CEL expr" style="font-family:monospace;" value="${esc(srcVal)}" />
    <div style="display:flex;gap:0.3rem;align-items:center;">
      <label title="Required claim" style="margin:0;font-size:0.75rem;display:flex;align-items:center;gap:0.2rem;">
        <input class="tc-r-req" type="checkbox" ${rule?.required ? "checked" : ""} /> req
      </label>
      <button type="button" class="btn btn-danger btn-sm" data-action="remove-contract-rule-row">✕</button>
    </div>
  `;

  const valInput = row.querySelector(".tc-r-val");
  valInput.addEventListener("focus", () => {
    state.focusedContractSourceInput = valInput;
  });
  list.appendChild(row);
}

function discoverAvailableAttributes() {
  const coreUser = [
    { path: "user.id", claim: "user_id", type: "string", hint: "Local/JIT User UUID" },
    { path: "user.email", claim: "email", type: "string", hint: "Verified email" },
    { path: "user.email_verified", claim: "email_verified", type: "bool", hint: "Boolean" },
    { path: "user.display_name", claim: "name", type: "string", hint: "Display name" },
    { path: "groups", claim: "groups", type: "string_list", hint: "Tenant group names" },
  ];

  const localUserAttrKeys = new Set();
  for (const u of state.users || []) {
    if (u.attributes && typeof u.attributes === "object") {
      for (const k of Object.keys(u.attributes)) {
        localUserAttrKeys.add(k);
      }
    }
  }
  const localUserAttrs = Array.from(localUserAttrKeys)
    .sort()
    .map((k) => ({
      path: `user.attributes.${k}`,
      claim: k,
      type: "json",
      hint: "Local user attribute",
    }));

  const fedAttrs = [];
  const seenFed = new Set();
  for (const idp of state.idps || []) {
    for (const m of idp.attribute_mapping || []) {
      const targetKey = `user.attributes.${m.target_attribute}`;
      if (!seenFed.has(`${idp.slug}:${targetKey}`)) {
        seenFed.add(`${idp.slug}:${targetKey}`);
        fedAttrs.push({
          path: targetKey,
          claim: m.target_attribute,
          type: "string",
          hint: `IdP "${idp.slug}" ← ${m.source_claim}`,
        });
      }
      const rawKey = `upstream_claims.${m.source_claim}`;
      if (!seenFed.has(`${idp.slug}:${rawKey}`)) {
        seenFed.add(`${idp.slug}:${rawKey}`);
        fedAttrs.push({
          path: rawKey,
          claim: m.source_claim,
          type: "json",
          hint: `Raw IdP "${idp.slug}" claim`,
        });
      }
    }
  }

  const tenantAndClient = [
    { path: "tenant.id", claim: "tenant_id", type: "string", hint: "Tenant UUID" },
    { path: "tenant.slug", claim: "tenant_slug", type: "string", hint: "Tenant slug" },
    { path: "tenant.display_name", claim: "tenant_name", type: "string", hint: "Tenant name" },
    { path: "client.id", claim: "azp_client", type: "string", hint: "Client ID" },
    { path: "client.kind", claim: "client_kind", type: "string", hint: "public | confidential" },
    { path: "request.grant_type", claim: "grant_type", type: "string", hint: "OAuth grant type" },
    { path: "request.scopes", claim: "scopes", type: "string_list", hint: "Granted scopes" },
  ];
  const tAttrs = state.settings?.attributes || {};
  for (const k of Object.keys(tAttrs).sort()) {
    tenantAndClient.push({
      path: `tenant.attributes.${k}`,
      claim: k,
      type: "json",
      hint: "Tenant attribute",
    });
  }

  return [
    { title: "Local User Store (Core)", items: coreUser },
    { title: "Local User Custom Attributes (user.attributes.*)", items: localUserAttrs },
    { title: "Federated Identity Providers (Mapped & Upstream Claims)", items: fedAttrs },
    { title: "Tenant, Client & Request", items: tenantAndClient },
  ];
}

function renderAttributeAssistant() {
  const container = document.getElementById("tcAttributeAssistant");
  if (!container) return;
  const groups = discoverAvailableAttributes();
  container.innerHTML = groups
    .map((g) => {
      const pills = g.items.length
        ? g.items
          .map(
            (item) => `<button type="button" class="btn btn-secondary btn-sm"
                title="${esc(item.hint)} (${esc(item.type)})"
                data-action="apply-discovered-attribute" data-path="${esc(item.path)}" data-claim="${esc(item.claim)}" data-type="${esc(item.type)}">
                <code>${esc(item.path)}</code>
                <span style="color:var(--muted);font-size:0.72rem;margin-left:0.25rem;">${esc(item.hint)}</span>
              </button>`,
          )
          .join("")
        : '<span style="color:var(--muted);font-size:0.78rem;">None discovered yet in this tenant.</span>';
      return `<div>
        <div style="font-size:0.78rem;font-weight:600;color:var(--muted);margin-bottom:0.25rem;">${esc(g.title)}</div>
        <div style="display:flex;flex-wrap:wrap;gap:0.35rem;">${pills}</div>
      </div>`;
    })
    .join("");
}

function applyDiscoveredAttribute(path, claimName, claimType) {
  const focused = state.focusedContractSourceInput;
  if (focused && document.body.contains(focused)) {
    const row = focused.closest(".tc-rule-row");
    const kind = row?.querySelector(".tc-r-kind")?.value;
    if (kind === "cel") {
      const pos = focused.selectionStart ?? focused.value.length;
      focused.value = focused.value.slice(0, pos) + path + focused.value.slice(pos);
    } else {
      focused.value = path;
      if (row && !row.querySelector(".tc-r-name").value.trim()) {
        row.querySelector(".tc-r-name").value = claimName;
      }
    }
    focused.focus();
    return;
  }
  addContractRuleRow({
    name: claimName,
    target: "access_token",
    claim_type: claimType,
    required: false,
    required_scope: null,
    source: { kind: "path", value: path },
  });
}

function insertCelSnippet(kind) {
  let expr = "";
  let name = "";
  let claimType = "string";
  if (kind === "filter_groups") {
    name = "roles";
    claimType = "string_list";
    expr = "groups.filter(g, g.startsWith('app:')).map(g, g.substring(4))";
  } else if (kind === "has_fallback") {
    name = "department";
    claimType = "string";
    expr = "has(user.attributes.dept) ? user.attributes.dept : 'general'";
  } else if (kind === "has_scope") {
    name = "can_bill";
    claimType = "bool";
    expr = "'billing:write' in request.scopes";
  }
  addContractRuleRow({
    name,
    target: "access_token",
    claim_type: claimType,
    required: false,
    required_scope: null,
    source: { kind: "cel", value: expr },
  });
}

async function submitContract() {
  const slug = document.getElementById("tcSlug").value.trim();
  if (!slug) return toast("Contract slug is required.", true);
  const displayName = document.getElementById("tcDisplayName").value.trim() || slug;
  const extendsRef = document.getElementById("tcExtends").value || null;
  const rows = Array.from(document.querySelectorAll("#tcRulesList .tc-rule-row"));
  const claims = [];
  for (const row of rows) {
    const name = row.querySelector(".tc-r-name").value.trim();
    const valRaw = row.querySelector(".tc-r-val").value.trim();
    if (!name && !valRaw) continue;
    const kind = row.querySelector(".tc-r-kind").value;
    let sourceValue = valRaw;
    if (kind === "static") {
      try {
        sourceValue = JSON.parse(valRaw);
      } catch {
        sourceValue = valRaw;
      }
    }
    claims.push({
      name,
      target: row.querySelector(".tc-r-target").value,
      claim_type: row.querySelector(".tc-r-type").value,
      required: row.querySelector(".tc-r-req").checked,
      required_scope: row.querySelector(".tc-r-scope").value.trim() || null,
      source: { kind, value: sourceValue },
    });
  }

  const endpoint = state.editingContractGlobal
    ? `/global-contracts/${encodeURIComponent(slug)}`
    : `/contracts/${encodeURIComponent(slug)}`;

  await api(endpoint, {
    method: "PUT",
    body: JSON.stringify({
      display_name: displayName,
      extends: extendsRef,
      claims,
    }),
  });
  closeModal("contractModal");
  toast("Token contract saved and CEL validated.");
  await refreshAll();
}

async function deleteContract(slug, isGlobal = false) {
  const endpoint = isGlobal
    ? `/global-contracts/${encodeURIComponent(slug)}`
    : `/contracts/${encodeURIComponent(slug)}`;
  await api(endpoint, { method: "DELETE" });
  toast(`Deleted ${isGlobal ? "global " : ""}contract ${slug}.`);
  await refreshAll();
}

function openContractTestModal(slug, isGlobal) {
  state.testingContractSlug = slug;
  state.testingContractGlobal = isGlobal;
  document.getElementById("contractTestTitle").textContent = `Dry-Run Test: ${isGlobal ? "global:" : ""}${slug}`;
  document.getElementById("tctResultBox").style.display = "none";

  const userSel = document.getElementById("tctUserSelect");
  userSel.innerHTML = (state.users || [])
    .map((u) => `<option value="${esc(u.id)}">${esc(u.email)}</option>`)
    .join("");
  const clientSel = document.getElementById("tctClientSelect");
  clientSel.innerHTML = (state.clients || [])
    .map((c) => `<option value="${esc(c.id)}">${esc(c.id)} (${esc(c.name)})</option>`)
    .join("");

  populateTestAuthContext();
  openModal("contractTestModal");
}

function populateTestAuthContext() {
  const userId = document.getElementById("tctUserSelect").value;
  const clientId = document.getElementById("tctClientSelect").value || "test-client";
  const scopes = document.getElementById("tctScopes").value.split(/\s+/).filter(Boolean);
  const user = (state.users || []).find((u) => u.id === userId) || null;
  const client = (state.clients || []).find((c) => c.id === clientId) || null;
  const tenantObj = (state.tenants || []).find((t) => t.slug === state.tenant) || {};

  const ctx = {
    stage: "pre_token_issue",
    tenant_id: tenantObj.id || "00000000-0000-0000-0000-000000000000",
    tenant_slug: state.tenant,
    tenant: {
      id: tenantObj.id || "00000000-0000-0000-0000-000000000000",
      slug: state.tenant,
      display_name: tenantObj.display_name || state.tenant,
      issuer: tenantObj.issuer || `http://localhost:8080/t/${state.tenant}`,
      attributes: state.settings?.attributes || {},
    },
    client: client
      ? {
        id: client.id,
        name: client.name,
        kind: client.kind,
        allowed_resources: (client.resource_policy?.rules || []).map((r) => r.resource_identifier),
        software_id: null,
      }
      : null,
    request: {
      client_id: clientId,
      grant_type: "authorization_code",
      scopes,
    },
    user: user
      ? {
        id: user.id,
        email: user.email,
        email_verified: user.email_verified,
        display_name: user.display_name || null,
        attributes: user.attributes || {},
      }
      : null,
    groups: user ? user.groups || [] : [],
    upstream_claims: null,
    access_token_claims: {},
    id_token_claims: {},
    rest_response: null,
    denied_reason: null,
  };
  document.getElementById("tctContextJson").value = JSON.stringify(ctx, null, 2);
}

async function runContractTest() {
  let ctx;
  try {
    ctx = JSON.parse(document.getElementById("tctContextJson").value);
  } catch {
    return toast("Invalid AuthContext JSON.", true);
  }
  const res = await api(`/contracts/${encodeURIComponent(state.testingContractSlug)}/test`, {
    method: "POST",
    body: JSON.stringify({
      global: state.testingContractGlobal,
      context: ctx,
    }),
  });
  document.getElementById("tctResultJson").textContent = JSON.stringify(res, null, 2);
  document.getElementById("tctResultBox").style.display = "block";
}

// --- Tenant Resources (RFC 8707) & Client Resource Rules ---

function renderResources() {
  const tbody = document.getElementById("resourcesTable");
  if (!tbody) return;
  tbody.innerHTML = (state.resources || []).map((r) => `
    <tr>
      <td><code>${esc(r.identifier)}</code></td>
      <td>${esc(r.name || "-")}</td>
      <td><code>${esc(r.allowed_scopes || "*")}</code></td>
      <td>${r.token_ttl_secs != null ? esc(formatDurationSecs(r.token_ttl_secs)) : "Tenant default"}</td>
      <td><code>${esc(r.token_contract || "-")}</code></td>
      <td><span class="badge ${r.enabled ? "badge-green" : "badge-slate"}">${r.enabled ? "Enabled" : "Disabled"}</span></td>
      <td>
        <button class="btn btn-secondary btn-sm" data-action="edit-resource" data-resource-id="${esc(r.id)}">Edit</button>
        <button class="btn btn-secondary btn-sm" data-action="delete-resource" data-resource-id="${esc(r.id)}">Delete</button>
      </td>
    </tr>
  `).join("") || '<tr><td colspan="7" style="color:var(--muted);">No resources registered for this tenant yet.</td></tr>';
}

function populateResourceContractDropdown(selected = "") {
  const sel = document.getElementById("rTokenContract");
  if (!sel) return;
  const opts = ['<option value="">Default (Tenant / Client)</option>'];
  (state.contracts || []).forEach((c) => {
    const val = `tenant:${c.slug}`;
    opts.push(`<option value="${esc(val)}" ${selected === val ? "selected" : ""}>Tenant: ${esc(c.slug)}</option>`);
  });
  (state.globalContracts || []).forEach((c) => {
    const val = `global:${c.slug}`;
    opts.push(`<option value="${esc(val)}" ${selected === val ? "selected" : ""}>Global: ${esc(c.slug)}</option>`);
  });
  sel.innerHTML = opts.join("");
}

function openResourceModal(existing = null) {
  document.getElementById("resourceModalTitle").textContent = existing
    ? `Edit Resource: ${existing.identifier}`
    : "Create Tenant Resource";
  document.getElementById("rId").value = existing?.id || "";
  document.getElementById("rIdentifier").value = existing?.identifier || "";
  document.getElementById("rIdentifier").disabled = !!existing;
  document.getElementById("rName").value = existing?.name || "";
  document.getElementById("rDescription").value = existing?.description || "";
  document.getElementById("rAllowedScopes").value = existing?.allowed_scopes || "";
  const rTokenTtlEl = document.getElementById("rTokenTtl");
  rTokenTtlEl.value = existing?.token_ttl_secs != null ? formatDurationSecs(existing.token_ttl_secs) : "";
  clearDurationInputError(rTokenTtlEl);
  populateResourceContractDropdown(existing?.token_contract || "");
  document.getElementById("rEnabled").checked = existing ? existing.enabled : true;
  openModal("resourceModal");
}

function editResource(id) {
  const found = (state.resources || []).find((r) => r.id === id);
  if (found) openResourceModal(found);
}

async function saveResource() {
  const id = document.getElementById("rId").value.trim() || null;
  const ttlRes = readDurationField("rTokenTtl", {
    unit: "s",
    min: 1,
    allowEmpty: true,
    label: "Resource Token TTL",
  });
  if (!ttlRes.ok) return;
  const payload = {
    id,
    identifier: document.getElementById("rIdentifier").value.trim(),
    name: document.getElementById("rName").value.trim(),
    description: document.getElementById("rDescription").value.trim(),
    allowed_scopes: document.getElementById("rAllowedScopes").value.trim(),
    token_ttl_secs: ttlRes.value,
    token_contract: document.getElementById("rTokenContract").value || null,
    enabled: document.getElementById("rEnabled").checked,
  };
  await api("/resources", { method: "POST", body: JSON.stringify(payload) });
  closeModal("resourceModal");
  toast("Resource saved.");
  await refreshAll();
}

async function deleteResource(id) {
  if (!confirm("Delete this tenant resource?")) return;
  await api(`/resources/${encodeURIComponent(id)}`, { method: "DELETE" });
  toast("Resource deleted.");
  await refreshAll();
}

function updateClientResourcePolicyVisibility() {
  const mode = document.getElementById("cResourcePolicyMode")?.value || "inherit_tenant_default";
  const sec = document.getElementById("cResourceRulesSection");
  if (sec) {
    sec.style.display = (mode === "allow_list" || mode === "deny_list") ? "" : "none";
  }
}

function addClientResourceRuleRow(rule = null) {
  const container = document.getElementById("cResourceRulesContainer");
  if (!container) return;
  const row = document.createElement("div");
  row.className = "client-resource-rule-row";
  row.style.cssText = "display:grid;grid-template-columns:1.2fr 1fr 1fr auto;gap:0.4rem;align-items:center;";
  const datalistId = `res-options-${Math.random().toString(36).slice(2, 8)}`;
  const optionsHtml = (state.resources || [])
    .map((r) => `<option value="${esc(r.identifier)}">${esc(r.name || r.identifier)}</option>`)
    .join("");
  const scopesVal = Array.isArray(rule?.allowed_scopes)
    ? rule.allowed_scopes.join(" ")
    : (typeof rule?.allowed_scopes === "string" ? rule.allowed_scopes : "");
  const grantsVal = Array.isArray(rule?.allowed_grants) ? rule.allowed_grants.join(", ") : "";
  row.innerHTML = `
    <div>
      <input type="text" class="crr-id" list="${datalistId}" placeholder="Resource identifier" value="${esc(rule?.resource_identifier || "")}" />
      <datalist id="${datalistId}">${optionsHtml}</datalist>
    </div>
    <input type="text" class="crr-scopes" placeholder="Scopes override (space-sep)" value="${esc(scopesVal)}" />
    <input type="text" class="crr-grants" placeholder="Grants override (comma-sep)" value="${esc(grantsVal)}" />
    <button type="button" class="btn btn-secondary btn-sm" data-action="remove-client-resource-rule-row">✕</button>
  `;
  container.appendChild(row);
}

function collectClientResourcePolicy() {
  const mode = document.getElementById("cResourcePolicyMode")?.value || "inherit_tenant_default";
  const rows = Array.from(document.querySelectorAll("#cResourceRulesContainer .client-resource-rule-row"));
  const rules = rows
    .map((row) => {
      const resource_identifier = row.querySelector(".crr-id").value.trim();
      if (!resource_identifier) return null;
      const scopesRaw = row.querySelector(".crr-scopes").value.trim();
      const grantsRaw = row.querySelector(".crr-grants").value.trim();
      const allowed_scopes = scopesRaw ? scopesRaw.split(/\s+/).filter(Boolean) : null;
      const allowed_grants = grantsRaw ? grantsRaw.split(",").map((s) => s.trim()).filter(Boolean) : null;
      return { resource_identifier, allowed_scopes, allowed_grants };
    })
    .filter(Boolean);
  return { mode, rules };
}

// ---------------------------------------------------------------------------
// Authentication Flows & Visual Stage-by-Stage Builder
// ---------------------------------------------------------------------------

const AUTHENTICATOR_LABELS = {
  password: "Password",
  passkey: "Passkey (WebAuthn)",
  identity_provider: "External IDP",
  totp: "TOTP MFA",
  email_otp: "Email OTP",
  mfa_enrollment: "Inline MFA Enrollment",
  identifier: "Identifier (Email First)",
  custom_script: "Custom JS / REST Step",
};

const REQUIREMENT_LABELS = {
  required: "Required",
  alternative: "Alternative (OR)",
  conditional: "Conditional",
  disabled: "Disabled",
};

const MFA_ENFORCEMENT_LABELS = {
  optional: "Optional",
  if_enrolled: "If Enrolled",
  required_with_inline_enrollment: "Required (Inline Enrollment)",
};

function populateClientAuthFlowDropdown(selectedSlug = "") {
  const sel = document.getElementById("cAuthFlowSlug");
  if (!sel) return;
  const opts = ['<option value="">Inherit Tenant Default</option>'];
  const flows = state.authFlows || [];
  flows.forEach((f) => {
    const tag = f.is_builtin ? "Built-in" : "Custom";
    opts.push(`<option value="${esc(f.slug)}">${esc(f.display_name)} (${esc(f.slug)} — ${tag})</option>`);
  });
  if (selectedSlug && !flows.some((f) => f.slug === selectedSlug)) {
    opts.push(`<option value="${esc(selectedSlug)}">${esc(selectedSlug)} (unavailable)</option>`);
  }
  sel.innerHTML = opts.join("");
  sel.value = selectedSlug || "";
}

function describeCondition(cond) {
  if (!cond) return "Always";
  switch (cond.type) {
    case "has_registered_idps":
      return "tenant has ≥ 1 enabled IDP (0 IDPs → skipped)";
    case "user_has_mfa_enrolled":
      return "user already has MFA enrolled";
    case "auth_method_is":
      return `auth method is "${cond.method || ""}"`;
    case "tag_matches":
      return cond.value
        ? `tag "${cond.key || ""}" = "${cond.value}"`
        : `tag "${cond.key || ""}" is present`;
    case "cel":
      return `CEL: ${cond.expression || ""}`;
    case "not":
      return `NOT (${describeCondition(cond.condition)})`;
    case "and":
      return (cond.conditions || []).map(describeCondition).join(" AND ");
    case "or":
      return (cond.conditions || []).map(describeCondition).join(" OR ");
    default:
      return cond.type || "Conditional";
  }
}

function rootToStages(root) {
  if (!root) return [];
  if (root.type === "authenticator") {
    return [{
      id: "stage-1",
      name: "Stage 1",
      steps: [structuredClone(root)],
    }];
  }
  const children = root.steps || [];
  const hasSubFlows = children.some((c) => c.type === "sub_flow");
  if (hasSubFlows) {
    return children.map((c, idx) => {
      if (c.type === "sub_flow") {
        return {
          id: c.id || `stage-${idx + 1}`,
          name: c.name || `Stage ${idx + 1}`,
          steps: (c.steps || []).map((s) => structuredClone(s)),
        };
      }
      return {
        id: `stage-${idx + 1}`,
        name: `Stage ${idx + 1}`,
        steps: [structuredClone(c)],
      };
    });
  }
  return [{
    id: root.id || "stage-1",
    name: root.name || "Stage 1",
    steps: children.map((s) => structuredClone(s)),
  }];
}

function stagesToRoot(stages, flowName) {
  return {
    type: "sub_flow",
    id: "root",
    name: flowName || "Custom Flow",
    requirement: "required",
    steps: stages.map((st, idx) => ({
      type: "sub_flow",
      id: st.id || `stage-${idx + 1}`,
      name: st.name || `Stage ${idx + 1}`,
      requirement: "required",
      steps: st.steps || [],
    })),
  };
}

function summarizeFlowStages(stages) {
  if (!stages.length) return "No stages configured yet. Add a stage to define the login journey.";
  const parts = stages.map((st, idx) => {
    const active = (st.steps || []).filter((s) => s.requirement !== "disabled");
    if (!active.length) return `Stage ${idx + 1} (${st.name}): no active steps`;
    const stepDescs = active.map((s) => {
      const label = AUTHENTICATOR_LABELS[s.kind] || s.kind;
      const req = s.requirement || "required";
      let detail = label;
      if (s.kind === "identity_provider" && s.config?.idp_slugs?.length) {
        detail += ` [${s.config.idp_slugs.join(", ")}]`;
      }
      if (["totp", "email_otp", "mfa_enrollment"].includes(s.kind) && s.config?.mfa_enforcement) {
        detail += ` (${MFA_ENFORCEMENT_LABELS[s.config.mfa_enforcement] || s.config.mfa_enforcement})`;
      }
      if (req === "conditional") {
        return `${detail} if ${describeCondition(s.condition)}`;
      }
      if (req === "alternative") {
        return `${detail} (OR)`;
      }
      return detail;
    });
    return `Stage ${idx + 1} (${st.name}): ${stepDescs.join(" / ")}`;
  });
  return parts.join(" → ");
}

function renderAuthFlows() {
  const sel = document.getElementById("tenantDefaultFlowSelect");
  if (sel) {
    const currentDefault = state.settings?.default_auth_flow_slug || "";
    const opts = ['<option value="">browser-default (Built-in Default)</option>'];
    (state.authFlows || []).forEach((f) => {
      const tag = f.is_builtin ? "Built-in" : "Custom";
      opts.push(`<option value="${esc(f.slug)}">${esc(f.display_name)} (${esc(f.slug)} — ${tag})</option>`);
    });
    sel.innerHTML = opts.join("");
    sel.value = currentDefault;
  }

  const listEl = document.getElementById("authFlowsList");
  if (!listEl) return;
  if (!state.authFlows || !state.authFlows.length) {
    listEl.innerHTML = '<div class="card" style="color:var(--muted);">No authentication flows found.</div>';
    return;
  }

  listEl.innerHTML = state.authFlows.map((f) => {
    const stages = rootToStages(f.root);
    const summary = summarizeFlowStages(stages);
    const typeBadge = f.is_builtin
      ? '<span class="badge badge-blue">Built-in</span>'
      : '<span class="badge badge-amber">Custom</span>';
    const statusBadge = f.enabled
      ? '<span class="badge badge-green">Enabled</span>'
      : '<span class="badge badge-slate">Disabled</span>';
    const acrHtml = f.acr_value ? ` · ACR: <code>${esc(f.acr_value)}</code>` : "";
    const actions = f.is_builtin
      ? `<button class="btn btn-secondary btn-sm" data-action="clone-auth-flow" data-slug="${esc(f.slug)}">Clone &amp; Customize</button>`
      : `<button class="btn btn-secondary btn-sm" data-action="edit-auth-flow" data-slug="${esc(f.slug)}">Edit</button>
         <button class="btn btn-secondary btn-sm" data-action="clone-auth-flow" data-slug="${esc(f.slug)}">Clone</button>
         <button class="btn btn-secondary btn-sm" data-action="delete-auth-flow" data-slug="${esc(f.slug)}">Delete</button>`;

    return `
      <div class="flow-card">
        <div>
          <div class="flow-card-head">
            <div>
              <div class="flow-card-title">${esc(f.display_name)}</div>
              <div class="flow-card-meta"><code>${esc(f.slug)}</code>${acrHtml}</div>
            </div>
            <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">${typeBadge}${statusBadge}</div>
          </div>
          <div class="flow-card-summary" style="margin-top:0.75rem;">${esc(summary)}</div>
        </div>
        <div class="flow-card-actions">${actions}</div>
      </div>
    `;
  }).join("");
}

async function saveTenantDefaultAuthFlow() {
  if (!state.settings) return;
  const slug = document.getElementById("tenantDefaultFlowSelect").value || null;
  const updated = { ...state.settings, default_auth_flow_slug: slug };
  await api("/tenant/settings", { method: "PUT", body: JSON.stringify(updated) });
  toast("Tenant default authentication flow updated.");
  await refreshAll();
}

function makeDefaultStep(kind = "password") {
  return {
    type: "authenticator",
    id: `${kind}-${Math.random().toString(36).slice(2, 6)}`,
    kind,
    requirement: "required",
    condition: null,
    config: {
      idp_slugs: [],
      mfa_enforcement: "if_enrolled",
      allowed_mfa_methods: [],
      script_config: null,
    },
  };
}

function openAuthFlowModal(existing = null, cloneMode = false) {
  state.editingAuthFlowSlug = existing && !cloneMode ? existing.slug : null;
  state.flowBuilderRawMode = false;
  document.getElementById("afRawToggleBtn").textContent = "Show Raw JSON";
  document.getElementById("afVisualBuilder").style.display = "block";
  document.getElementById("afRawJsonSection").style.display = "none";

  document.getElementById("authFlowModalTitle").textContent = existing && !cloneMode
    ? `Edit Flow: ${existing.slug}`
    : cloneMode && existing
      ? `Clone Flow: ${existing.slug}`
      : "New Authentication Flow";

  const slugEl = document.getElementById("afSlug");
  slugEl.value = existing ? (cloneMode ? `${existing.slug}-custom` : existing.slug) : "";
  slugEl.disabled = Boolean(existing && !cloneMode);

  document.getElementById("afDisplayName").value = existing
    ? (cloneMode ? `${existing.display_name} (Custom)` : existing.display_name)
    : "";
  document.getElementById("afAcrValue").value = existing?.acr_value || "";
  document.getElementById("afEnabled").checked = existing ? existing.enabled : true;

  state.flowBuilderStages = existing
    ? rootToStages(existing.root)
    : [{
      id: "primary",
      name: "Primary Authentication",
      steps: [makeDefaultStep("password")],
    }];

  renderFlowBuilderStages();
  updateFlowLiveSummary();
  openModal("authFlowModal");
}

function editAuthFlow(slug) {
  const found = state.authFlows.find((f) => f.slug === slug);
  if (found) openAuthFlowModal(found, false);
}

function cloneAuthFlow(slug) {
  const found = state.authFlows.find((f) => f.slug === slug);
  if (found) openAuthFlowModal(found, true);
}

async function deleteAuthFlow(slug) {
  if (!confirm(`Delete authentication flow "${slug}"?`)) return;
  await api(`/auth-flows/${encodeURIComponent(slug)}`, { method: "DELETE" });
  toast("Authentication flow deleted.");
  await refreshAll();
}

function updateFlowLiveSummary() {
  const el = document.getElementById("afLiveSummary");
  if (!el) return;
  const summary = summarizeFlowStages(state.flowBuilderStages);
  el.innerHTML = `<strong>Plain-English Summary:</strong> ${esc(summary)}`;
}

function addAuthFlowStage() {
  const idx = state.flowBuilderStages.length + 1;
  state.flowBuilderStages.push({
    id: `stage-${idx}`,
    name: `Stage ${idx}`,
    steps: [makeDefaultStep("totp")],
  });
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function moveAuthFlowStage(idx, dir) {
  const target = idx + dir;
  if (target < 0 || target >= state.flowBuilderStages.length) return;
  const [item] = state.flowBuilderStages.splice(idx, 1);
  state.flowBuilderStages.splice(target, 0, item);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function removeAuthFlowStage(idx) {
  state.flowBuilderStages.splice(idx, 1);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function updateStageName(stageIdx, val) {
  state.flowBuilderStages[stageIdx].name = val;
  updateFlowLiveSummary();
}

function addAuthFlowStep(stageIdx) {
  state.flowBuilderStages[stageIdx].steps.push(makeDefaultStep("password"));
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function moveAuthFlowStep(stageIdx, stepIdx, dir) {
  const steps = state.flowBuilderStages[stageIdx].steps;
  const target = stepIdx + dir;
  if (target < 0 || target >= steps.length) return;
  const [item] = steps.splice(stepIdx, 1);
  steps.splice(target, 0, item);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function removeAuthFlowStep(stageIdx, stepIdx) {
  state.flowBuilderStages[stageIdx].steps.splice(stepIdx, 1);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function updateStepKind(stageIdx, stepIdx, kind) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.kind = kind;
  if (!step.config) step.config = {};
  if (kind === "custom_script" && !step.config.script_config) {
    step.config.script_config = {
      script: "",
      rest_endpoint: null,
      hook_stage: "post_auth",
      interactive: false,
      prompt_fields: [],
      fail_open: false,
    };
  }
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function updateStepRequirement(stageIdx, stepIdx, req) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.requirement = req;
  if (req === "conditional" && !step.condition) {
    step.condition = { type: "has_registered_idps" };
  } else if (req !== "conditional") {
    step.condition = null;
  }
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function updateStepConditionType(stageIdx, stepIdx, condType) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  switch (condType) {
    case "has_registered_idps":
      step.condition = { type: "has_registered_idps" };
      break;
    case "user_has_mfa_enrolled":
      step.condition = { type: "user_has_mfa_enrolled" };
      break;
    case "auth_method_is":
      step.condition = { type: "auth_method_is", method: "pwd" };
      break;
    case "tag_matches":
      step.condition = { type: "tag_matches", key: "", value: null };
      break;
    case "cel":
      step.condition = { type: "cel", expression: "true" };
      break;
  }
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

function updateStepConditionField(stageIdx, stepIdx, field, val) {
  const cond = state.flowBuilderStages[stageIdx].steps[stepIdx].condition;
  if (!cond) return;
  cond[field] = field === "value" && val === "" ? null : val;
  updateFlowLiveSummary();
}

function updateStepIdpSlugs(stageIdx, stepIdx, raw) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.config = step.config || {};
  step.config.idp_slugs = raw.split(",").map((s) => s.trim()).filter(Boolean);
  updateFlowLiveSummary();
}

function updateStepMfaEnforcement(stageIdx, stepIdx, val) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.config = step.config || {};
  step.config.mfa_enforcement = val;
  updateFlowLiveSummary();
}

function ensureScriptConfig(step) {
  step.config = step.config || {};
  if (!step.config.script_config) {
    step.config.script_config = {
      script: "",
      rest_endpoint: null,
      hook_stage: "post_auth",
      interactive: false,
      prompt_fields: [],
      fail_open: false,
    };
  }
  return step.config.script_config;
}

function updateScriptField(stageIdx, stepIdx, field, val) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  if (field === "rest_url") {
    cfg.rest_endpoint = val.trim()
      ? { url: val.trim(), timeout_ms: 3000, headers: {}, fail_open: Boolean(cfg.fail_open) }
      : null;
  } else {
    cfg[field] = val;
    if (field === "fail_open" && cfg.rest_endpoint) {
      cfg.rest_endpoint.fail_open = Boolean(val);
    }
  }
  if (field === "interactive") {
    renderFlowBuilderStages();
  }
  updateFlowLiveSummary();
}

function addPromptField(stageIdx, stepIdx) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  cfg.prompt_fields = cfg.prompt_fields || [];
  cfg.prompt_fields.push({ name: "field_1", label: "Custom Field", field_type: "text", required: true });
  renderFlowBuilderStages();
}

function updatePromptField(stageIdx, stepIdx, fIdx, field, val) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  if (cfg.prompt_fields?.[fIdx]) {
    cfg.prompt_fields[fIdx][field] = val;
  }
}

function removePromptField(stageIdx, stepIdx, fIdx) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  cfg.prompt_fields.splice(fIdx, 1);
  renderFlowBuilderStages();
}

function renderConditionHtml(stageIdx, stepIdx, cond) {
  const t = cond?.type || "has_registered_idps";
  const isKnown = ["has_registered_idps", "user_has_mfa_enrolled", "auth_method_is", "tag_matches", "cel"].includes(t);
  let extra = "";
  if (t === "auth_method_is") {
    extra = `<label>Auth Method (e.g. pwd, hwk, fed)</label>
      <input type="text" value="${esc(cond?.method || "")}" data-action="update-step-condition-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="method" />`;
  } else if (t === "tag_matches") {
    extra = `<div class="row-2" style="margin-top:0.4rem;">
      <div><label style="margin-top:0;">Tag Key</label><input type="text" value="${esc(cond?.key || "")}" data-action="update-step-condition-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="key" /></div>
      <div><label style="margin-top:0;">Expected Value (optional)</label><input type="text" value="${esc(cond?.value || "")}" data-action="update-step-condition-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="value" /></div>
    </div>`;
  } else if (t === "cel") {
    extra = `<label>CEL Expression</label>
      <input type="text" style="font-family:monospace;" value="${esc(cond?.expression || "")}" data-action="update-step-condition-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="expression" />`;
  } else if (!isKnown) {
    extra = `<div style="font-size:0.8rem;color:var(--muted);margin-top:0.35rem;">Complex condition (${esc(describeCondition(cond))}) — edit in Raw JSON if needed.</div>`;
  }

  return `
    <div class="flow-step-subbox">
      <label style="margin-top:0;">Run This Step Only When</label>
      <select data-action="update-step-condition-type" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}">
        <option value="has_registered_idps" ${t === "has_registered_idps" ? "selected" : ""}>Tenant has ≥ 1 enabled Identity Provider</option>
        <option value="user_has_mfa_enrolled" ${t === "user_has_mfa_enrolled" ? "selected" : ""}>User already has MFA enrolled</option>
        <option value="auth_method_is" ${t === "auth_method_is" ? "selected" : ""}>Primary auth method matches</option>
        <option value="tag_matches" ${t === "tag_matches" ? "selected" : ""}>Required tag matches</option>
        <option value="cel" ${t === "cel" ? "selected" : ""}>Custom CEL expression</option>
      </select>
      ${extra}
    </div>
  `;
}

function renderStepOptionsHtml(stageIdx, stepIdx, step) {
  if (step.kind === "identity_provider") {
    const slugs = (step.config?.idp_slugs || []).join(", ");
    return `
      <div class="flow-step-subbox">
        <label style="margin-top:0;">Allowed IDP Slugs (comma-separated, leave empty for all enabled IDPs)</label>
        <input type="text" value="${esc(slugs)}" placeholder="e.g. corp-saml, google-oidc" data-action="update-step-idp-slugs" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" />
      </div>
    `;
  }
  if (["totp", "email_otp", "mfa_enrollment"].includes(step.kind)) {
    const enf = step.config?.mfa_enforcement || "if_enrolled";
    return `
      <div class="flow-step-subbox">
        <label style="margin-top:0;">MFA Enforcement Policy</label>
        <select data-action="update-step-mfa-enforcement" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}">
          <option value="optional" ${enf === "optional" ? "selected" : ""}>Optional</option>
          <option value="if_enrolled" ${enf === "if_enrolled" ? "selected" : ""}>If Enrolled</option>
          <option value="required_with_inline_enrollment" ${enf === "required_with_inline_enrollment" ? "selected" : ""}>Required (with Inline Enrollment)</option>
        </select>
      </div>
    `;
  }
  if (step.kind === "custom_script") {
    const cfg = step.config?.script_config || {};
    const fields = cfg.prompt_fields || [];
    const fieldsHtml = cfg.interactive ? `
      <div style="margin-top:0.6rem;">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <label style="margin:0;">Prompt Fields</label>
          <button type="button" class="btn btn-secondary btn-sm" data-action="add-prompt-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}">+ Add Field</button>
        </div>
        ${fields.map((pf, fIdx) => `
          <div class="flow-prompt-field-row">
            <input type="text" placeholder="name" value="${esc(pf.name || "")}" data-action="update-prompt-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field-idx="${fIdx}" data-field="name" />
            <input type="text" placeholder="Label" value="${esc(pf.label || "")}" data-action="update-prompt-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field-idx="${fIdx}" data-field="label" />
            <select data-action="update-prompt-field-select" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field-idx="${fIdx}" data-field="field_type">
              <option value="text" ${pf.field_type === "text" ? "selected" : ""}>text</option>
              <option value="password" ${pf.field_type === "password" ? "selected" : ""}>password</option>
              <option value="email" ${pf.field_type === "email" ? "selected" : ""}>email</option>
              <option value="number" ${pf.field_type === "number" ? "selected" : ""}>number</option>
            </select>
            <label class="checkbox-item"><input type="checkbox" ${pf.required !== false ? "checked" : ""} data-action="update-prompt-field-bool" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field-idx="${fIdx}" data-field="required" /> Req</label>
            <button type="button" class="btn btn-secondary btn-sm" data-action="remove-prompt-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field-idx="${fIdx}">✕</button>
          </div>
        `).join("")}
      </div>
    ` : "";

    return `
      <div class="flow-step-subbox">
        <label style="margin-top:0;">JavaScript Script (optional)</label>
        <textarea rows="3" style="font-family:monospace;font-size:0.8rem;" data-action="update-script-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="script">${esc(cfg.script || "")}</textarea>
        <label>REST Endpoint URL (optional)</label>
        <input type="text" placeholder="https://example.com/auth-step" value="${esc(cfg.rest_endpoint?.url || "")}" data-action="update-script-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="rest_url" />
        <div style="display:flex;gap:1.25rem;margin-top:0.65rem;flex-wrap:wrap;">
          <label class="checkbox-item"><input type="checkbox" ${cfg.interactive ? "checked" : ""} data-action="update-script-field-bool" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="interactive" /> Interactive Form Step</label>
          <label class="checkbox-item"><input type="checkbox" ${cfg.fail_open ? "checked" : ""} data-action="update-script-field-bool" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="fail_open" /> Fail Open on Error</label>
        </div>
        ${fieldsHtml}
      </div>
    `;
  }
  return "";
}

function renderFlowBuilderStages() {
  const container = document.getElementById("afStagesContainer");
  if (!container) return;
  container.innerHTML = state.flowBuilderStages.map((stage, sIdx) => {
    const stepsHtml = (stage.steps || []).map((step, stIdx) => {
      const authOpts = Object.entries(AUTHENTICATOR_LABELS).map(([k, lbl]) =>
        `<option value="${esc(k)}" ${step.kind === k ? "selected" : ""}>${esc(lbl)}</option>`
      ).join("");
      const reqOpts = Object.entries(REQUIREMENT_LABELS).map(([k, lbl]) =>
        `<option value="${esc(k)}" ${step.requirement === k ? "selected" : ""}>${esc(lbl)}</option>`
      ).join("");
      const condHtml = step.requirement === "conditional" ? renderConditionHtml(sIdx, stIdx, step.condition) : "";
      const optsHtml = renderStepOptionsHtml(sIdx, stIdx, step);
      return `
        <div class="flow-step-card">
          <div class="flow-step-row">
            <div>
              <label style="margin-top:0;">Authenticator</label>
              <select data-action="update-step-kind" data-stage-idx="${sIdx}" data-step-idx="${stIdx}">${authOpts}</select>
            </div>
            <div>
              <label style="margin-top:0;">Requirement</label>
              <select data-action="update-step-requirement" data-stage-idx="${sIdx}" data-step-idx="${stIdx}">${reqOpts}</select>
            </div>
            <div style="display:flex;gap:0.3rem;">
              <button type="button" class="btn btn-secondary btn-sm" data-action="move-auth-flow-step" data-stage-idx="${sIdx}" data-step-idx="${stIdx}" data-dir="-1" title="Move Up">↑</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="move-auth-flow-step" data-stage-idx="${sIdx}" data-step-idx="${stIdx}" data-dir="1" title="Move Down">↓</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="remove-auth-flow-step" data-stage-idx="${sIdx}" data-step-idx="${stIdx}" title="Remove Step">✕</button>
            </div>
          </div>
          ${condHtml}
          ${optsHtml}
        </div>
      `;
    }).join("");

    return `
      <div class="flow-stage-card">
        <div class="flow-stage-header">
          <div style="display:flex;align-items:center;gap:0.6rem;flex:1;">
            <span class="flow-stage-num">Stage ${sIdx + 1}</span>
            <input type="text" style="margin-top:0;max-width:280px;" value="${esc(stage.name)}" data-action="update-stage-name" data-stage-idx="${sIdx}" />
          </div>
          <div style="display:flex;gap:0.35rem;">
            <button type="button" class="btn btn-secondary btn-sm" data-action="move-auth-flow-stage" data-stage-idx="${sIdx}" data-dir="-1" title="Move Stage Up">↑</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="move-auth-flow-stage" data-stage-idx="${sIdx}" data-dir="1" title="Move Stage Down">↓</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="remove-auth-flow-stage" data-stage-idx="${sIdx}" title="Remove Stage">✕</button>
          </div>
        </div>
        ${stepsHtml}
        <button type="button" class="btn btn-secondary btn-sm" data-action="add-auth-flow-step" data-stage-idx="${sIdx}">+ Add Step</button>
      </div>
    `;
  }).join("");
}

function toggleAuthFlowRawJson() {
  const btn = document.getElementById("afRawToggleBtn");
  const visual = document.getElementById("afVisualBuilder");
  const rawSec = document.getElementById("afRawJsonSection");
  const rawEl = document.getElementById("afRawJson");
  if (!state.flowBuilderRawMode) {
    const root = stagesToRoot(state.flowBuilderStages, document.getElementById("afDisplayName").value.trim());
    rawEl.value = JSON.stringify(root, null, 2);
    state.flowBuilderRawMode = true;
    btn.textContent = "Show Visual Builder";
    visual.style.display = "none";
    rawSec.style.display = "block";
  } else {
    try {
      const parsed = JSON.parse(rawEl.value);
      state.flowBuilderStages = rootToStages(parsed);
      renderFlowBuilderStages();
      updateFlowLiveSummary();
    } catch {
      return toast("Invalid FlowNode JSON.", true);
    }
    state.flowBuilderRawMode = false;
    btn.textContent = "Show Raw JSON";
    visual.style.display = "block";
    rawSec.style.display = "none";
  }
}

async function submitAuthFlow() {
  const slug = document.getElementById("afSlug").value.trim();
  const displayName = document.getElementById("afDisplayName").value.trim();
  const acrValue = document.getElementById("afAcrValue").value.trim() || null;
  const enabled = document.getElementById("afEnabled").checked;
  if (!slug || !displayName) {
    return toast("Slug and Display Name are required.", true);
  }
  let root;
  if (state.flowBuilderRawMode) {
    try {
      root = JSON.parse(document.getElementById("afRawJson").value);
    } catch {
      return toast("Invalid FlowNode JSON.", true);
    }
  } else {
    root = stagesToRoot(state.flowBuilderStages, displayName);
  }

  if (state.editingAuthFlowSlug) {
    await api(`/auth-flows/${encodeURIComponent(state.editingAuthFlowSlug)}`, {
      method: "PUT",
      body: JSON.stringify({
        display_name: displayName,
        acr_value: acrValue,
        enabled,
        root,
      }),
    });
    toast("Authentication flow updated.");
  } else {
    await api("/auth-flows", {
      method: "POST",
      body: JSON.stringify({
        slug,
        display_name: displayName,
        acr_value: acrValue,
        enabled,
        root,
      }),
    });
    toast("Authentication flow created.");
  }
  closeModal("authFlowModal");
  await refreshAll();
}

let delegatedHandlersRegistered = false;

function handleDelegatedClick(event) {
  const target = event.target?.closest?.("[data-action]");
  if (!target) return;
  const action = target.dataset.action;
  switch (action) {
    case "remove-idp-claim-mapping":
      removeIdpClaimMappingRow(target);
      break;
    case "edit-tenant":
      editTenant(target.dataset.slug);
      break;
    case "export-config":
      exportConfig(target.dataset.format, target.dataset.slug);
      break;
    case "open-client-assignments":
      openClientAssignmentsModal(target.dataset.clientId);
      break;
    case "open-client-secret-rotation":
      openClientSecretRotationModal(target.dataset.clientId);
      break;
    case "edit-client":
      editClient(target.dataset.clientId);
      break;
    case "open-user-detail":
      openUserDetail(target.dataset.userId);
      break;
    case "edit-user":
      openUserModal(target.dataset.userId);
      break;
    case "open-user-groups":
      openUserGroupsModal(target.dataset.userId);
      break;
    case "open-user-tags":
      openUserTagsModal(target.dataset.userId);
      break;
    case "open-group-detail":
      openGroupDetail(target.dataset.groupId);
      break;
    case "remove-current-user-from-group":
      removeCurrentUserFromGroup(target.dataset.groupId);
      break;
    case "remove-user-from-current-group":
      removeUserFromCurrentGroup(target.dataset.userId);
      break;
    case "extend-session":
      extendSession(target.dataset.sessionId);
      break;
    case "revoke-session":
      revokeSession(target.dataset.sessionId);
      break;
    case "deactivate-key":
      deactivateKey(target.dataset.keyId);
      break;
    case "open-idp-dry-run":
      openIdpDryRun(target.dataset.slug);
      break;
    case "edit-idp":
      editIdp(target.dataset.slug);
      break;
    case "remove-global-scope":
      removeGlobalScope(target.dataset.scopeName);
      break;
    case "remove-scope":
      removeScope(target.dataset.scopeName);
      break;
    case "open-api-modal":
      openApiModal(target.dataset.apiName);
      break;
    case "delete-external-api":
      deleteExternalApi(target.dataset.apiName);
      break;
    case "remove-client-jwk":
      removeClientJwk(Number(target.dataset.index));
      break;
    case "reopen-idp-dry-run-popup":
      reopenIdpDryRunPopup(event);
      break;
    case "edit-idp-from-dry-run":
      editIdpFromDryRun();
      break;
    case "copy-active-dry-run-saml-xml":
      copyActiveDryRunSamlXml();
      break;
    case "toggle-preview-password":
      togglePreviewPassword(target);
      break;
    case "trigger-preview-sign-in":
      event.preventDefault();
      triggerPreviewSignIn(target.dataset.msg || undefined);
      break;
    case "prevent-default":
      event.preventDefault();
      break;
    case "edit-contract":
      editContract(target.dataset.slug, target.dataset.global === "true");
      break;
    case "test-contract":
      openContractTestModal(target.dataset.slug, target.dataset.global === "true");
      break;
    case "delete-contract":
      deleteContract(target.dataset.slug, target.dataset.global === "true");
      break;
    case "remove-contract-rule-row":
      target.closest(".tc-rule-row")?.remove();
      break;
    case "apply-discovered-attribute":
      applyDiscoveredAttribute(target.dataset.path, target.dataset.claim, target.dataset.type);
      break;
    case "edit-resource":
      editResource(target.dataset.resourceId);
      break;
    case "delete-resource":
      deleteResource(target.dataset.resourceId);
      break;
    case "remove-client-resource-rule-row":
      target.parentElement?.remove();
      break;
    case "clone-auth-flow":
      cloneAuthFlow(target.dataset.slug);
      break;
    case "edit-auth-flow":
      editAuthFlow(target.dataset.slug);
      break;
    case "delete-auth-flow":
      deleteAuthFlow(target.dataset.slug);
      break;
    case "add-prompt-field":
      addPromptField(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx));
      break;
    case "remove-prompt-field":
      removePromptField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        Number(target.dataset.fieldIdx),
      );
      break;
    case "move-auth-flow-step":
      moveAuthFlowStep(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        Number(target.dataset.dir),
      );
      break;
    case "remove-auth-flow-step":
      removeAuthFlowStep(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx));
      break;
    case "move-auth-flow-stage":
      moveAuthFlowStage(Number(target.dataset.stageIdx), Number(target.dataset.dir));
      break;
    case "remove-auth-flow-stage":
      removeAuthFlowStage(Number(target.dataset.stageIdx));
      break;
    case "add-auth-flow-step":
      addAuthFlowStep(Number(target.dataset.stageIdx));
      break;
    default:
      break;
  }
}

function handleDelegatedChange(event) {
  const target = event.target?.closest?.("[data-action]");
  if (!target) return;
  const action = target.dataset.action;
  switch (action) {
    case "toggle-selected-user":
      toggleSelectedUser(target.dataset.userId, target.checked);
      break;
    case "update-step-condition-type":
      updateStepConditionType(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx), target.value);
      break;
    case "update-step-mfa-enforcement":
      updateStepMfaEnforcement(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx), target.value);
      break;
    case "update-prompt-field-select":
      updatePromptField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        Number(target.dataset.fieldIdx),
        target.dataset.field,
        target.value,
      );
      break;
    case "update-prompt-field-bool":
      updatePromptField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        Number(target.dataset.fieldIdx),
        target.dataset.field,
        target.checked,
      );
      break;
    case "update-script-field-bool":
      updateScriptField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        target.dataset.field,
        target.checked,
      );
      break;
    case "update-step-kind":
      updateStepKind(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx), target.value);
      break;
    case "update-step-requirement":
      updateStepRequirement(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx), target.value);
      break;
    default:
      break;
  }
}

function handleDelegatedInput(event) {
  const target = event.target?.closest?.("[data-action]");
  if (!target) return;
  const action = target.dataset.action;
  switch (action) {
    case "update-step-condition-field":
      updateStepConditionField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        target.dataset.field,
        target.value,
      );
      break;
    case "update-step-idp-slugs":
      updateStepIdpSlugs(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx), target.value);
      break;
    case "update-prompt-field":
      updatePromptField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        Number(target.dataset.fieldIdx),
        target.dataset.field,
        target.value,
      );
      break;
    case "update-script-field":
      updateScriptField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        target.dataset.field,
        target.value,
      );
      break;
    case "update-stage-name":
      updateStageName(Number(target.dataset.stageIdx), target.value);
      break;
    default:
      break;
  }
}

function setupDelegatedEventHandlers() {
  if (delegatedHandlersRegistered) return;
  delegatedHandlersRegistered = true;
  document.addEventListener("click", handleDelegatedClick);
  document.addEventListener("change", handleDelegatedChange);
  document.addEventListener("input", handleDelegatedInput);
}

function showLoginErrorFromQuery() {
  const loginErrorEl = document.getElementById("loginError");
  if (!loginErrorEl) return;
  const params = new URLSearchParams(window.location.search || "");
  const authError = params.get("auth_error");
  if (authError) {
    loginErrorEl.textContent = authError;
    loginErrorEl.style.display = "block";
  }
}

async function init() {
  setupDelegatedEventHandlers();
  detectConsoleContext();
  showLoginErrorFromQuery();
  const loginErrorEl = document.getElementById("loginError");
  let res;
  try {
    res = await fetch("/bff/me", { credentials: "same-origin" });
  } catch (networkErr) {
    if (loginErrorEl) {
      loginErrorEl.textContent = `Unable to reach BFF: ${networkErr.message || networkErr}`;
      loginErrorEl.style.display = "block";
    }
    return;
  }
  if (!res.ok) {
    if (res.status !== 401 && loginErrorEl) {
      const err = await parseApiError(res);
      loginErrorEl.textContent = err.message;
      loginErrorEl.style.display = "block";
    }
    return;
  }
  const info = await res.json();
  if (!info.authenticated) return;
  if (state.consoleMode === "tenant" && (info.mode !== "tenant" || info.tenant !== state.routeTenant)) {
    if (loginErrorEl) {
      loginErrorEl.textContent = `Signed in as ${info.mode || "global"} (${info.tenant}); please sign in to tenant "${state.routeTenant}".`;
      loginErrorEl.style.display = "block";
    }
    return;
  }
  state.consoleMode = info.mode || state.consoleMode;
  state.scopes = info.scopes || [];
  state.tenant = info.tenant || state.tenant;
  document.querySelectorAll('[data-global-only="true"]').forEach((el) => {
    el.style.display = state.consoleMode === "global" ? "" : "none";
  });
  document.getElementById("activeTenantBadge").textContent = state.tenant;
  document.getElementById("discoveryLink").href = `/t/${encodeURIComponent(state.tenant || "")}/.well-known/openid-configuration`;
  document.getElementById("loginGate").style.display = "none";
  document.getElementById("appShell").style.display = "flex";
  try {
    await refreshAll();
  } catch (err) {
    showError(err, { showRetry: !(err instanceof ApiError && err.reauthRequired) });
  }
}

init();
