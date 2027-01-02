import { api, showError } from "/js/api.js";
import {
  clearTenantAttributesError,
  esc,
  formatSecretRotationPolicy,
  getCheckedGrants,
  renderGrantCheckboxes,
  showTenantAttributesError,
  toast,
  withButtonLoading,
} from "/js/dom.js";
import { closeModal, confirmDestructiveAction, openModal } from "/js/modal.js";
import { refreshAll } from "/js/nav.js";
import {
  BRANDING_COLOR_TOKENS,
  BRANDING_PRESET_DEFAULTS,
  BRANDING_URL_FIELDS,
  DPOP_ALGORITHMS,
  state,
} from "/js/state.js";
import {
  clearDurationInputError,
  formatDurationMs,
  formatDurationSecs,
  hexToPickerValue,
  isValidBrandingUrl,
  isValidHexColor,
  readDurationField,
  validateWebhookSecretRequiresUrl,
} from "/js/validation.js";

function setDurationField(id, value, unit = "s") {
  const el = document.getElementById(id);
  if (!el) return;
  el.value = value === null || value === undefined
    ? ""
    : (unit === "ms" ? formatDurationMs(value) : formatDurationSecs(value));
  clearDurationInputError(el);
}

export function populateDefaultContractDropdown(selected = "") {
  const sel = document.getElementById("polDefaultTokenContract");
  if (!sel) return;
  const opts = ['<option value="">None (built-in claims)</option>'];
  for (const gc of state.globalContracts || []) {
    const ref = `global:${gc.slug}`;
    opts.push(`<option value="${esc(ref)}">${esc(ref)} — ${esc(gc.display_name || gc.slug)}</option>`);
  }
  for (const tc of state.contracts || []) {
    const ref = `tenant:${tc.slug}`;
    opts.push(`<option value="${esc(ref)}">${esc(ref)} — ${esc(tc.display_name || tc.slug)}</option>`);
  }
  if (selected && !opts.some((o) => o.includes(`value="${esc(selected)}"`))) {
    opts.push(`<option value="${esc(selected)}">${esc(selected)}</option>`);
  }
  sel.innerHTML = opts.join("");
  sel.value = selected || "";
}

export function syncDpopAlgCheckboxesFromInput() {
  const input = document.getElementById("polDpopAlgs");
  const container = document.getElementById("polDpopAlgsGrid");
  if (!input || !container) return;
  const selected = new Set((input.value || "").split(/\s+/).filter(Boolean));
  container.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
    cb.checked = selected.has(cb.value);
  });
}

export function toggleDpopAlgCheckbox(alg, checked) {
  const input = document.getElementById("polDpopAlgs");
  if (!input) return;
  const current = (input.value || "").split(/\s+/).filter(Boolean);
  const set = new Set(current);
  if (checked) set.add(alg);
  else set.delete(alg);
  input.value = Array.from(set).join(" ");
}

function renderDpopAlgCheckboxes(allowedAlgs) {
  const container = document.getElementById("polDpopAlgsGrid");
  if (!container) return;
  const selected = new Set(allowedAlgs || []);
  container.innerHTML = DPOP_ALGORITHMS.map((alg) => `
    <label class="checkbox-item">
      <input type="checkbox" value="${esc(alg)}" ${selected.has(alg) ? "checked" : ""}
        data-action="toggle-dpop-alg" data-alg="${esc(alg)}" /> ${esc(alg)}
    </label>
  `).join("");
}

export function renderPolicy() {
  if (!state.settings) return;
  setDurationField("polAccessTtl", state.settings.access_token_ttl_secs ?? 900);
  setDurationField("polIdTtl", state.settings.id_token_ttl_secs ?? 900);
  setDurationField("polRefreshTtl", state.settings.refresh_token_ttl_secs ?? 86400 * 30);
  setDurationField("polKeyGrace", state.settings.key_grace_period_secs ?? 86400);

  const signingAlgEl = document.getElementById("polDefaultSigningAlg");
  if (signingAlgEl) signingAlgEl.value = state.settings.default_signing_algorithm || "EdDSA";
  const encAlgEl = document.getElementById("polDefaultEncryptionAlg");
  if (encAlgEl) encAlgEl.value = state.settings.default_encryption_algorithm || "";
  populateDefaultContractDropdown(state.settings.default_token_contract || "");

  const sp = state.settings.session_policy || {};
  setDurationField("polSessionMaxTtl", sp.max_ttl_secs ?? 43200);
  setDurationField("polSessionInactivity", sp.inactivity_timeout_secs ?? null);
  document.getElementById("polRequirePkce").checked = state.settings.require_pkce_for_public_clients;
  document.getElementById("polGroupsAccess").checked = state.settings.include_groups_in_access_token ?? true;
  document.getElementById("polGroupsId").checked = state.settings.include_groups_in_id_token ?? true;
  const rbac = state.settings.rbac || {};
  document.getElementById("polRolesAccess").checked = rbac.include_roles_in_access_token ?? true;
  document.getElementById("polPermsAccess").checked = rbac.include_permissions_in_access_token ?? true;
  document.getElementById("polRolesId").checked = rbac.include_roles_in_id_token ?? true;
  document.getElementById("polPermsId").checked = rbac.include_permissions_in_id_token ?? false;
  document.getElementById("polRequireRolesScope").checked = rbac.require_roles_scope ?? false;
  document.getElementById("polIntersectPermsScopes").checked = rbac.intersect_permissions_with_scopes ?? false;
  document.getElementById("polMaxRoles").value = rbac.max_roles_per_token ?? 100;
  document.getElementById("polMaxPerms").value = rbac.max_permissions_per_token ?? 200;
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
  const dpopAlgs = dpop.allowed_algs || ["ES256", "ES384", "EdDSA", "RS256"];
  document.getElementById("polDpopEnabled").checked = dpop.enabled ?? true;
  document.getElementById("polDpopRequirePublic").checked = dpop.require_dpop_for_public_clients ?? false;
  document.getElementById("polDpopRequireNonce").checked = dpop.require_nonce ?? false;
  setDurationField("polDpopMaxAge", dpop.proof_max_age_secs ?? 60);
  document.getElementById("polDpopAlgs").value = dpopAlgs.join(" ");
  renderDpopAlgCheckboxes(dpopAlgs);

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
  const secRotBadge = document.getElementById("polSecRotWebhookSecretBadge");
  secRotBadge.classList?.toggle("hidden", !csr.default_webhook_has_secret);
  secRotBadge.style.display = csr.default_webhook_has_secret ? "inline-block" : "none";
  const secRotWrap = document.getElementById("polSecRotClearSecretWrap");
  secRotWrap.classList?.toggle("hidden", !csr.default_webhook_has_secret);
  secRotWrap.style.display = csr.default_webhook_has_secret ? "flex" : "none";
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
    regCapSecretBadge.classList?.toggle("hidden", !regCapSecretConfigured);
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

  const lo = state.settings.lockout_policy || {};
  const loEnabled = document.getElementById("polLockoutEnabled");
  if (loEnabled) loEnabled.checked = lo.enabled ?? true;
  const loExp = document.getElementById("polLockoutExponential");
  if (loExp) loExp.checked = lo.exponential_backoff ?? true;
  const loMaxAtt = document.getElementById("polLockoutMaxAttempts");
  if (loMaxAtt) loMaxAtt.value = lo.max_failed_attempts ?? 5;
  const loBase = document.getElementById("polLockoutBaseSecs");
  if (loBase) loBase.value = lo.base_lockout_secs ?? 300;
  const loMax = document.getElementById("polLockoutMaxSecs");
  if (loMax) loMax.value = lo.max_lockout_secs ?? 3600;
  const loReset = document.getElementById("polLockoutResetWindowSecs");
  if (loReset) loReset.value = lo.reset_window_secs ?? 900;

  const bp = state.settings.breached_password_policy || {};
  const bpEnabled = document.getElementById("polBreachEnabled");
  if (bpEnabled) bpEnabled.checked = bp.enabled ?? false;
  const bpFailOpen = document.getElementById("polBreachFailOpen");
  if (bpFailOpen) bpFailOpen.checked = bp.fail_open ?? true;
  const bpMode = document.getElementById("polBreachMode");
  if (bpMode) bpMode.value = bp.mode || "block";
  const bpTimeout = document.getElementById("polBreachTimeoutMs");
  if (bpTimeout) bpTimeout.value = bp.timeout_ms ?? 2000;

  document.getElementById("polTenantAttrs").value = JSON.stringify(state.settings.attributes || {}, null, 2);

  syncDcrCheckboxGridsFromHidden();
  syncPolicyConditionalDisclosure();
  setDirtyBarState("dcrDirtyBar", false);
  setDirtyBarState("cimdDirtyBar", false);
  setDirtyBarState("registrationDirtyBar", false);
  setDirtyBarState("policiesDirtyBar", false);
  setDirtyBarState("brandingDirtyBar", false);
  setDirtyBarState("hooksDirtyBar", false);

  renderBranding(state.settings.branding || {});
  renderScopes();
}

export function renderScopes() {
  const isGlobal = state.consoleMode === "global";
  const globalScopes = state.globalScopes || [];
  const globalNames = new Set(globalScopes.map((s) => s.name));
  const addGlobalWrap = document.getElementById("addGlobalScopeControls");
  if (addGlobalWrap) {
    addGlobalWrap.style.display = isGlobal ? "" : "none";
  }
  document.getElementById("globalScopesTable").innerHTML = globalScopes.map((s) => `
    <tr>
      <td><code>${esc(s.name)}</code></td>
      <td>${esc(s.description || "-")}</td>
      <td><span class="badge ${s.standard ? "badge-blue" : "badge-green"}">${s.standard ? "Global Standard (OIDC)" : "Global Custom"}</span></td>
      <td>${(s.standard || !isGlobal) ? "-" : `<button type="button" class="btn btn-danger btn-sm" data-action="remove-global-scope" data-scope-name="${esc(s.name)}">Remove</button>`}</td>
    </tr>
  `).join("");

  const tenantScopes = (state.settings?.supported_scopes || []).filter((s) => !globalNames.has(s.name));
  document.getElementById("scopesTable").innerHTML = tenantScopes.length
    ? tenantScopes.map((s) => `
      <tr>
        <td><code>${esc(s.name)}</code></td>
        <td>${esc(s.description || "-")}</td>
        <td><span class="badge badge-amber">Tenant Custom</span></td>
        <td><button type="button" class="btn btn-danger btn-sm" data-action="remove-scope" data-scope-name="${esc(s.name)}">Remove</button></td>
      </tr>
    `).join("")
    : `<tr><td colspan="4" style="color:var(--muted);">No tenant-specific custom scopes defined.</td></tr>`;
}

export async function addGlobalScope(btn = null) {
  const name = document.getElementById("newGlobalScopeName").value.trim();
  const description = document.getElementById("newGlobalScopeDesc").value.trim();
  if (!name) return;
  await withButtonLoading(btn, async () => {
    await api("/scopes/global", {
      method: "POST",
      body: JSON.stringify({ name, description }),
    });
    document.getElementById("newGlobalScopeName").value = "";
    document.getElementById("newGlobalScopeDesc").value = "";
    toast(`Global scope '${name}' saved.`);
    await refreshAll();
  });
}

export function removeGlobalScope(name) {
  confirmDestructiveAction({
    title: "Remove Global Scope",
    message: `Remove global scope "${name}"? It will no longer be published in discovery across tenants.`,
    confirmLabel: "Remove Scope",
    onConfirm: async () => {
      await api(`/scopes/global/${encodeURIComponent(name)}`, { method: "DELETE" });
      toast(`Global scope '${name}' removed.`);
      await refreshAll();
    },
  });
}

export async function addCustomScope(btn = null) {
  const name = document.getElementById("newScopeName").value.trim();
  const description = document.getElementById("newScopeDesc").value.trim();
  if (!name) return;
  if ((state.globalScopes || []).some((s) => s.name === name)) {
    toast(`'${name}' is already a global scope.`);
    return;
  }
  await withButtonLoading(btn, async () => {
    const base = await cloneBaseSettings();
    const scopes = [...(base.supported_scopes || [])];
    if (!scopes.some((s) => s.name === name)) {
      scopes.push({ name, description, standard: false });
    }
    base.supported_scopes = scopes;
    await api("/tenant/settings", {
      method: "PUT",
      body: JSON.stringify(base),
    });
    document.getElementById("newScopeName").value = "";
    document.getElementById("newScopeDesc").value = "";
    toast(`Tenant scope '${name}' added.`);
    await refreshAll();
  });
}

export function removeScope(name) {
  confirmDestructiveAction({
    title: "Remove Tenant Scope",
    message: `Remove tenant scope "${name}"? Clients requesting this scope may be denied.`,
    confirmLabel: "Remove Scope",
    onConfirm: async () => {
      const base = await cloneBaseSettings();
      base.supported_scopes = (base.supported_scopes || []).filter((s) => s.name !== name);
      await api("/tenant/settings", {
        method: "PUT",
        body: JSON.stringify(base),
      });
      toast(`Tenant scope '${name}' removed.`);
      await refreshAll();
    },
  });
}

export function renderExternalApis() {
  const apis = state.settings?.external_apis || [];
  const tbody = document.getElementById("externalApisTable");
  if (!tbody) return;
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
          <button type="button" class="btn btn-secondary btn-sm" data-action="open-api-modal" data-api-name="${esc(a.name)}">Edit</button>
          <button type="button" class="btn btn-danger btn-sm" data-action="delete-external-api" data-api-name="${esc(a.name)}">Delete</button>
        </td>
      </tr>
    `).join("");
  }

  const sel = document.getElementById("restHookApi");
  if (sel) {
    const prev = sel.value;
    sel.innerHTML = `<option value="">(None / Direct URL)</option>` +
      apis.map((a) => `<option value="${esc(a.name)}">${esc(a.name)} (${esc(a.auth?.type || "none")})</option>`).join("");
    sel.value = prev;
  }
}

export function toggleApiAuthFields() {
  const t = document.getElementById("apiAuthType").value;
  document.getElementById("apiAuthBasic").style.display = t === "basic" ? "grid" : "none";
  document.getElementById("apiAuthKey").style.display = t === "api_key" ? "grid" : "none";
  document.getElementById("apiAuthCc").style.display = t === "client_credentials" ? "grid" : "none";
}

export function openApiModal(name = null) {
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

export async function submitExternalApi(btn = null) {
  const name = document.getElementById("apiName").value.trim();
  const base_url = document.getElementById("apiBaseUrl").value.trim();
  if (!name || !base_url) {
    toast("Name and Base URL are required.", true);
    return;
  }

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
  await withButtonLoading(btn, async () => {
    const base = await cloneBaseSettings();
    const apis = [...(base.external_apis || [])];
    const idx = apis.findIndex((a) => a.name === name);
    if (idx >= 0) apis[idx] = entry;
    else apis.push(entry);
    base.external_apis = apis;

    await api("/tenant/settings", {
      method: "PUT",
      body: JSON.stringify(base),
    });
    closeModal("apiModal");
    toast(`API connection '${name}' saved.`);
    await refreshAll();
  });
}

export function deleteExternalApi(name) {
  confirmDestructiveAction({
    title: "Delete External API Connection",
    message: `Delete external API connection "${name}"? Hooks or auth flow steps referencing it may fail.`,
    confirmLabel: "Delete API",
    onConfirm: async () => {
      const base = await cloneBaseSettings();
      base.external_apis = (base.external_apis || []).filter((a) => a.name !== name);
      await api("/tenant/settings", {
        method: "PUT",
        body: JSON.stringify(base),
      });
      toast(`API connection '${name}' deleted.`);
      await refreshAll();
    },
  });
}

export async function cloneBaseSettings() {
  if (state.settings && typeof state.settings === "object") {
    return structuredClone(state.settings);
  }
  const resp = await api("/tenant/settings");
  const settings = resp?.settings || resp || {};
  state.settings = structuredClone(settings);
  return structuredClone(settings);
}

export function selectPolicyTab(tab) {
  const valid = new Set(["tokens", "grants", "obo", "rotation", "attributes"]);
  const active = valid.has(tab) ? tab : "tokens";
  document.querySelectorAll("#policySubTabs .sub-tab-btn").forEach((btn) => {
    const isAct = btn.dataset.policyTab === active;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
  });
  document.querySelectorAll("#view-policies .policy-tab-panel").forEach((panel) => {
    const isAct = panel.dataset.policyPanel === active;
    panel.classList.toggle("hidden", !isAct);
  });
}

export function syncPolicyConditionalDisclosure() {
  const dcrEnabled = Boolean(document.getElementById("polDcrEnabled")?.checked);
  const dcrFs = document.getElementById("polDcrFieldset");
  if (dcrFs) dcrFs.disabled = !dcrEnabled;

  const cimdEnabled = Boolean(document.getElementById("polCimdEnabled")?.checked);
  const cimdFs = document.getElementById("polCimdFieldset");
  if (cimdFs) cimdFs.disabled = !cimdEnabled;

  const regEnabled = Boolean(document.getElementById("polRegEnabled")?.checked);
  const regFs = document.getElementById("polRegFieldset");
  if (regFs) regFs.disabled = !regEnabled;

  const capEnabled = Boolean(document.getElementById("polRegCaptchaEnabled")?.checked);
  const capProvider = document.getElementById("polRegCaptchaProvider")?.value || "builtin";
  const extWrap = document.getElementById("polRegExternalCaptchaKeys");
  if (extWrap) {
    const showExt = capEnabled && capProvider !== "builtin";
    extWrap.classList.toggle("hidden", !showExt);
  }
}

export function syncDcrCheckboxGridsFromHidden() {
  const methodsRaw = (document.getElementById("polDcrAllowedAuthMethods")?.value || "").split(/\s+/).filter(Boolean);
  const methodSet = new Set(methodsRaw);
  document.querySelectorAll('#polDcrAuthMethodsGrid input[type="checkbox"]').forEach((cb) => {
    cb.checked = methodSet.has(cb.value);
  });
  const grantsRaw = (document.getElementById("polDcrAllowedGrants")?.value || "").split(/\s+/).filter(Boolean);
  const grantSet = new Set(grantsRaw);
  document.querySelectorAll('#polDcrGrantsGrid input[type="checkbox"]').forEach((cb) => {
    cb.checked = grantSet.has(cb.value);
  });
}

export function syncDcrHiddenFromCheckboxGrids() {
  const methodGrid = document.getElementById("polDcrAuthMethodsGrid");
  const methodHidden = document.getElementById("polDcrAllowedAuthMethods");
  if (methodGrid && methodHidden) {
    const checked = Array.from(methodGrid.querySelectorAll("input:checked")).map((cb) => cb.value);
    if (checked.length > 0 || methodGrid.querySelectorAll("input").length > 0) {
      methodHidden.value = checked.join(" ");
    }
  }
  const grantGrid = document.getElementById("polDcrGrantsGrid");
  const grantHidden = document.getElementById("polDcrAllowedGrants");
  if (grantGrid && grantHidden) {
    const checked = Array.from(grantGrid.querySelectorAll("input:checked")).map((cb) => cb.value);
    if (checked.length > 0 || grantGrid.querySelectorAll("input").length > 0) {
      grantHidden.value = checked.join(" ");
    }
  }
}

export function setDirtyBarState(barId, isDirty) {
  const bar = document.getElementById(barId);
  if (!bar) return;
  bar.classList?.toggle("open", Boolean(isDirty));
}

function parseHexForContrast(hex) {
  if (!hex || typeof hex !== "string") return null;
  let clean = hex.trim().replace(/^#/, "");
  if (clean.length === 3 || clean.length === 4) {
    clean = clean.slice(0, 3).split("").map((c) => c + c).join("");
  }
  if (clean.length >= 6) clean = clean.slice(0, 6);
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return null;
  const v = Number.parseInt(clean, 16);
  return { r: ((v >> 16) & 255) / 255, g: ((v >> 8) & 255) / 255, b: (v & 255) / 255 };
}

function relativeLuminance(rgb) {
  const lin = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(rgb.r) + 0.7152 * lin(rgb.g) + 0.0722 * lin(rgb.b);
}

export function computeWcagContrastRatio(hexA, hexB) {
  const a = parseHexForContrast(hexA);
  const b = parseHexForContrast(hexB);
  if (!a || !b) return null;
  const la = relativeLuminance(a);
  const lb = relativeLuminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

export function renderBrandingContrastReadout(palette) {
  const box = document.getElementById("brandingContrastReadout");
  if (!box) return;
  const primary = (document.getElementById("brandPrimaryColorHex")?.value || "").trim() || palette.primary;
  const surface = (document.getElementById("brandSurfaceColorHex")?.value || "").trim() || palette.surface;
  const text = (document.getElementById("brandTextColorHex")?.value || "").trim() || palette.text;

  const btnRatio = computeWcagContrastRatio("#ffffff", primary);
  const bodyRatio = computeWcagContrastRatio(text, surface);

  const chip = (label, ratio) => {
    if (ratio == null) {
      return `<div class="contrast-chip"><span>${esc(label)}</span><span class="badge badge-slate">N/A</span></div>`;
    }
    const cls = ratio >= 4.5 ? "badge-green" : ratio >= 3.0 ? "badge-amber" : "badge-red";
    const grade = ratio >= 7.0 ? "AAA" : ratio >= 4.5 ? "AA" : ratio >= 3.0 ? "AA Large" : "Low";
    return `<div class="contrast-chip"><span>${esc(label)}</span><span class="badge ${cls}">${ratio.toFixed(2)}:1 (${grade})</span></div>`;
  };
  box.innerHTML = chip("Button (#fff / Primary)", btnRatio) + chip("Body (Text / Surface)", bodyRatio);
}

export function openTokenPolicyReview() {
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
        selectPolicyTab("attributes");
        return;
      }
    } catch (error) {
      showTenantAttributesError(
        "polTenantAttrs",
        "polTenantAttrsError",
        `Invalid JSON: ${error.message}`,
      );
      selectPolicyTab("attributes");
      return;
    }
  }

  const accessTtl = readDurationField("polAccessTtl", { min: 1, label: "Access Token TTL" });
  if (!accessTtl.ok) { selectPolicyTab("tokens"); return; }
  const idTtl = readDurationField("polIdTtl", { min: 1, label: "ID Token TTL" });
  if (!idTtl.ok) { selectPolicyTab("tokens"); return; }
  const refreshTtl = readDurationField("polRefreshTtl", { min: 1, label: "Refresh Token TTL" });
  if (!refreshTtl.ok) { selectPolicyTab("tokens"); return; }
  const keyGrace = readDurationField("polKeyGrace", { min: 0, label: "Deactivated Key JWKS Grace" });
  if (!keyGrace.ok) { selectPolicyTab("tokens"); return; }
  const sessionMaxTtl = readDurationField("polSessionMaxTtl", { min: 60, defaultValue: 43200, label: "Session Max TTL" });
  if (!sessionMaxTtl.ok) { selectPolicyTab("tokens"); return; }
  const sessionInactivity = readDurationField("polSessionInactivity", { min: 1, allowEmpty: true, label: "Session Inactivity Timeout" });
  if (!sessionInactivity.ok) { selectPolicyTab("tokens"); return; }
  const teMaxTtl = readDurationField("polTeMaxTtl", { min: 1, defaultValue: 300, label: "Max Exchanged Token TTL" });
  if (!teMaxTtl.ok) { selectPolicyTab("obo"); return; }
  const dpopMaxAge = readDurationField("polDpopMaxAge", { min: 5, defaultValue: 60, label: "DPoP Proof Max Age" });
  if (!dpopMaxAge.ok) { selectPolicyTab("grants"); return; }
  const parTtl = readDurationField("polParTtl", { min: 10, defaultValue: 90, label: "PAR Request URI TTL" });
  if (!parTtl.ok) { selectPolicyTab("grants"); return; }
  const secRotGrace = readDurationField("polSecRotGrace", { min: 0, max: 604800, defaultValue: 86400, label: "Client secret rotation grace period" });
  if (!secRotGrace.ok) { selectPolicyTab("rotation"); return; }
  if (!validateWebhookSecretRequiresUrl("polSecRotWebhookUrl", "polSecRotWebhookSecret", "Fallback webhook URL")) {
    selectPolicyTab("rotation");
    return;
  }

  const prev = state.settings || {};
  const prevTe = prev.token_exchange || {};
  const prevDpop = prev.dpop || {};
  const prevPar = prev.par || {};
  const prevRot = prev.client_secret_rotation || {};
  const fmtOptDur = (v) => (v != null ? formatDurationSecs(v) : "Disabled");
  const fmtBool = (b, yes = "Enabled", no = "Disabled") => (b ? yes : no);

  const signingAlg = document.getElementById("polDefaultSigningAlg")?.value || "EdDSA";
  const encAlg = document.getElementById("polDefaultEncryptionAlg")?.value || "";
  const defaultContract = document.getElementById("polDefaultTokenContract")?.value || "";
  const secRotPolicy = document.getElementById("polSecRotPolicy").value;
  const secRotEmail = document.getElementById("polSecRotAdminEmail").value.trim();
  const secRotWebhook = document.getElementById("polSecRotWebhookUrl").value.trim();
  const secRotWebhookSecret = (document.getElementById("polSecRotWebhookSecret")?.value || "").trim();
  const secRotClearSecret = Boolean(document.getElementById("polSecRotClearSecret")?.checked);
  const prevSecretLabel = prevRot.default_webhook_has_secret ? "Configured" : "Not configured";
  const nextSecretLabel = secRotClearSecret
    ? "Cleared"
    : (secRotWebhookSecret ? "Updated (redacted)" : prevSecretLabel);

  const allFields = [
    ["Access token TTL", formatDurationSecs(prev.access_token_ttl_secs ?? 900), formatDurationSecs(accessTtl.value)],
    ["ID token TTL", formatDurationSecs(prev.id_token_ttl_secs ?? 900), formatDurationSecs(idTtl.value)],
    ["Refresh token TTL", formatDurationSecs(prev.refresh_token_ttl_secs ?? 2592000), formatDurationSecs(refreshTtl.value)],
    ["Signing key JWKS grace", formatDurationSecs(prev.signing_key_grace_secs ?? 86400), formatDurationSecs(keyGrace.value)],
    ["Session max TTL", formatDurationSecs(prev.session_max_ttl_secs ?? 43200), formatDurationSecs(sessionMaxTtl.value)],
    ["Session inactivity timeout", fmtOptDur(prev.session_inactivity_timeout_secs), fmtOptDur(sessionInactivity.value)],
    ["PKCE for public clients", fmtBool(Boolean(prev.require_pkce_public_clients), "Required", "Not required"), fmtBool(document.getElementById("polRequirePkce").checked, "Required", "Not required")],
    ["Groups in access tokens", fmtBool(prev.include_groups_in_access_token ?? true, "Included", "Not included"), fmtBool(document.getElementById("polGroupsAccess").checked, "Included", "Not included")],
    ["Groups in ID tokens", fmtBool(prev.include_groups_in_id_token ?? true, "Included", "Not included"), fmtBool(document.getElementById("polGroupsId").checked, "Included", "Not included")],
    ["Default signing algorithm", prev.default_signing_alg || "EdDSA", signingAlg],
    ["Default encryption algorithm", prev.default_encryption_alg || "None", encAlg || "None"],
    ["Default token contract", prev.default_token_contract || "None (built-in claims)", defaultContract || "None (built-in claims)"],
    ["Enabled grants", [...(prev.allowed_grants || [])].sort().join(", "), [...getCheckedGrants("polGrantsGrid")].sort().join(", ")],
    ["DPoP enabled", fmtBool(prevDpop.enabled ?? true), fmtBool(document.getElementById("polDpopEnabled").checked)],
    ["DPoP required (public)", fmtBool(Boolean(prevDpop.require_dpop_for_public_clients), "Required", "Optional"), fmtBool(document.getElementById("polDpopRequirePublic").checked, "Required", "Optional")],
    ["DPoP nonce required", fmtBool(Boolean(prevDpop.require_nonce), "Required", "Optional"), fmtBool(document.getElementById("polDpopRequireNonce").checked, "Required", "Optional")],
    ["DPoP proof max age", formatDurationSecs(prevDpop.proof_max_age_secs ?? 60), formatDurationSecs(dpopMaxAge.value)],
    ["PAR enabled", fmtBool(prevPar.enabled ?? true), fmtBool(document.getElementById("polParEnabled").checked)],
    ["PAR required", fmtBool(Boolean(prevPar.require_pushed_authorization_requests), "Required", "Optional"), fmtBool(document.getElementById("polParRequire").checked, "Required", "Optional")],
    ["PAR request URI TTL", formatDurationSecs(prevPar.request_uri_ttl_secs ?? 90), formatDurationSecs(parTtl.value)],
    ["Token exchange enabled", fmtBool(prevTe.enabled ?? true), fmtBool(document.getElementById("polTeEnabled").checked)],
    ["Require scope downscoping", fmtBool(prevTe.require_scope_downscoping ?? true, "Yes", "No"), fmtBool(document.getElementById("polTeDownscope").checked, "Yes", "No")],
    ["Allow impersonation", fmtBool(Boolean(prevTe.allow_impersonation), "Yes", "No"), fmtBool(document.getElementById("polTeAllowImpersonation").checked, "Yes", "No")],
    ["Require actor_token", fmtBool(Boolean(prevTe.require_actor_token), "Yes", "No"), fmtBool(document.getElementById("polTeRequireActorToken").checked, "Yes", "No")],
    ["Max delegation depth", String(prevTe.max_delegation_depth ?? 3), String(document.getElementById("polTeMaxDepth").value || 3)],
    ["Max exchanged token TTL", formatDurationSecs(prevTe.max_ttl_secs ?? 300), formatDurationSecs(teMaxTtl.value)],
    ["Client secret rotation policy", formatSecretRotationPolicy(prevRot.policy || "manual"), formatSecretRotationPolicy(secRotPolicy)],
    ["Client secret rotation grace", formatDurationSecs(prevRot.grace_period_secs ?? 86400), formatDurationSecs(secRotGrace.value)],
    ["Fallback rotation email", prevRot.default_admin_email || "—", secRotEmail || "—"],
    ["Fallback rotation webhook", prevRot.default_webhook_url || "—", secRotWebhook || "—"],
    ["Fallback webhook signing secret", prevSecretLabel, nextSecretLabel],
    ["Custom tenant attributes", JSON.stringify(prev.attributes || {}), rawAttrs ? JSON.stringify(JSON.parse(rawAttrs)) : "{}"],
  ];

  const changed = allFields.filter(([, before, after]) => before !== after);
  const summaryEl = document.getElementById("tokenPolicyReviewSummary");
  if (!changed.length) {
    summaryEl.innerHTML = `<div class="callout">No changes detected compared to the currently saved tenant settings. Applying will re-save the current policy.</div>`;
  } else {
    summaryEl.innerHTML =
      `<p class="text-xs text-muted mt-0 mb-2">${changed.length} setting${changed.length === 1 ? "" : "s"} changed:</p>` +
      '<dl class="review-list">' +
      changed.map(([label, before, after]) =>
        `<div><dt>${esc(label)}</dt><dd><span class="text-muted">${esc(before)}</span> &rarr; <strong>${esc(after)}</strong></dd></div>`,
      ).join("") +
      "</dl>";
  }
  openModal("tokenPolicyReviewModal");
}

export async function confirmTenantPolicyReview() {
  const button = document.getElementById("confirmTokenPolicyBtn");
  await withButtonLoading(button, async () => {
    try {
      const saved = await saveTenantSettingsPolicy("Tenant settings updated.");
      if (saved) closeModal("tokenPolicyReviewModal");
    } catch (error) {
      showError(error);
    }
  }, "Applying...");
}

export async function saveDcrPolicy(btn = null, successMessage = "DCR policy updated.") {
  syncDcrHiddenFromCheckboxGrids();
  const swJwksRaw = document.getElementById("polDcrSoftwareJwks").value.trim();
  let swJwks = null;
  if (swJwksRaw) {
    try {
      swJwks = JSON.parse(swJwksRaw);
    } catch {
      toast("DCR Trusted Software Statement JWKS must be valid JSON.", true);
      return false;
    }
  }
  const result = await withButtonLoading(btn, async () => {
    const base = await cloneBaseSettings();
    base.dcr = {
      ...(base.dcr || {}),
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
    };
    await api("/tenant/settings", { method: "PUT", body: JSON.stringify(base) });
    toast(successMessage);
    await refreshAll();
    return true;
  });
  return Boolean(result);
}

export async function saveCimdPolicy(btn = null, successMessage = "CIMD policy updated.") {
  const result = await withButtonLoading(btn, async () => {
    const base = await cloneBaseSettings();
    base.cimd = {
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
    };
    await api("/tenant/settings", { method: "PUT", body: JSON.stringify(base) });
    toast(successMessage);
    await refreshAll();
    return true;
  });
  return Boolean(result);
}

function applyThreatProtectionPolicies(base) {
  const loEnabledEl = document.getElementById("polLockoutEnabled");
  if (loEnabledEl) {
    base.lockout_policy = {
      enabled: loEnabledEl.checked,
      max_failed_attempts: Number(document.getElementById("polLockoutMaxAttempts")?.value) || 5,
      base_lockout_secs: Number(document.getElementById("polLockoutBaseSecs")?.value) || 300,
      max_lockout_secs: Number(document.getElementById("polLockoutMaxSecs")?.value) || 3600,
      exponential_backoff: document.getElementById("polLockoutExponential")?.checked ?? true,
      reset_window_secs: Number(document.getElementById("polLockoutResetWindowSecs")?.value) || 900,
    };
  }
  const bpEnabledEl = document.getElementById("polBreachEnabled");
  if (bpEnabledEl) {
    base.breached_password_policy = {
      enabled: bpEnabledEl.checked,
      mode: document.getElementById("polBreachMode")?.value || "block",
      timeout_ms: Number(document.getElementById("polBreachTimeoutMs")?.value) || 2000,
      fail_open: document.getElementById("polBreachFailOpen")?.checked ?? true,
    };
  }
}

export async function saveRegistrationPolicy(btn = null, successMessage = "User registration policy updated.") {
  const regVerifTtl = readDurationField("polRegVerifTtl", { min: 60, defaultValue: 86400, label: "Verification Token TTL" });
  if (!regVerifTtl.ok) return false;
  const regRateWindow = readDurationField("polRegRateWindow", { min: 1, defaultValue: 300, label: "IP Throttle Window" });
  if (!regRateWindow.ok) return false;
  const regBotMinSecs = readDurationField("polRegBotMinSecs", { min: 0, defaultValue: 0, label: "Min Form Submit Time" });
  if (!regBotMinSecs.ok) return false;

  const result = await withButtonLoading(btn, async () => {
    const base = await cloneBaseSettings();
    base.self_registration = {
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
    };
    applyThreatProtectionPolicies(base);
    await api("/tenant/settings", { method: "PUT", body: JSON.stringify(base) });
    toast(successMessage);
    await refreshAll();
    return true;
  });
  return Boolean(result);
}

export async function saveResourcePolicy(btn = null, successMessage = "Tenant resource policy updated.") {
  const result = await withButtonLoading(btn, async () => {
    const base = await cloneBaseSettings();
    base.resource_policy = {
      require_registered_resources: document.getElementById("polResRequireRegistered").checked,
      default_client_access: document.getElementById("polResDefaultAccess").value || "deny_by_default",
    };
    await api("/tenant/settings", { method: "PUT", body: JSON.stringify(base) });
    toast(successMessage);
    await refreshAll();
    return true;
  });
  return Boolean(result);
}

export async function saveBrandingPolicy(btn = null, successMessage = "Branding & theme settings updated.") {
  showBrandingError("");
  const branding = validateAndReadBranding();
  if (!branding) return false;
  try {
    const result = await withButtonLoading(btn, async () => {
      const base = await cloneBaseSettings();
      base.branding = branding;
      await api("/tenant/settings", { method: "PUT", body: JSON.stringify(base) });
      toast(successMessage);
      await refreshAll();
      return true;
    });
    if (result) showBrandingError("");
    return Boolean(result);
  } catch (err) {
    const msg = err?.message || "Failed to save branding & theme settings.";
    showBrandingError(msg);
    showError(err);
    return false;
  }
}

export async function saveTenantSettingsPolicy(successMessage = "Tenant settings updated.") {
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
        return false;
      }
    } catch (e) {
      showTenantAttributesError(
        "polTenantAttrs",
        "polTenantAttrsError",
        `Invalid JSON: ${e.message}`,
      );
      return false;
    }
  }
  clearTenantAttributesError("polTenantAttrs", "polTenantAttrsError");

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

  const base = await cloneBaseSettings();
  base.access_token_ttl_secs = accessTtl.value;
  base.id_token_ttl_secs = idTtl.value;
  base.refresh_token_ttl_secs = refreshTtl.value;
  base.key_grace_period_secs = keyGrace.value;
  const signingAlgEl = document.getElementById("polDefaultSigningAlg");
  if (signingAlgEl) base.default_signing_algorithm = signingAlgEl.value || "EdDSA";
  const encAlgEl = document.getElementById("polDefaultEncryptionAlg");
  if (encAlgEl) base.default_encryption_algorithm = encAlgEl.value || null;
  const defaultContractEl = document.getElementById("polDefaultTokenContract");
  if (defaultContractEl) base.default_token_contract = defaultContractEl.value || null;
  base.session_policy = {
    max_ttl_secs: sessionMaxTtl.value,
    inactivity_timeout_secs: sessionInactivity.value,
  };
  base.client_secret_rotation = clientSecretRotation;
  base.require_pkce_for_public_clients = document.getElementById("polRequirePkce").checked;
  base.include_groups_in_access_token = document.getElementById("polGroupsAccess").checked;
  base.include_groups_in_id_token = document.getElementById("polGroupsId").checked;
  const maxRolesVal = Number.parseInt(document.getElementById("polMaxRoles").value, 10);
  const maxPermsVal = Number.parseInt(document.getElementById("polMaxPerms").value, 10);
  base.rbac = {
    ...(base.rbac || {}),
    include_roles_in_access_token: document.getElementById("polRolesAccess").checked,
    include_permissions_in_access_token: document.getElementById("polPermsAccess").checked,
    include_roles_in_id_token: document.getElementById("polRolesId").checked,
    include_permissions_in_id_token: document.getElementById("polPermsId").checked,
    require_roles_scope: document.getElementById("polRequireRolesScope").checked,
    intersect_permissions_with_scopes: document.getElementById("polIntersectPermsScopes").checked,
    max_roles_per_token: Number.isFinite(maxRolesVal) ? maxRolesVal : 100,
    max_permissions_per_token: Number.isFinite(maxPermsVal) ? maxPermsVal : 200,
  };
  base.allowed_grants = getCheckedGrants("polGrantsGrid");
  base.attributes = attributes;
  base.token_exchange = {
    enabled: document.getElementById("polTeEnabled").checked,
    allow_impersonation: document.getElementById("polTeAllowImpersonation").checked,
    require_actor_token: document.getElementById("polTeRequireActorToken").checked,
    require_scope_downscoping: document.getElementById("polTeDownscope").checked,
    max_delegation_depth: Number(document.getElementById("polTeMaxDepth").value) || 3,
    max_ttl_secs: teMaxTtl.value,
    blocked_scopes: document.getElementById("polTeBlockedScopes").value.split(/\s+/).filter(Boolean),
    allowed_audiences: document.getElementById("polTeAllowedAudiences").value.split(",").map((s) => s.trim()).filter(Boolean),
  };
  base.dpop = {
    enabled: document.getElementById("polDpopEnabled").checked,
    require_dpop_for_public_clients: document.getElementById("polDpopRequirePublic").checked,
    require_nonce: document.getElementById("polDpopRequireNonce").checked,
    proof_max_age_secs: dpopMaxAge.value,
    allowed_algs: document.getElementById("polDpopAlgs").value.split(/\s+/).filter(Boolean),
  };
  base.par = {
    enabled: document.getElementById("polParEnabled").checked,
    require_pushed_authorization_requests: document.getElementById("polParRequire").checked,
    request_uri_ttl_secs: parTtl.value,
  };
  base.password_policy = {
    min_length: Number(document.getElementById("polPwMinLen").value) || 8,
    max_length: Number(document.getElementById("polPwMaxLen").value) || 128,
    require_uppercase: document.getElementById("polPwUpper").checked,
    require_lowercase: document.getElementById("polPwLower").checked,
    require_digit: document.getElementById("polPwDigit").checked,
    require_special: document.getElementById("polPwSpecial").checked,
    disallow_email_substring: document.getElementById("polPwNoEmail").checked,
    forbidden_passwords: document.getElementById("polPwForbidden").value.split(",").map((s) => s.trim()).filter(Boolean),
  };
  applyThreatProtectionPolicies(base);

  await api("/tenant/settings", { method: "PUT", body: JSON.stringify(base) });
  toast(successMessage);
  await refreshAll();
  return true;
}

export function getEffectiveBrandingPreviewMode(colorMode) {
  if (colorMode === "light" || colorMode === "dark") return colorMode;
  return state.brandingPreviewSimMode || "light";
}

export function getBrandingPresetPalette(preset, colorMode) {
  const presetEntry = BRANDING_PRESET_DEFAULTS[preset] || BRANDING_PRESET_DEFAULTS.modern;
  const effMode = getEffectiveBrandingPreviewMode(colorMode);
  return presetEntry[effMode] || presetEntry.light;
}

export function showBrandingError(message) {
  const el = document.getElementById("brandingValidationError");
  if (!el) return;
  if (!message) {
    el.textContent = "";
    el.classList?.add("hidden");
    el.style.display = "none";
  } else {
    el.textContent = message;
    el.classList?.remove("hidden");
    el.style.display = "block";
  }
}

export function renderBranding(branding = {}) {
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
    document.getElementById("brandColorMode").value,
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

export function syncColorFromPicker(suffix) {
  const pickerEl = document.getElementById(`brand${suffix}Picker`);
  const hexEl = document.getElementById(`brand${suffix}Hex`);
  if (!pickerEl || !hexEl) return;
  hexEl.value = pickerEl.value;
  hexEl.classList.remove("input-invalid");
  showBrandingError("");
  updateBrandingPreview();
}

export function syncColorFromHex(suffix) {
  const pickerEl = document.getElementById(`brand${suffix}Picker`);
  const hexEl = document.getElementById(`brand${suffix}Hex`);
  if (!pickerEl || !hexEl) return;
  const raw = hexEl.value.trim();
  if (!raw) {
    hexEl.classList.remove("input-invalid");
    const token = BRANDING_COLOR_TOKENS.find((t) => t.suffix === suffix);
    const palette = getBrandingPresetPalette(
      document.getElementById("brandPreset").value,
      document.getElementById("brandColorMode").value,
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

export function resetBrandColor(suffix) {
  const hexEl = document.getElementById(`brand${suffix}Hex`);
  if (!hexEl) return;
  hexEl.value = "";
  syncColorFromHex(suffix);
}

export function clearAllBrandColors() {
  for (const token of BRANDING_COLOR_TOKENS) {
    const hexEl = document.getElementById(`brand${token.suffix}Hex`);
    if (hexEl) hexEl.value = "";
  }
  onBrandingThemeOptionChange();
}

export function onBrandingThemeOptionChange() {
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

export function setBrandingPreviewSimMode(mode) {
  state.brandingPreviewSimMode = mode === "dark" ? "dark" : "light";
  onBrandingThemeOptionChange();
}

export function resetBrandingToDefaults() {
  renderBranding({
    preset: "modern",
    color_mode: "auto",
    layout: "centered",
    border_radius: "rounded",
    font_family: "system",
  });
}

export function validateAndReadBranding() {
  showBrandingError("");
  const errors = [];

  for (const field of BRANDING_URL_FIELDS) {
    const el = document.getElementById(field.id);
    if (!el) continue;
    const val = el.value.trim();
    if (!isValidBrandingUrl(val)) {
      el.classList.add("input-invalid");
      errors.push(`${field.label} must be a valid https:// URL, http://localhost URL, http://127.0.0.1 URL, or relative / path (not //).`);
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

export function updateBrandingPreview() {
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
  renderBrandingContrastReadout(palette);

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
    supportUrl && isValidBrandingUrl(supportUrl) ? `<a class="prev-link" href="${esc(supportUrl)}" target="_blank" rel="noopener noreferrer">Support</a>` : "",
    privacyUrl && isValidBrandingUrl(privacyUrl) ? `<a class="prev-link" href="${esc(privacyUrl)}" target="_blank" rel="noopener noreferrer">Privacy</a>` : "",
    termsUrl && isValidBrandingUrl(termsUrl) ? `<a class="prev-link" href="${esc(termsUrl)}" target="_blank" rel="noopener noreferrer">Terms</a>` : "",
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

export function togglePreviewPassword(btn) {
  const input = document.getElementById("prevSamplePassword");
  if (!input) return;
  const isPw = input.type === "password";
  input.type = isPw ? "text" : "password";
  btn.textContent = isPw ? "Hide" : "Show";
}

export function triggerPreviewSignIn(customMsg = "Sign-in preview submitted") {
  const el = document.getElementById("prevActionFeedback");
  if (!el) return;
  el.textContent = customMsg;
  el.style.display = "block";
  clearTimeout(el._timer);
  el._timer = setTimeout(() => {
    el.style.display = "none";
  }, 2000);
}
