import {
  ApiError,
  api,
  apiWithMeta,
  bffLogout,
  dismissErrorBanner,
  isAbortError,
  parseApiError,
  reauthenticateBff,
  showError,
  showErrorBanner,
  startBffLogin,
} from "/js/api.js";
import {
  clearFieldError,
  clearTenantAttributesError,
  esc,
  formatIsoTimestampText,
  formatRelativeTime,
  formatSecretRotationPolicy,
  formatTags,
  getCheckedGrants,
  parseTags,
  renderEmptyStateRow,
  renderGrantCheckboxes,
  renderTableSkeleton,
  renderTagBadges,
  setFieldError,
  showTenantAttributesError,
  supportsClientSecretRotation,
  toast,
  updateInheritPolicyOptionLabel,
  withButtonLoading,
} from "/js/dom.js";
import {
  closeMobileNavigation,
  closeModal,
  confirmDestructiveAction,
  openModal,
  registerModalCloseGuard,
  registerModalCloseHook,
  runConfirmedAction,
  toggleMobileNavigation,
} from "/js/modal.js";
import {
  isViewAllowedInMode,
  parseHashRoute,
  registerRefreshAll,
  refreshAll as invokeRefreshAll,
  switchView,
  updateHashForView,
} from "/js/nav.js";
import {
  detectConsoleContext,
  resetTenantContextState,
  state,
} from "/js/state.js";
import {
  clearDurationInputError,
  formatDuration,
  formatDurationMs,
  formatDurationSecs,
  formatSessionTs,
  isSafeHttpUrl,
  isValidBrandingUrl,
  normalizeDurationInput,
  parseOptionalBool,
  readDurationField,
  syncWebhookSecretClearState,
  validateWebhookSecretRequiresUrl,
} from "/js/validation.js";
import {
  addAuthFlowStage,
  addAuthFlowStep,
  addPromptField,
  cloneAuthFlow,
  deleteAuthFlow,
  editAuthFlow,
  moveAuthFlowStage,
  moveAuthFlowStep,
  openAuthFlowModal,
  removeAuthFlowStage,
  removeAuthFlowStep,
  removePromptField,
  renderAuthFlows,
  renderFlowBuilderStages,
  saveTenantDefaultAuthFlow,
  submitAuthFlow,
  toggleAuthFlowRawJson,
  toggleStepAllowedMfaMethod,
  updatePromptField,
  updateScriptField,
  updateStageConditionField,
  updateStageConditionType,
  updateStageName,
  updateStageRequirement,
  updateStepConditionField,
  updateStepConditionType,
  updateStepHrdEnabled,
  updateStepIdpSlugs,
  updateStepKind,
  updateStepMfaEnforcement,
  updateStepRequirement,
} from "/js/views/auth-flows.js";
import {
  cancelEditUserStore,
  deleteUserStoreBySlug,
  editUserStoreBySlug,
  loadUserStores,
  submitNewUserStore,
  syncUserStoreKindSections,
  testUserStoreBySlug,
} from "/js/views/user-stores.js";
import {
  addWebhookEventPattern,
  copyWebhookSecret,
  deleteWebhookById,
  dismissWebhookSecretBanner,
  editWebhookById,
  loadWebhookDeliveries,
  loadWebhooks,
  openWebhookDeliveries,
  openWebhookModal,
  paginateWebhookDeliveries,
  redriveWebhookDelivery,
  submitWebhookForm,
  testWebhookById,
} from "/js/views/webhooks.js";
import {
  addOrgMember,
  bindOrgIdp,
  copyOrgInviteUrl,
  createOrgInvitation,
  deleteOrgById,
  dismissOrgInviteBanner,
  editOrgById,
  loadOrganizations,
  openOrgDetail,
  openOrgModal,
  removeOrgMember,
  revokeOrgInvitation,
  submitOrgForm,
  unbindOrgIdp,
} from "/js/views/organizations.js";
import {
  deletePermissionById,
  deleteRoleById,
  editRoleById,
  formatGroupValueMapping,
  formatRoleMappingRules,
  loadRbac,
  openAssignRolesModal,
  openPermissionModal,
  openRoleModal,
  openRolePermsModal,
  parseGroupValueMapping,
  parseRoleMappingRules,
  renderRbac,
  runEffectiveAccessSim,
  selectRbacTab,
  submitAssignRolesForm,
  submitPermissionForm,
  submitRoleForm,
  submitRolePermsForm,
} from "/js/views/rbac.js";
import {
  addCustomScope,
  addGlobalScope,
  clearAllBrandColors,
  confirmTenantPolicyReview,
  deleteExternalApi,
  onBrandingThemeOptionChange,
  openApiModal,
  openTokenPolicyReview,
  removeGlobalScope,
  removeScope,
  renderBranding,
  renderExternalApis,
  renderPolicy,
  renderScopes,
  resetBrandColor,
  resetBrandingToDefaults,
  saveBrandingPolicy,
  saveCimdPolicy,
  saveDcrPolicy,
  saveRegistrationPolicy,
  saveResourcePolicy,
  saveTenantSettingsPolicy,
  selectPolicyTab,
  setBrandingPreviewSimMode,
  setDirtyBarState,
  submitExternalApi,
  syncColorFromHex,
  syncColorFromPicker,
  syncDcrHiddenFromCheckboxGrids,
  syncDpopAlgCheckboxesFromInput,
  syncPolicyConditionalDisclosure,
  toggleApiAuthFields,
  toggleDpopAlgCheckbox,
  togglePreviewPassword,
  triggerPreviewSignIn,
  updateBrandingPreview,
} from "/js/views/policy.js";
import {
  addCurrentUserToSelectedGroup,
  addSelectedUsersToCurrentGroup,
  applyBatchUserTags,
  clearClientAssignments,
  clearUserSelection,
  loadGroupMembers,
  loadUsers,
  onClientAssignmentsSearchInput,
  onGroupDetailSearchInput,
  onUserSearchInput,
  openBatchUserTagsModal,
  openClientAssignmentsModal,
  openCurrentUserEdit,
  openCurrentUserGroups,
  openCurrentUserTags,
  openGroupDetail,
  openGroupModal,
  openUserDetail,
  openUserGroupsModal,
  openUserModal,
  openUserTagsModal,
  removeClientAssignedUser,
  removeCurrentUserFromGroup,
  removeUserFromCurrentGroup,
  renderGroupDetail,
  renderGroupDetailAvailableUsers,
  renderGroups,
  renderUserDetail,
  renderUsers,
  submitClientAssignments,
  submitGroup,
  submitUser,
  submitUserGroups,
  submitUserTags,
  toggleClientAssignedUser,
  toggleSelectAllUsers,
  toggleSelectedUser,
  unlockUser,
  updateUsersBulkBar,
  usersNextPage,
  usersPrevPage,
} from "/js/views/users-groups.js";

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

function selectClientModalTab(tab) {
  const valid = new Set(["general", "credentials", "advanced"]);
  const active = valid.has(tab) ? tab : "general";
  document.querySelectorAll("#clientModalTabs .sub-tab-btn").forEach((btn) => {
    const isAct = btn.dataset.clientTab === active;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
  });
  document.querySelectorAll("#clientModal .client-modal-panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.dataset.clientPanel !== active);
  });
}

function openClientModal(existing = null) {
  clearFieldError("cId", "cIdError");
  const modalErr = document.getElementById("clientModalError");
  if (modalErr) {
    modalErr.textContent = "";
    modalErr.classList?.add("hidden");
  }
  selectClientModalTab("general");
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
  const orgModeEl = document.getElementById("cOrganizationMode");
  if (orgModeEl) orgModeEl.value = existing?.organization_mode || "disabled";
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
  document.getElementById("cPostLogoutRedirectUris").value = (existing?.post_logout_redirect_uris || []).join("\n");
  document.getElementById("cBackchannelLogoutUri").value = existing?.backchannel_logout_uri || "";
  document.getElementById("cBackchannelLogoutSessionRequired").checked = existing ? (existing.backchannel_logout_session_required ?? false) : false;
  document.getElementById("cFrontchannelLogoutUri").value = existing?.frontchannel_logout_uri || "";
  document.getElementById("cFrontchannelLogoutSessionRequired").checked = existing ? (existing.frontchannel_logout_session_required ?? false) : false;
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
  clearFieldError("iSlug", "iSlugError");
  clearFieldError("iName", "iNameError");
  clearFieldError("iAttrMappingsContainer", "iAttrMappingsError");
  document.getElementById("idpModalTitle").textContent = existing
    ? `Edit Identity Provider: ${existing.slug}`
    : "Add External Identity Provider";
  const slugEl = document.getElementById("iSlug");
  slugEl.value = existing ? existing.slug : "";
  slugEl.disabled = Boolean(existing);
  document.getElementById("iName").value = existing ? existing.display_name : "";
  document.getElementById("iProto").value = existing ? existing.protocol : "oidc";
  document.getElementById("iTags").value = formatTags(existing?.tags);
  const provSel = document.getElementById("iProvisioningMode");
  const linkSel = document.getElementById("iEmailLinkingPolicy");
  if (provSel) {
    provSel.value = existing?.provisioning_mode || "transient";
    provSel.onchange = () => {
      if (linkSel) linkSel.disabled = provSel.value !== "jit_linked";
    };
  }
  if (linkSel) {
    linkSel.value = existing?.email_linking_policy || "require_confirmation";
    linkSel.disabled = (provSel?.value || "transient") !== "jit_linked";
  }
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
  const rbacMap = existing?.rbac_mapping || {};
  const gClaimEl = document.getElementById("iRbacGroupClaim");
  if (gClaimEl) gClaimEl.value = rbacMap.group_claim || "";
  const gValEl = document.getElementById("iRbacGroupValueMapping");
  if (gValEl) gValEl.value = formatGroupValueMapping(rbacMap.group_value_mapping);
  const rRulesEl = document.getElementById("iRbacRoleMappingRules");
  if (rRulesEl) rRulesEl.value = formatRoleMappingRules(rbacMap.role_mapping_rules);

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
  document.getElementById("kpiUsers").textContent = state.usersTotal ?? state.users.length;
  document.getElementById("kpiKeys").textContent = state.keys.length;
  document.getElementById("kpiIdps").textContent = state.idps.length;

  const hasActiveKey = (state.keys || []).some((k) => k.status === "active");
  const hasClient = (state.clients || []).length > 0;
  const hasIdp = (state.idps || []).length > 0;
  const branding = state.settings?.branding || {};
  const hasBranding = Boolean(
    branding.display_name || branding.logo_url || branding.primary_color || branding.preset && branding.preset !== "modern",
  );
  const checks = [
    { label: "Active signing key", ok: hasActiveKey, view: "keys" },
    { label: "OAuth client registered", ok: hasClient, view: "clients" },
    { label: "External IdP configured", ok: hasIdp, view: "idps" },
    { label: "Branding customized", ok: hasBranding, view: "branding" },
  ];
  const readyCount = checks.filter((c) => c.ok).length;
  const readyBadge = document.getElementById("tenantReadinessBadge");
  if (readyBadge) {
    readyBadge.textContent = `${readyCount} / ${checks.length} configured`;
    readyBadge.className = `badge ${readyCount === checks.length ? "badge-green" : readyCount > 0 ? "badge-amber" : "badge-slate"}`;
  }
  const readyList = document.getElementById("tenantReadinessList");
  if (readyList) {
    readyList.innerHTML = checks.map((c) => `
      <li class="readiness-item">
        <span class="readiness-label">
          <span class="status-dot ${c.ok ? "status-dot-active" : ""}" aria-hidden="true"></span>
          ${esc(c.label)}
        </span>
        <button type="button" class="link-btn text-xs" data-action="switch-view" data-view="${esc(c.view)}">${c.ok ? "View" : "Configure"} &rarr;</button>
      </li>
    `).join("");
  }

  const t = state.tenant || "";
  const baseUrl = (state.serverSettings?.effective_server_base_url || "").replace(/\/+$/, "");
  const endpoints = [
    ["Issuer", `${baseUrl}/t/${t}`],
    ["Discovery", `${baseUrl}/t/${t}/.well-known/openid-configuration`],
    ["JWKS", `${baseUrl}/t/${t}/.well-known/jwks.json`],
    ["Token", `${baseUrl}/t/${t}/oauth/token`],
    ["Authorize", `${baseUrl}/t/${t}/oauth/authorize`],
    ["PAR", `${baseUrl}/t/${t}/oauth/par`],
  ];
  document.getElementById("quickEndpoints").innerHTML = endpoints.map(([label, url]) => `
    <div class="quick-endpoint-row">
      <span class="quick-endpoint-label">${esc(label)}</span>
      <code class="quick-endpoint-url" title="${esc(url)}">${esc(url)}</code>
      <button type="button" class="btn btn-secondary btn-copy-xs" data-action="copy-text" data-copy-value="${esc(url)}" data-copy-label="${esc(label)} URL"><svg class="ui-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg><span>Copy</span></button>
    </div>
  `).join("");
}

function updateServerBaseUrlPreview() {
  const previewEl = document.getElementById("serverBaseUrlPreview");
  if (!previewEl) return;
  const raw = (document.getElementById("serverBaseUrlInput")?.value || "").trim();
  const effective = (document.getElementById("effectiveServerBaseUrl")?.value || "").trim();
  const base = (raw || effective || "https://auth.example.com").replace(/\/+$/, "");
  previewEl.textContent = `${base}/t/{slug}`;
}

function validateServerBaseUrl(raw) {
  if (!raw) return null;
  if (!/^https?:\/\//i.test(raw)) {
    return "Base URL must start with http:// or https://.";
  }
  if (raw.endsWith("/")) {
    return "Remove trailing slash from base URL.";
  }
  try {
    const parsed = new URL(raw);
    if ((parsed.pathname && parsed.pathname !== "/") || parsed.search || parsed.hash) {
      return "Base URL must contain only scheme://host[:port] with no path, query, or fragment.";
    }
  } catch {
    return "Enter a valid URL (e.g. https://auth.example.com).";
  }
  return null;
}

function renderServerSettings() {
  const effectiveEl = document.getElementById("effectiveServerBaseUrl");
  const inputEl = document.getElementById("serverBaseUrlInput");
  const badgeEl = document.getElementById("serverBaseUrlSourceBadge");
  const noticeEl = document.getElementById("serverBaseUrlConfigNotice");
  if (!effectiveEl || !inputEl || !badgeEl || !noticeEl) return;

  clearFieldError("serverBaseUrlInput", "serverBaseUrlError");
  const settings = state.serverSettings;
  if (!settings) {
    effectiveEl.value = "";
    inputEl.value = "";
    badgeEl.textContent = "Unset";
    badgeEl.className = "badge badge-slate";
    noticeEl.classList?.add("hidden");
    noticeEl.style.display = "none";
    updateServerBaseUrlPreview();
    return;
  }

  effectiveEl.value = settings.effective_server_base_url || "";
  inputEl.value = settings.server_base_url || "";

  if (settings.source === "config") {
    badgeEl.textContent = "Config Override";
    badgeEl.className = "badge badge-blue";
    noticeEl.classList?.remove("hidden");
    noticeEl.style.display = "block";
    noticeEl.textContent =
      `Active value is overridden by server configuration (RCIAM_SERVER__BASE_URL = ${settings.config_server_base_url}). Remove the static override to use the persisted database value.`;
  } else if (settings.source === "database") {
    badgeEl.textContent = "Database";
    badgeEl.className = "badge badge-green";
    noticeEl.classList?.add("hidden");
    noticeEl.style.display = "none";
  } else {
    badgeEl.textContent = "Unset";
    badgeEl.className = "badge badge-slate";
    noticeEl.classList?.add("hidden");
    noticeEl.style.display = "none";
  }
  updateServerBaseUrlPreview();
}

async function saveServerSettings() {
  clearFieldError("serverBaseUrlInput", "serverBaseUrlError");
  const raw = document.getElementById("serverBaseUrlInput")?.value.trim() || "";
  const validationErr = validateServerBaseUrl(raw);
  if (validationErr) {
    setFieldError("serverBaseUrlInput", "serverBaseUrlError", validationErr);
    return;
  }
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

function clearServerBaseUrl() {
  confirmDestructiveAction({
    title: "Clear Server Base URL Override",
    message: "Remove the persisted database server base URL override? rCIAM will fall back to static configuration or request headers.",
    confirmLabel: "Clear Override",
    onConfirm: async () => {
      const inputEl = document.getElementById("serverBaseUrlInput");
      if (inputEl) inputEl.value = "";
      await saveServerSettings();
    },
  });
}

function renderTenants() {
  const tbody = document.getElementById("tenantsTable");
  if (!tbody) return;
  if (!state.tenants.length) {
    renderEmptyStateRow("tenantsTable", 7, "No tenants configured", "Create your first tenant to begin isolating users, clients, and signing keys.", "open-tenant-modal", "+ New Tenant");
    return;
  }
  tbody.innerHTML = state.tenants.map((t) => {
    const s = t.settings || {};
    const caps = [];
    if (s.dpop?.enabled) caps.push('<span class="badge badge-blue">DPoP</span>');
    if (s.par?.enabled) caps.push('<span class="badge badge-blue">PAR</span>');
    if (s.dcr?.enabled) caps.push('<span class="badge badge-green">DCR</span>');
    if (s.cimd?.enabled) caps.push('<span class="badge badge-amber">CIMD</span>');
    if ((s.allowed_grants || []).includes("urn:ietf:params:oauth:grant-type:token-exchange")) {
      caps.push('<span class="badge badge-slate">OBO</span>');
    }
    const attrCount = Object.keys(s.attributes || {}).length;
    const isActive = t.slug === state.tenant;
    return `
    <tr>
      <td><div class="cell-primary">${esc(t.display_name)}</div><div class="cell-sub"><code>${esc(t.slug)}</code></div></td>
      <td><code>${esc(t.issuer)}</code></td>
      <td><div class="cell-badges">${caps.join("") || "-"}</div></td>
      <td>${attrCount ? `<span class="badge badge-slate">${attrCount} attr${attrCount === 1 ? "" : "s"}</span>` : "-"}</td>
      <td><span class="badge ${t.enabled ? "badge-green" : "badge-slate"}">${t.enabled ? "Enabled" : "Disabled"}</span></td>
      <td>${esc(formatDurationSecs(s.access_token_ttl_secs ?? 900))}</td>
      <td class="actions-col"><div class="btn-group">
        ${isActive ? `<span class="badge badge-blue">Active</span>` : `<button type="button" class="btn btn-secondary btn-sm" data-action="switch-to-tenant" data-slug="${esc(t.slug)}">Switch</button>`}
        <button type="button" class="btn btn-secondary btn-sm" data-action="edit-tenant" data-slug="${esc(t.slug)}">Edit</button>
        <button type="button" class="btn btn-secondary btn-sm" data-action="export-config" data-format="yaml" data-slug="${esc(t.slug)}">YAML</button>
        <button type="button" class="btn btn-secondary btn-sm" data-action="export-config" data-format="json" data-slug="${esc(t.slug)}">JSON</button>
      </div></td>
    </tr>
  `;
  }).join("");
}

function renderClients() {
  const tbody = document.getElementById("clientsTable");
  if (!tbody) return;
  const q = (document.getElementById("clientSearch").value || "").toLowerCase();
  const rows = state.clients.filter((c) => c.id.toLowerCase().includes(q) || c.name.toLowerCase().includes(q));
  if (!rows.length) {
    renderEmptyStateRow(
      "clientsTable",
      6,
      q ? "No matching clients" : "No OAuth clients yet",
      q ? "Try adjusting your filter or clear the search box." : "Register your first application to issue OAuth 2.0 and OIDC tokens.",
      q ? null : "open-client-modal",
      q ? null : "+ New Client",
    );
    return;
  }
  tbody.innerHTML = rows.map((c) => {
    const keyCount = c.jwks?.keys?.length || 0;
    const canRotateSecret = supportsClientSecretRotation(c);
    let authDetail;
    if (c.auth_method === "private_key_jwt") {
      authDetail = `<div class="cell-sub"><code>${esc(c.auth_method)}</code>${keyCount ? ` · ${keyCount} JWK(s)` : ""}${c.jwks_uri ? " · jwks_uri" : ""}</div>`;
    } else if (canRotateSecret) {
      const effectivePolicy = c.effective_secret_rotation_policy || "manual";
      const scopeNote = c.secret_rotation_policy ? "override" : "tenant";
      const expDate = c.client_secret_expires_at ? new Date(c.client_secret_expires_at) : null;
      const nextDate = expDate && !Number.isNaN(expDate.getTime())
        ? ` · next ${expDate.toLocaleDateString()}`
        : "";
      authDetail = `<div class="cell-sub"><code>${esc(c.auth_method)}</code> · ${esc(formatSecretRotationPolicy(effectivePolicy))} (${scopeNote})${esc(nextDate)}</div>`;
    } else {
      authDetail = `<div class="cell-sub"><code>${esc(c.auth_method)}</code></div>`;
    }
    const resPol = c.resource_policy || { mode: "inherit_tenant_default", rules: [] };
    const modeLabel = (resPol.mode || "inherit_tenant_default").replace(/_/g, " ");
    const ruleCount = (resPol.rules || []).length;
    const resources = `<div class="cell-badges"><span class="badge badge-slate">${esc(modeLabel)}</span>${ruleCount ? `<span class="badge badge-blue">${ruleCount} rule${ruleCount === 1 ? "" : "s"}</span>` : ""}</div>`;
    const flags = [
      `<span class="badge ${c.enabled ? "badge-green" : "badge-slate"}">${c.enabled ? "Enabled" : "Disabled"}</span>`,
    ];
    if (c.dpop_bound_access_tokens) flags.push('<span class="badge badge-blue">DPoP</span>');
    if (c.consent_required === false) flags.push('<span class="badge badge-amber">No Consent</span>');
    if (c.obo_policy && ((c.obo_policy.allowed_subject_clients || []).length || (c.obo_policy.allowed_audiences || []).length)) {
      flags.push('<span class="badge badge-slate">OBO</span>');
    }
    if (c.organization_mode === "optional") flags.push('<span class="badge badge-blue">Org: Optional</span>');
    if (c.organization_mode === "required") flags.push('<span class="badge badge-amber">Org: Required</span>');
    const authFlowLabel = c.auth_flow_slug
      ? `<span class="badge badge-blue">${esc(c.auth_flow_slug)}</span>`
      : `<span class="badge badge-slate">Tenant default</span>`;
    const grantsBadges = (c.allowed_grants || [])
      .map((g) => `<code>${esc(g.replace("urn:ietf:params:oauth:grant-type:", ""))}</code>`)
      .join(" ");
    const supportsUserAssignments = (c.allowed_grants || []).some(
      (g) => g === "authorization_code" || g === "urn:ietf:params:oauth:grant-type:device_code"
    );
    const accessBtn = supportsUserAssignments
      ? `<button type="button" class="btn btn-secondary btn-sm" data-action="open-client-assignments" data-client-id="${esc(c.id)}">Access</button>`
      : "";
    const rotationBtn = canRotateSecret
      ? `<button type="button" class="btn btn-secondary btn-sm" data-action="open-client-secret-rotation" data-client-id="${esc(c.id)}">Secret Rotation</button>`
      : "";
    return `
    <tr>
      <td><div class="cell-primary">${esc(c.name)}</div><div class="cell-sub"><code>${esc(c.id)}</code></div></td>
      <td><span class="badge ${c.kind === "confidential" ? "badge-amber" : "badge-blue"}">${esc(c.kind)}</span>${authDetail}</td>
      <td><div class="cell-badges">${authFlowLabel}</div><div class="cell-sub">${grantsBadges || "-"}</div></td>
      <td>${resources}</td>
      <td><div class="cell-badges">${flags.join("")}</div></td>
      <td class="actions-col"><div class="btn-group">${accessBtn}${rotationBtn}<button type="button" class="btn btn-secondary btn-sm" data-action="edit-client" data-client-id="${esc(c.id)}">Edit</button></div></td>
    </tr>
  `;
  }).join("");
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
  const nextRotEl = document.getElementById("csrNextRotation");
  if (status.next_rotation_at) {
    const dueMs = new Date(status.next_rotation_at).getTime();
    const diffDays = (dueMs - Date.now()) / (1000 * 60 * 60 * 24);
    let badge = "";
    if (!Number.isNaN(diffDays)) {
      if (diffDays < 0) badge = ' <span class="badge badge-red">Overdue</span>';
      else if (diffDays <= 7) badge = ' <span class="badge badge-amber">Due soon</span>';
    }
    nextRotEl.innerHTML = `${esc(formatIsoTimestampText(status.next_rotation_at))}${badge}`;
  } else {
    nextRotEl.textContent = "Manual / not scheduled";
  }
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

function deleteClientSecretWebhook() {
  const id = state.editingClientSecretRotationId;
  if (!id) return;
  confirmDestructiveAction({
    title: "Unregister Rotation Webhook",
    message: `Unregister the client secret rotation webhook for "${id}"?`,
    confirmLabel: "Unregister Webhook",
    onConfirm: async () => {
      const btn = document.getElementById("csrDeleteWebhookBtn");
      await withButtonLoading(btn, async () => {
        await api(`/clients/${encodeURIComponent(id)}/secret-rotation/webhook`, {
          method: "DELETE",
        });
        const refreshed = await api(`/clients/${encodeURIComponent(id)}/secret-rotation`);
        populateClientSecretRotationModal(refreshed);
        await refreshAll();
        toast("Rotation webhook unregistered.");
      }, "Unregistering...");
    },
  });
}

function showRotateClientSecretConfirm() {
  const box = document.getElementById("csrRotateConfirmBox");
  const btn = document.getElementById("csrStartRotateBtn");
  if (box) {
    box.classList?.remove("hidden");
    box.style.display = "block";
  }
  if (btn) btn.style.display = "none";
}

function hideRotateClientSecretConfirm() {
  const box = document.getElementById("csrRotateConfirmBox");
  const btn = document.getElementById("csrStartRotateBtn");
  if (box) {
    box.classList?.add("hidden");
    box.style.display = "none";
  }
  if (btn) btn.style.display = "inline-block";
}

function isRotatedSecretCloseBlocked() {
  const boxEl = document.getElementById("csrRotatedSecretBox");
  const checkEl = document.getElementById("csrSecretCopiedCheck");
  const secretVisible = Boolean(boxEl && !boxEl.classList?.contains("hidden") && boxEl.style.display !== "none");
  return secretVisible && !checkEl?.checked;
}

function clearRotatedClientSecret() {
  state.lastRotatedClientSecret = null;
  const valEl = document.getElementById("csrNewSecretValue");
  const metaEl = document.getElementById("csrRotatedSecretMeta");
  const boxEl = document.getElementById("csrRotatedSecretBox");
  const checkEl = document.getElementById("csrSecretCopiedCheck");
  const closeBtn = document.getElementById("csrCloseBtn");
  const headerCloseBtn = document.getElementById("csrHeaderCloseBtn");
  if (valEl) valEl.value = "";
  if (metaEl) metaEl.textContent = "";
  if (boxEl) {
    boxEl.classList?.add("hidden");
    boxEl.style.display = "none";
  }
  if (checkEl) checkEl.checked = false;
  if (closeBtn) closeBtn.disabled = false;
  if (headerCloseBtn) headerCloseBtn.disabled = false;
}

function toggleCsrCloseGuard() {
  const blocked = isRotatedSecretCloseBlocked();
  const closeBtn = document.getElementById("csrCloseBtn");
  const headerCloseBtn = document.getElementById("csrHeaderCloseBtn");
  if (closeBtn) closeBtn.disabled = blocked;
  if (headerCloseBtn) headerCloseBtn.disabled = blocked;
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
    const rotatedBox = document.getElementById("csrRotatedSecretBox");
    rotatedBox.classList?.remove("hidden");
    rotatedBox.style.display = "block";
    const checkEl = document.getElementById("csrSecretCopiedCheck");
    if (checkEl) checkEl.checked = false;
    toggleCsrCloseGuard();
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
  const total = (state.sessions || []).length;
  const q = (document.getElementById("sessionSearch")?.value || "").toLowerCase();
  const rows = (state.sessions || []).filter((s) =>
    !q
    || (s.user_email || "").toLowerCase().includes(q)
    || (s.user_display_name || "").toLowerCase().includes(q)
    || s.id.toLowerCase().includes(q)
  );
  const countEl = document.getElementById("sessionCountSummary");
  if (countEl) {
    countEl.textContent = q ? `Showing ${rows.length} of ${total} sessions` : `${total} active session${total === 1 ? "" : "s"}`;
  }
  if (!rows.length) {
    renderEmptyStateRow("sessionsTable", 7, q ? "No matching sessions" : "No active sessions", q ? "Try adjusting your search filter." : "Sessions appear here after users sign in.");
    return;
  }
  tbody.innerHTML = rows.map((s) => `
    <tr>
      <td>
        <div class="cell-primary">${esc(s.user_email || s.user_id)}</div>
        ${s.user_display_name ? `<div class="cell-sub">${esc(s.user_display_name)}</div>` : ""}
      </td>
      <td><span class="copy-inline"><code title="${esc(s.id)}">${esc(s.id.slice(0, 8))}…</code><button type="button" class="btn btn-secondary btn-copy-xs" data-action="copy-text" data-copy-value="${esc(s.id)}" data-copy-label="Session ID">Copy</button></span></td>
      <td>${(s.amr || []).map((a) => `<span class="badge">${esc(a)}</span>`).join(" ") || "—"}</td>
      <td title="${esc(formatSessionTs(s.last_activity_at))}">${esc(formatRelativeTime(s.last_activity_at))}</td>
      <td title="${esc(formatSessionTs(s.expires_at))}">${esc(formatRelativeTime(s.expires_at))}</td>
      <td title="${s.idle_expires_at ? esc(formatSessionTs(s.idle_expires_at)) : ""}">${s.idle_expires_at ? esc(formatRelativeTime(s.idle_expires_at)) : `<span class="text-muted">None</span>`}</td>
      <td class="actions-col"><div class="btn-group">
        <button type="button" class="btn btn-secondary btn-sm" data-action="extend-session" data-session-id="${esc(s.id)}">Extend</button>
        <button type="button" class="btn btn-danger btn-sm" data-action="revoke-session" data-session-id="${esc(s.id)}">Revoke</button>
      </div></td>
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

function revokeSession(sessionId) {
  confirmDestructiveAction({
    title: "Revoke Session",
    message: `Revoke session "${sessionId}"? Linked refresh tokens will also be invalidated immediately.`,
    confirmLabel: "Revoke Session",
    onConfirm: async () => {
      await api(`/sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE" });
      toast("Session revoked and linked refresh tokens invalidated.");
      await loadSessions();
    },
  });
}

function renderKeys() {
  const keysTbody = document.getElementById("keysTable");
  if (!state.keys.length) {
    renderEmptyStateRow("keysTable", 7, "No signing keys yet", "Generate or rotate keys to publish a tenant JWKS for token signing.", "open-key-rotation-modal", "Rotate All Keys");
  } else {
    keysTbody.innerHTML = state.keys.map((k) => {
      const keyUse = k.key_use || (String(k.algorithm || "").startsWith("ML-KEM") ? "enc" : "sig");
      const statusLabel = k.status === "active"
        ? (keyUse === "enc" ? "Active — encrypting" : "Active — signing")
        : "Grace Period — verifying only";
      return `
      <tr>
        <td><span class="copy-inline"><code>${esc(k.id)}</code><button type="button" class="btn btn-secondary btn-copy-xs" data-action="copy-text" data-copy-value="${esc(k.id)}" data-copy-label="Key ID">Copy</button></span></td>
        <td><code>${esc(k.algorithm)}</code></td>
        <td><span class="badge ${keyUse === "enc" ? "badge-blue" : "badge-slate"}">${esc(keyUse)}</span></td>
        <td><span class="badge ${k.status === "active" ? "badge-green" : "badge-amber"}">${esc(statusLabel)}</span></td>
        <td>${esc(formatSessionTs(k.created_at))}</td>
        <td>${k.retires_at ? esc(formatSessionTs(k.retires_at)) : "-"}</td>
        <td class="actions-col">${k.status === "active" ? `<button type="button" class="btn btn-danger btn-sm" data-action="deactivate-key" data-key-id="${esc(k.id)}">Deactivate</button>` : "-"}</td>
      </tr>
    `;
    }).join("");
  }

  const jwtClients = state.clients.filter((c) => c.auth_method === "private_key_jwt");
  const clientKeysTbody = document.getElementById("clientCredentialKeysTable");
  if (!jwtClients.length) {
    renderEmptyStateRow("clientCredentialKeysTable", 5, "No private_key_jwt clients", "Clients configured with private_key_jwt authentication will display their public keys here.");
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
    renderEmptyStateRow("idpsTable", 7, "No external identity providers", "Connect an OIDC or SAML 2.0 identity provider to enable federated sign-in.", "open-idp-modal", "+ Add Identity Provider");
    return;
  }
  tbody.innerHTML = state.idps.map((i) => {
    const protoPath = i.protocol === "saml2" ? "saml" : "oidc";
    const loginPath = `/t/${state.tenant}/federation/${protoPath}/${i.slug}/login`;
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
      <td><span class="copy-inline"><code>${esc(loginPath)}</code><button type="button" class="btn btn-secondary btn-copy-xs" data-action="copy-text" data-copy-value="${esc(loginPath)}" data-copy-label="Login URL">Copy</button></span></td>
      <td class="actions-col"><div class="btn-group">
        <button type="button" class="btn btn-secondary btn-sm" data-action="open-idp-dry-run" data-slug="${esc(i.slug)}">Dry Run</button>
        <button type="button" class="btn btn-secondary btn-sm" data-action="edit-idp" data-slug="${esc(i.slug)}">Edit</button>
      </div></td>
    </tr>
  `;
  }).join("");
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
  const applyTemplate = () => {
    editor.value = tpl;
    state.hooks[state.activeHookStage] = tpl;
    updateHookStageDots();
    setDirtyBarState("hooksDirtyBar", true);
    toast(`Inserted ${state.activeHookStage} starter template.`);
  };
  if (current) {
    confirmDestructiveAction({
      title: "Replace Hook Script?",
      message: "Replace the current hook script in the editor with the starter template?",
      confirmLabel: "Replace Script",
      onConfirm: applyTemplate,
    });
    return;
  }
  applyTemplate();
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
  document.querySelectorAll(".tab-btn").forEach((b) => {
    const active = b.dataset.stage === stage;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
    if (active && b.id) {
      document.getElementById("hookEditorPanel")?.setAttribute("aria-labelledby", b.id);
    }
  });
  document.getElementById("hookEditor").value = state.hooks[stage] || "";

  const rest = state.hooks[`${stage}_rest`] || null;
  document.getElementById("restHookUrl").value = rest?.url || "";
  document.getElementById("restHookApi").value = rest?.api_name || "";
  const restTimeoutEl = document.getElementById("restHookTimeout");
  restTimeoutEl.value = rest?.timeout_ms != null ? formatDurationMs(rest.timeout_ms) : "";
  clearDurationInputError(restTimeoutEl);
  document.getElementById("restHookFailOpen").checked = Boolean(rest?.fail_open);
}


async function generateActiveKey(btn = null) {
  const alg = (document.getElementById("keyGenAlgorithm")?.value || "").trim();
  const body = alg ? JSON.stringify({ algorithm: alg }) : undefined;
  await withButtonLoading(btn, async () => {
    await api("/keys/generate", { method: "POST", ...(body ? { body } : {}) });
    toast(alg ? `New active key (${alg}) generated.` : "New active signing key generated.");
    await refreshAll();
  });
}

function deactivateKey(keyId) {
  confirmDestructiveAction({
    title: "Deactivate Key",
    message: `Deactivate key "${keyId}"? It will remain published in JWKS during the configured grace period.`,
    confirmLabel: "Deactivate Key",
    onConfirm: async () => {
      await api(`/keys/${encodeURIComponent(keyId)}/deactivate`, { method: "POST" });
      toast(`Key ${keyId} deactivated (retained in JWKS for grace period).`);
      await refreshAll();
    },
  });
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
  const algSel = document.getElementById("keyRotateAlgorithm");
  if (algSel) algSel.value = "";
  const confirmButton = document.getElementById("confirmKeyRotationBtn");
  confirmButton.disabled = false;
  confirmButton.textContent = "Rotate Signing Keys";
  openModal("keyRotationModal");
}


async function confirmKeyRotation() {
  const confirmButton = document.getElementById("confirmKeyRotationBtn");
  const alg = (document.getElementById("keyRotateAlgorithm")?.value || "").trim();
  const body = alg ? JSON.stringify({ algorithm: alg }) : undefined;
  await withButtonLoading(confirmButton, async () => {
    try {
      await api("/keys/rotate", { method: "POST", ...(body ? { body } : {}) });
      closeModal("keyRotationModal");
      toast(alg
        ? `Keys rotated (${alg}). Previous keys remain available during the configured grace period.`
        : "Signing keys rotated. Previous keys remain available during the configured grace period.");
      await refreshAll();
    } catch (error) {
      showError(error);
    }
  }, "Rotating...");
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
  if (box) {
    box.classList?.add("hidden");
    box.style.display = "none";
  }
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
    const genBox = document.getElementById("cGeneratedKeyBox");
    genBox.classList?.remove("hidden");
    genBox.style.display = "block";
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

async function submitClient(btn = null) {
  clearFieldError("cId", "cIdError");
  const modalErr = document.getElementById("clientModalError");
  if (modalErr) {
    modalErr.textContent = "";
    modalErr.classList?.add("hidden");
  }
  const clientId = document.getElementById("cId").value.trim();
  if (!clientId) {
    selectClientModalTab("general");
    setFieldError("cId", "cIdError", "Client ID is required.");
    return;
  }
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
        selectClientModalTab("credentials");
        if (modalErr) {
          modalErr.textContent = "Registered JWKS must be valid JSON.";
          modalErr.classList?.remove("hidden");
        } else {
          toast("Invalid JWKS JSON.", true);
        }
        return;
      }
    }
    jwksUri = document.getElementById("cJwksUri").value.trim() || null;
  }
  const payload = {
    id: clientId,
    name: document.getElementById("cName").value.trim(),
    kind: document.getElementById("cKind").value,
    auth_method: authMethod,
    secret,
    jwks: jwks ?? null,
    jwks_uri: jwksUri ?? null,
    redirect_uris: redirects,
    post_logout_redirect_uris: document.getElementById("cPostLogoutRedirectUris").value.split("\n").map((s) => s.trim()).filter(Boolean),
    backchannel_logout_uri: document.getElementById("cBackchannelLogoutUri").value.trim() || null,
    backchannel_logout_session_required: document.getElementById("cBackchannelLogoutSessionRequired").checked,
    frontchannel_logout_uri: document.getElementById("cFrontchannelLogoutUri").value.trim() || null,
    frontchannel_logout_session_required: document.getElementById("cFrontchannelLogoutSessionRequired").checked,
    allowed_grants: getCheckedGrants("cGrantsGrid"),
    allowed_scopes: document.getElementById("cScopes").value.trim(),
    resource_policy: collectClientResourcePolicy(),
    token_contract: document.getElementById("cTokenContract").value,
    auth_flow_slug: document.getElementById("cAuthFlowSlug").value,
    organization_mode: document.getElementById("cOrganizationMode")?.value || "disabled",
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
  await withButtonLoading(btn, async () => {
    await api("/clients", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    closeModal("clientModal");
    toast("Client saved.");
    await refreshAll();
  });
}


async function submitIdp() {
  clearFieldError("iSlug", "iSlugError");
  clearFieldError("iName", "iNameError");
  clearFieldError("iAttrMappingsContainer", "iAttrMappingsError");
  const slug = document.getElementById("iSlug").value.trim();
  const displayName = document.getElementById("iName").value.trim();
  if (!slug) {
    setFieldError("iSlug", "iSlugError", "Identity Provider slug is required.");
    return null;
  }
  if (!displayName) {
    setFieldError("iName", "iNameError", "Identity Provider display name is required.");
    return null;
  }
  const { mappings: attribute_mapping, error: mappingError } = collectIdpClaimMappings();
  if (mappingError) {
    setFieldError("iAttrMappingsContainer", "iAttrMappingsError", mappingError);
    return null;
  }

  const protocol = document.getElementById("iProto").value;
  const authMethod = document.getElementById("iOidcAuthMethod").value;
  const secret = document.getElementById("iOidcSecret").value || null;
  const privKey = document.getElementById("iOidcPrivKey").value.trim() || null;
  const kid = document.getElementById("iOidcKid").value.trim() || null;

  let rbac_mapping;
  try {
    const gc = document.getElementById("iRbacGroupClaim")?.value.trim() || null;
    const gvm = parseGroupValueMapping(document.getElementById("iRbacGroupValueMapping")?.value || "");
    const rmr = parseRoleMappingRules(document.getElementById("iRbacRoleMappingRules")?.value || "");
    rbac_mapping = {
      group_claim: gc,
      group_value_mapping: gvm,
      role_mapping_rules: rmr,
    };
  } catch (err) {
    toast(err.message || "Invalid RBAC mapping rules", "error");
    return null;
  }

  const payload = {
    slug,
    display_name: displayName,
    protocol,
    attribute_mapping,
    rbac_mapping,
    provisioning_mode: document.getElementById("iProvisioningMode")?.value || "transient",
    email_linking_policy: document.getElementById("iEmailLinkingPolicy")?.value || "require_confirmation",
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
    metaParts.push(`Completed: ${esc(formatSessionTs(session.completed_at))}`);
  } else if (session.expires_at) {
    metaParts.push(`Expires: ${esc(formatSessionTs(session.expires_at))}`);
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
          <span><span class="inline-spinner" aria-hidden="true"></span> Waiting for upstream IDP authentication response…</span>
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
      : '<tr><td colspan="5" style="color:var(--muted);">No global token contracts defined.</td></tr>';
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
  row.className = "tc-rule-row tc-rule-card";

  const srcKind = rule?.source?.kind || "path";
  let srcVal = "";
  if (rule?.source) {
    srcVal =
      srcKind === "static"
        ? JSON.stringify(rule.source.value)
        : String(rule.source.value ?? "");
  }

  row.innerHTML = `
    <div class="tc-rule-top">
      <div>
        <span class="tc-field-label">Claim Name</span>
        <input class="tc-r-name m-0" type="text" placeholder="claim_name" value="${esc(rule?.name || "")}" />
      </div>
      <div>
        <span class="tc-field-label">Target</span>
        <select class="tc-r-target m-0">
          <option value="access_token" ${rule?.target === "access_token" || !rule?.target ? "selected" : ""}>access_token</option>
          <option value="id_token" ${rule?.target === "id_token" ? "selected" : ""}>id_token</option>
          <option value="both" ${rule?.target === "both" ? "selected" : ""}>both</option>
        </select>
      </div>
      <div>
        <span class="tc-field-label">Type</span>
        <select class="tc-r-type m-0">
          <option value="string" ${rule?.claim_type === "string" || !rule?.claim_type ? "selected" : ""}>string</option>
          <option value="bool" ${rule?.claim_type === "bool" ? "selected" : ""}>bool</option>
          <option value="int" ${rule?.claim_type === "int" ? "selected" : ""}>int</option>
          <option value="string_list" ${rule?.claim_type === "string_list" ? "selected" : ""}>string_list</option>
          <option value="json" ${rule?.claim_type === "json" ? "selected" : ""}>json</option>
        </select>
      </div>
      <div>
        <span class="tc-field-label">Required Scope (opt)</span>
        <input class="tc-r-scope m-0" type="text" placeholder="scope (opt)" value="${esc(rule?.required_scope || "")}" />
      </div>
      <label class="checkbox-item" title="Required claim">
        <input class="tc-r-req" type="checkbox" ${rule?.required ? "checked" : ""} /> <span>Required</span>
      </label>
    </div>
    <div class="tc-rule-bottom">
      <div>
        <span class="tc-field-label">Source Kind</span>
        <select class="tc-r-kind m-0">
          <option value="path" ${srcKind === "path" ? "selected" : ""}>path</option>
          <option value="cel" ${srcKind === "cel" ? "selected" : ""}>cel</option>
          <option value="static" ${srcKind === "static" ? "selected" : ""}>static</option>
        </select>
      </div>
      <div>
        <span class="tc-field-label">Source Expression</span>
        <input class="tc-r-val m-0 textarea-mono" type="text" placeholder="user.attributes.dept or CEL expr" value="${esc(srcVal)}" />
      </div>
      <button type="button" class="btn-icon btn-icon-danger" title="Remove rule" aria-label="Remove claim rule" data-action="remove-contract-rule-row">✕</button>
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

function deleteContract(slug, isGlobal = false) {
  const endpoint = isGlobal
    ? `/global-contracts/${encodeURIComponent(slug)}`
    : `/contracts/${encodeURIComponent(slug)}`;
  confirmDestructiveAction({
    title: `Delete ${isGlobal ? "Global" : "Tenant"} Token Contract`,
    message: `Delete ${isGlobal ? "global " : ""}token contract "${slug}"? Clients or resources referencing it may fall back to defaults.`,
    confirmLabel: "Delete Contract",
    onConfirm: async () => {
      await api(endpoint, { method: "DELETE" });
      toast(`Deleted ${isGlobal ? "global " : ""}contract ${slug}.`);
      await refreshAll();
    },
  });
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
  if (!(state.resources || []).length) {
    renderEmptyStateRow("resourcesTable", 7, "No protected resources", "Register an RFC 8707 resource identifier to scope audiences and token contracts.", "open-resource-modal", "+ New Resource");
    return;
  }
  tbody.innerHTML = (state.resources || []).map((r) => `
    <tr>
      <td><code>${esc(r.identifier)}</code></td>
      <td>${esc(r.name || "-")}</td>
      <td><code>${esc(r.allowed_scopes || "*")}</code></td>
      <td>${r.token_ttl_secs != null ? esc(formatDurationSecs(r.token_ttl_secs)) : "Tenant default"}</td>
      <td><code>${esc(r.token_contract || "-")}</code></td>
      <td><span class="badge ${r.enabled ? "badge-green" : "badge-slate"}">${r.enabled ? "Enabled" : "Disabled"}</span></td>
      <td class="actions-col"><div class="btn-group">
        <button type="button" class="btn btn-secondary btn-sm" data-action="edit-resource" data-resource-id="${esc(r.id)}">Edit</button>
        <button type="button" class="btn btn-danger btn-sm" data-action="delete-resource" data-resource-id="${esc(r.id)}">Delete</button>
      </div></td>
    </tr>
  `).join("");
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
  if (selected && !opts.some((o) => o.includes(`value="${esc(selected)}"`))) {
    opts.push(`<option value="${esc(selected)}" selected>${esc(selected)}</option>`);
  }
  sel.innerHTML = opts.join("");
  sel.value = selected || "";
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

function deleteResource(id) {
  confirmDestructiveAction({
    title: "Delete Resource",
    message: "Delete this tenant resource? Clients referencing it may lose access to its audience.",
    confirmLabel: "Delete Resource",
    onConfirm: async () => {
      await api(`/resources/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Resource deleted.");
      await refreshAll();
    },
  });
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


window.addEventListener("unhandledrejection", (event) => {
  if (event.reason && !isAbortError(event.reason)) {
    showError(event.reason);
    event.preventDefault();
  }
});

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("newUserStoreForm");
  if (form) {
    form.addEventListener("submit", (e) => {
      submitNewUserStore(e).catch((err) => showError(err));
    });
  }
  const kindSelect = document.getElementById("usKind");
  if (kindSelect) {
    kindSelect.addEventListener("change", syncUserStoreKindSections);
    syncUserStoreKindSections();
  }
});

async function switchActiveTenant(slug) {
  if (state.consoleMode !== "global" || !slug) return;
  state.tenant = slug;
  resetTenantContextState();
  if (state.activeView === "user-detail") {
    switchView("users");
  } else if (state.activeView === "group-detail") {
    switchView("groups");
  }
  const badge = document.getElementById("activeTenantBadge");
  if (badge) badge.textContent = slug;
  const discoveryLink = document.getElementById("discoveryLink");
  if (discoveryLink) {
    discoveryLink.href = `/t/${encodeURIComponent(slug)}/.well-known/openid-configuration`;
  }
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

async function retryRefreshAll() {
  dismissErrorBanner();
  try {
    await refreshAll();
  } catch (err) {
    showError(err, { showRetry: true });
  }
}

function resetHooksFromSettings() {
  const hooks = state.settings?.hooks || {};
  const cloneRest = (cfg) => (cfg ? structuredClone(cfg) : null);
  state.hooks = {
    pre_auth: hooks.pre_auth || "",
    post_auth: hooks.post_auth || "",
    pre_token_issue: hooks.pre_token_issue || "",
    pre_auth_rest: cloneRest(hooks.pre_auth_rest),
    post_auth_rest: cloneRest(hooks.post_auth_rest),
    pre_token_issue_rest: cloneRest(hooks.pre_token_issue_rest),
  };
}

async function refreshAll() {
  if (state.refreshAbortController) {
    state.refreshAbortController.abort();
  }
  const controller = new AbortController();
  state.refreshAbortController = controller;
  const { signal } = controller;
  const seq = ++state.refreshSeq;

  const isGlobal = state.consoleMode === "global";
  const failed = [];
  let reauthErr = null;

  const capture = async (label, promise, fallback) => {
    try {
      return await promise;
    } catch (err) {
      if (isAbortError(err) || signal.aborted) {
        return fallback;
      }
      if (err instanceof ApiError && err.reauthRequired && !reauthErr) {
        reauthErr = err;
      }
      failed.push(`${label}: ${err?.message || String(err)}`);
      return fallback;
    }
  };

  const userParams = new URLSearchParams();
  userParams.set("limit", String(state.usersPageSize));
  userParams.set("offset", String(state.usersOffset));
  if (state.usersSearch.trim()) {
    userParams.set("search", state.usersSearch.trim());
  }

  const [
    tenants,
    serverSettings,
    clients,
    resources,
    usersMeta,
    sessions,
    groups,
    keys,
    idps,
    authFlows,
    tenantInfo,
    scopesResp,
    contracts,
    globalContracts,
  ] = await Promise.all([
    isGlobal ? capture("Tenants", api("/tenants", { signal, suppressReauthToast: true }), []) : Promise.resolve([]),
    isGlobal ? capture("Server settings", api("/settings", { signal, suppressReauthToast: true }), null) : Promise.resolve(null),
    capture("Clients", api("/clients", { signal, suppressReauthToast: true }), []),
    capture("Resources", api("/resources", { signal, suppressReauthToast: true }), []),
    capture("Users", apiWithMeta(`/users?${userParams.toString()}`, { signal, suppressReauthToast: true }), { data: [], totalCount: null }),
    capture("Sessions", api("/sessions", { signal, suppressReauthToast: true }), []),
    capture("Groups", api("/groups", { signal, suppressReauthToast: true }), []),
    capture("Signing keys", api("/keys", { signal, suppressReauthToast: true }), []),
    capture("Identity providers", api("/idps", { signal, suppressReauthToast: true }), []),
    capture("Auth flows", api("/auth-flows", { signal, suppressReauthToast: true }), []),
    capture("Tenant settings", api("/tenant/settings", { signal, suppressReauthToast: true }), null),
    isGlobal
      ? capture("Global scopes", api("/scopes/global", { signal, suppressReauthToast: true }), [])
      : capture("Scopes", api("/scopes", { signal, suppressReauthToast: true }), { global: [] }),
    capture("Token contracts", api("/contracts", { signal, suppressReauthToast: true }), []),
    capture("Global contracts", api("/global-contracts", { signal, suppressReauthToast: true }), []),
  ]);

  if (seq !== state.refreshSeq || signal.aborted) {
    return;
  }

  state.tenants = tenants || [];
  state.serverSettings = serverSettings;
  renderTenantSwitcher();
  renderServerSettings();
  state.clients = clients || [];
  state.resources = resources || [];
  const usersArr = Array.isArray(usersMeta?.data) ? usersMeta.data : [];
  state.users = usersArr;
  state.usersTotal = usersMeta?.totalCount !== null && usersMeta?.totalCount !== undefined
    ? usersMeta.totalCount
    : state.usersOffset + usersArr.length;
  state.sessions = sessions || [];
  state.groups = groups || [];
  state.keys = keys || [];
  state.idps = idps || [];
  state.authFlows = authFlows || [];
  state.contracts = contracts || [];
  state.globalContracts = globalContracts || [];
  if (tenantInfo?.settings) {
    state.settings = tenantInfo.settings;
  }
  state.globalScopes = isGlobal
    ? (Array.isArray(scopesResp) ? scopesResp : [])
    : (Array.isArray(scopesResp?.global) ? scopesResp.global : []);
  if (state.settings) {
    resetHooksFromSettings();
  }

  renderDashboard();
  renderTenants();
  renderClients();
  if (state.activeView === "organizations") {
    loadOrganizations();
  }
  if (state.activeView === "rbac") {
    loadRbac();
  }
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
  updateHookStageDots();

  if (reauthErr) {
    showError(reauthErr);
  } else if (failed.length) {
    showErrorBanner({
      title: "Some Data Failed to Load",
      message: failed.join(" · "),
      reauthRequired: false,
      showRetry: true,
    });
  } else {
    dismissErrorBanner();
  }
}

registerRefreshAll(refreshAll);

registerModalCloseHook("clientModal", () => {
  clearGeneratedClientKey();
});
registerModalCloseGuard("clientSecretRotationModal", () => {
  if (isRotatedSecretCloseBlocked()) {
    toast("Confirm that you have copied the new client secret before closing.", true);
    document.getElementById("csrSecretCopiedCheck")?.focus?.();
    return false;
  }
  return true;
});
registerModalCloseHook("clientSecretRotationModal", () => {
  clearRotatedClientSecret();
  hideRotateClientSecretConfirm();
  state.editingClientSecretRotationId = null;
  state.activeClientSecretRotationStatus = null;
});
registerModalCloseHook("idpDryRunModal", () => {
  stopIdpDryRunPolling();
});

let delegatedHandlersRegistered = false;

function handleDelegatedClick(event) {
  const target = event.target?.closest?.("[data-action]");
  if (!target) return;
  const action = target.dataset.action;
  switch (action) {
    case "start-bff-login": {
      const loginBtn = document.getElementById("loginGateBtn");
      if (loginBtn) {
        loginBtn.disabled = true;
        loginBtn.setAttribute("aria-busy", "true");
        loginBtn.textContent = "Redirecting…";
      }
      startBffLogin();
      break;
    }
    case "reauthenticate-bff":
      reauthenticateBff();
      break;
    case "bff-logout":
      bffLogout();
      break;
    case "retry-refresh-all":
      retryRefreshAll();
      break;
    case "dismiss-error-banner":
      dismissErrorBanner();
      break;
    case "toggle-mobile-nav":
      toggleMobileNavigation();
      break;
    case "close-mobile-nav":
      closeMobileNavigation();
      break;
    case "switch-view":
      switchView(target.dataset.view);
      if (target.dataset.view === "user-stores") {
        loadUserStores();
      } else if (target.dataset.view === "webhooks") {
        loadWebhooks();
      } else if (target.dataset.view === "organizations") {
        loadOrganizations();
      } else if (target.dataset.view === "rbac") {
        loadRbac();
      }
      break;
    case "select-rbac-tab":
      selectRbacTab(target.dataset.rbacTab);
      break;
    case "open-role-modal":
      openRoleModal();
      break;
    case "edit-role":
      editRoleById(target.dataset.id);
      break;
    case "submit-role":
      submitRoleForm();
      break;
    case "delete-role":
      deleteRoleById(target.dataset.id, target.dataset.name);
      break;
    case "open-perm-modal":
      openPermissionModal();
      break;
    case "submit-permission":
      submitPermissionForm();
      break;
    case "delete-permission":
      deletePermissionById(target.dataset.id, target.dataset.name);
      break;
    case "open-role-perms-modal":
      openRolePermsModal(target.dataset.id);
      break;
    case "submit-role-perms":
      submitRolePermsForm();
      break;
    case "run-rbac-sim":
      runEffectiveAccessSim();
      break;
    case "open-user-roles-modal":
      if (state.selectedDetailUserId) {
        openAssignRolesModal("user", state.selectedDetailUserId, state.currentDetailUser?.email || state.selectedDetailUserId);
      }
      break;
    case "open-group-roles-modal":
      if (state.selectedDetailGroupId) {
        openAssignRolesModal("group", state.selectedDetailGroupId, state.currentGroupMembers?.group?.name || state.selectedDetailGroupId);
      }
      break;
    case "open-client-roles":
      openAssignRolesModal("client", target.dataset.id, target.dataset.id);
      break;
    case "submit-assign-roles":
      submitAssignRolesForm();
      break;
    case "open-org-modal":
      openOrgModal();
      break;
    case "edit-org":
      editOrgById(target.dataset.id);
      break;
    case "edit-current-org":
      if (state.currentOrgDetail) openOrgModal(state.currentOrgDetail);
      break;
    case "submit-org":
      submitOrgForm();
      break;
    case "delete-org":
      deleteOrgById(target.dataset.id, target.dataset.slug);
      break;
    case "open-org-detail":
      openOrgDetail(target.dataset.id);
      break;
    case "add-org-member":
      addOrgMember();
      break;
    case "remove-org-member":
      removeOrgMember(target.dataset.userId);
      break;
    case "bind-org-idp":
      bindOrgIdp();
      break;
    case "unbind-org-idp":
      unbindOrgIdp(target.dataset.idpId);
      break;
    case "create-org-invitation":
      createOrgInvitation();
      break;
    case "revoke-org-invitation":
      revokeOrgInvitation(target.dataset.invitationId);
      break;
    case "copy-org-invite-url":
      copyOrgInviteUrl();
      break;
    case "dismiss-org-invite-banner":
      dismissOrgInviteBanner();
      break;
    case "open-webhook-modal":
      openWebhookModal();
      break;
    case "edit-webhook":
      editWebhookById(target.dataset.id);
      break;
    case "submit-webhook":
      submitWebhookForm();
      break;
    case "delete-webhook":
      deleteWebhookById(target.dataset.id);
      break;
    case "test-webhook":
      testWebhookById(target.dataset.id);
      break;
    case "open-webhook-deliveries":
      openWebhookDeliveries(target.dataset.id);
      break;
    case "filter-webhook-deliveries":
      loadWebhookDeliveries(state.deliveriesWebhookId, 0);
      break;
    case "prev-webhook-deliveries":
      paginateWebhookDeliveries(-1);
      break;
    case "next-webhook-deliveries":
      paginateWebhookDeliveries(1);
      break;
    case "redrive-webhook-delivery":
      redriveWebhookDelivery(target.dataset.webhookId, target.dataset.deliveryId);
      break;
    case "copy-webhook-secret":
      copyWebhookSecret();
      break;
    case "dismiss-webhook-secret":
      dismissWebhookSecretBanner();
      break;
    case "add-webhook-event-pattern":
      addWebhookEventPattern(target.dataset.pattern);
      break;
    case "edit-user-store":
      editUserStoreBySlug(target.dataset.slug);
      break;
    case "cancel-edit-user-store":
      cancelEditUserStore();
      break;
    case "test-user-store":
      testUserStoreBySlug(target.dataset.slug);
      break;
    case "delete-user-store":
      deleteUserStoreBySlug(target.dataset.slug);
      break;
    case "select-policy-tab": {
      const tab = target.dataset.policyTab;
      selectPolicyTab(tab);
      updateHashForView("policies", { param: tab });
      break;
    }
    case "select-client-modal-tab":
      selectClientModalTab(target.dataset.clientTab);
      break;
    case "toggle-dev-menu": {
      const menu = document.getElementById("devToolsMenu");
      const btn = document.getElementById("devToolsToggleBtn");
      if (menu) {
        const isOpen = menu.classList.toggle("open");
        btn?.setAttribute("aria-expanded", isOpen ? "true" : "false");
      }
      break;
    }
    case "copy-text": {
      const value = target.dataset.copyValue || "";
      const label = target.dataset.copyLabel || "Value";
      if (navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(value).then(
          () => toast(`${label} copied to clipboard.`),
          () => toast(`Unable to copy ${label}.`, true),
        );
      } else {
        toast(`${label}: ${value}`);
      }
      break;
    }
    case "switch-to-tenant":
      if (target.dataset.slug) switchActiveTenant(target.dataset.slug);
      break;
    case "clear-user-selection":
      clearUserSelection();
      break;
    case "discard-policy-section":
      if (target.dataset.section === "hooks") {
        resetHooksFromSettings();
        selectHookStage(state.activeHookStage, false);
        updateHookStageDots();
        setDirtyBarState("hooksDirtyBar", false);
      } else {
        renderPolicy();
      }
      toast("Discarded unsaved changes.");
      break;
    case "close-modal":
      closeModal(target.dataset.modal);
      break;
    case "confirm-action-submit":
      runConfirmedAction();
      break;
    case "save-server-settings":
      saveServerSettings();
      break;
    case "clear-server-base-url":
      clearServerBaseUrl();
      break;
    case "open-config-import-modal":
      openConfigImportModal();
      break;
    case "submit-config-import":
      submitConfigImport();
      break;
    case "open-tenant-modal":
      openTenantModal();
      break;
    case "submit-tenant":
      submitTenant();
      break;
    case "edit-tenant":
      editTenant(target.dataset.slug);
      break;
    case "export-config":
      exportConfig(target.dataset.format, target.dataset.slug);
      break;
    case "open-client-modal":
      openClientModal();
      break;
    case "submit-client":
      submitClient(target);
      break;
    case "edit-client":
      editClient(target.dataset.clientId);
      break;
    case "open-client-assignments":
      openClientAssignmentsModal(target.dataset.clientId);
      break;
    case "clear-client-assignments":
      clearClientAssignments();
      break;
    case "submit-client-assignments":
      submitClientAssignments(target);
      break;
    case "remove-client-assigned-user":
      removeClientAssignedUser(target.dataset.userId);
      break;
    case "open-client-secret-rotation":
      openClientSecretRotationModal(target.dataset.clientId);
      break;
    case "save-client-secret-rotation":
      saveClientSecretRotation();
      break;
    case "delete-client-secret-webhook":
      deleteClientSecretWebhook();
      break;
    case "show-rotate-client-secret-confirm":
      showRotateClientSecretConfirm();
      break;
    case "hide-rotate-client-secret-confirm":
      hideRotateClientSecretConfirm();
      break;
    case "confirm-rotate-client-secret":
      confirmRotateClientSecret();
      break;
    case "copy-rotated-client-secret":
      copyRotatedClientSecret();
      break;
    case "add-client-resource-rule-row":
      addClientResourceRuleRow();
      break;
    case "remove-client-resource-rule-row":
      target.parentElement?.remove();
      break;
    case "generate-client-keypair":
      generateClientKeypair();
      break;
    case "download-generated-private-key":
      downloadGeneratedPrivateKey(target.dataset.format);
      break;
    case "copy-generated-private-key":
      copyGeneratedPrivateKey();
      break;
    case "import-client-key":
      importClientKey();
      break;
    case "remove-client-jwk":
      removeClientJwk(Number(target.dataset.index));
      break;
    case "open-user-modal":
      openUserModal();
      break;
    case "submit-user":
      submitUser(target);
      break;
    case "open-batch-user-tags-modal":
      openBatchUserTagsModal();
      break;
    case "apply-batch-user-tags":
      applyBatchUserTags(target);
      break;
    case "open-user-detail":
      openUserDetail(target.dataset.userId);
      break;
    case "open-current-user-edit":
      openCurrentUserEdit();
      break;
    case "open-current-user-tags":
      openCurrentUserTags();
      break;
    case "open-current-user-groups":
      openCurrentUserGroups();
      break;
    case "edit-user":
      openUserModal(target.dataset.userId);
      break;
    case "unlock-user":
      unlockUser(target.dataset.userId, target);
      break;
    case "open-user-groups":
      openUserGroupsModal(target.dataset.userId);
      break;
    case "submit-user-groups":
      submitUserGroups(target);
      break;
    case "open-user-tags":
      openUserTagsModal(target.dataset.userId);
      break;
    case "submit-user-tags":
      submitUserTags(target);
      break;
    case "add-current-user-to-selected-group":
      addCurrentUserToSelectedGroup();
      break;
    case "remove-current-user-from-group":
      removeCurrentUserFromGroup(target.dataset.groupId);
      break;
    case "users-prev-page":
      usersPrevPage();
      break;
    case "users-next-page":
      usersNextPage();
      break;
    case "open-group-modal":
      openGroupModal();
      break;
    case "edit-group":
      openGroupModal(target.dataset.groupId);
      break;
    case "submit-group":
      submitGroup(target);
      break;
    case "open-group-detail":
      openGroupDetail(target.dataset.groupId);
      break;
    case "add-selected-users-to-current-group":
      addSelectedUsersToCurrentGroup(target);
      break;
    case "remove-user-from-current-group":
      removeUserFromCurrentGroup(target.dataset.userId);
      break;
    case "load-sessions":
      loadSessions();
      break;
    case "extend-session":
      extendSession(target.dataset.sessionId);
      break;
    case "revoke-session":
      revokeSession(target.dataset.sessionId);
      break;
    case "generate-active-key":
      generateActiveKey(target);
      break;
    case "rotate-active-key":
      rotateActiveKey();
      break;
    case "confirm-key-rotation":
      confirmKeyRotation();
      break;
    case "deactivate-key":
      deactivateKey(target.dataset.keyId);
      break;
    case "open-idp-modal":
      openIdpModal();
      break;
    case "submit-idp":
      submitIdp();
      break;
    case "save-and-dry-run-idp":
      saveAndDryRunIdp();
      break;
    case "discover-oidc-metadata":
      discoverOidcMetadata();
      break;
    case "add-idp-claim-mapping-row":
      addIdpClaimMappingRow();
      break;
    case "remove-idp-claim-mapping":
      removeIdpClaimMappingRow(target);
      break;
    case "open-idp-dry-run":
      openIdpDryRun(target.dataset.slug);
      break;
    case "edit-idp":
      editIdp(target.dataset.slug);
      break;
    case "reopen-idp-dry-run-popup":
      reopenIdpDryRunPopup(event);
      break;
    case "rerun-active-idp-dry-run":
      rerunActiveIdpDryRun();
      break;
    case "copy-idp-dry-run-callback-url":
      copyIdpDryRunCallbackUrl();
      break;
    case "edit-idp-from-dry-run":
      editIdpFromDryRun();
      break;
    case "copy-active-dry-run-saml-xml":
      copyActiveDryRunSamlXml();
      break;
    case "save-dcr-policy":
      saveDcrPolicy(target);
      break;
    case "save-cimd-policy":
      saveCimdPolicy(target);
      break;
    case "save-registration-policy":
      saveRegistrationPolicy(target);
      break;
    case "save-resource-policy":
      saveResourcePolicy(target);
      break;
    case "save-branding-policy":
      saveBrandingPolicy(target);
      break;
    case "open-token-policy-review":
      openTokenPolicyReview();
      break;
    case "confirm-tenant-policy-review":
      confirmTenantPolicyReview();
      break;
    case "reset-brand-color":
      resetBrandColor(target.dataset.suffix);
      break;
    case "clear-all-brand-colors":
      clearAllBrandColors();
      break;
    case "reset-branding-to-defaults":
      resetBrandingToDefaults();
      break;
    case "set-branding-preview-sim-mode":
      setBrandingPreviewSimMode(target.dataset.mode);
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
    case "add-global-scope":
      addGlobalScope(target);
      break;
    case "remove-global-scope":
      removeGlobalScope(target.dataset.scopeName);
      break;
    case "add-custom-scope":
      addCustomScope(target);
      break;
    case "remove-scope":
      removeScope(target.dataset.scopeName);
      break;
    case "open-api-modal":
      openApiModal(target.dataset.apiName || null);
      break;
    case "submit-external-api":
      submitExternalApi(target);
      break;
    case "delete-external-api":
      deleteExternalApi(target.dataset.apiName);
      break;
    case "select-hook-stage":
      selectHookStage(target.dataset.stage);
      break;
    case "insert-hook-template":
      insertHookTemplate();
      break;
    case "save-hooks":
      saveHooks();
      break;
    case "open-contract-modal":
      openContractModal(null, target.dataset.global === "true");
      break;
    case "submit-contract":
      submitContract();
      break;
    case "edit-contract":
      editContract(target.dataset.slug, target.dataset.global === "true");
      break;
    case "test-contract":
      openContractTestModal(target.dataset.slug, target.dataset.global === "true");
      break;
    case "run-contract-test":
      runContractTest();
      break;
    case "delete-contract":
      deleteContract(target.dataset.slug, target.dataset.global === "true");
      break;
    case "add-contract-rule-row":
      addContractRuleRow();
      break;
    case "remove-contract-rule-row":
      target.closest(".tc-rule-row")?.remove();
      break;
    case "insert-cel-snippet":
      insertCelSnippet(target.dataset.snippet);
      break;
    case "apply-discovered-attribute":
      applyDiscoveredAttribute(target.dataset.path, target.dataset.claim, target.dataset.type);
      break;
    case "open-resource-modal":
      openResourceModal();
      break;
    case "save-resource":
      saveResource();
      break;
    case "edit-resource":
      editResource(target.dataset.resourceId);
      break;
    case "delete-resource":
      deleteResource(target.dataset.resourceId);
      break;
    case "save-tenant-default-auth-flow":
      saveTenantDefaultAuthFlow(target);
      break;
    case "open-auth-flow-modal":
      openAuthFlowModal();
      break;
    case "toggle-auth-flow-raw-json":
      toggleAuthFlowRawJson();
      break;
    case "add-auth-flow-stage":
      addAuthFlowStage();
      break;
    case "submit-auth-flow":
      submitAuthFlow(target);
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
    case "switch-active-tenant":
      switchActiveTenant(target.value);
      break;
    case "load-config-import-file":
      loadConfigImportFile(event);
      break;
    case "load-client-key-file":
      loadClientKeyFile(event);
      break;
    case "update-client-auth-fields":
      updateClientAuthFields();
      break;
    case "update-client-resource-policy-visibility":
      updateClientResourcePolicyVisibility();
      break;
    case "toggle-idp-fields":
      toggleIdpFields();
      break;
    case "filter-rbac-perms":
      renderRbac();
      break;
    case "toggle-oidc-auth-fields":
      toggleOidcAuthFields();
      break;
    case "toggle-api-auth-fields":
      toggleApiAuthFields();
      break;
    case "on-branding-theme-option-change":
      onBrandingThemeOptionChange();
      break;
    case "update-branding-preview":
      updateBrandingPreview();
      break;
    case "populate-test-auth-context":
      populateTestAuthContext();
      break;
    case "sync-webhook-secret-clear":
      syncWebhookSecretClearState(target.dataset.secretId, target.dataset.clearId, target.dataset.source);
      break;
    case "filter-webhook-deliveries":
      loadWebhookDeliveries(state.deliveriesWebhookId, 0);
      break;
    case "toggle-dpop-alg":
      toggleDpopAlgCheckbox(target.dataset.alg, target.checked);
      break;
    case "toggle-selected-user":
      toggleSelectedUser(target.dataset.userId, target.checked);
      break;
    case "toggle-select-all-users":
      toggleSelectAllUsers(target.checked);
      break;
    case "toggle-csr-close-guard":
      toggleCsrCloseGuard();
      break;
    case "toggle-client-assigned-user":
      toggleClientAssignedUser(target.dataset.userId, target.checked);
      break;
    case "update-stage-requirement":
      updateStageRequirement(Number(target.dataset.stageIdx), target.value);
      break;
    case "update-stage-condition-type":
      updateStageConditionType(Number(target.dataset.stageIdx), target.value);
      break;
    case "update-step-condition-type":
      updateStepConditionType(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx), target.value);
      break;
    case "update-step-mfa-enforcement":
      updateStepMfaEnforcement(Number(target.dataset.stageIdx), Number(target.dataset.stepIdx), target.value);
      break;
    case "toggle-step-mfa-method":
      toggleStepAllowedMfaMethod(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        target.dataset.method,
        target.checked,
      );
      break;
    case "update-step-hrd-enabled":
      updateStepHrdEnabled(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        target.checked,
      );
      break;
    case "update-script-api-name":
      updateScriptField(
        Number(target.dataset.stageIdx),
        Number(target.dataset.stepIdx),
        "rest_api_name",
        target.value,
      );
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
    case "render-clients":
      renderClients();
      break;
    case "search-orgs":
      loadOrganizations();
      break;
    case "render-users":
      onUserSearchInput(target.value);
      break;
    case "render-sessions":
      renderSessions();
      break;
    case "render-group-detail-available-users":
      onGroupDetailSearchInput(target.value);
      break;
    case "search-client-assignment-users":
      onClientAssignmentsSearchInput(target.value);
      break;
    case "render-client-jwks-list":
      renderClientJwksList();
      break;
    case "sync-color-from-picker":
      syncColorFromPicker(target.dataset.suffix);
      break;
    case "sync-color-from-hex":
      syncColorFromHex(target.dataset.suffix);
      break;
    case "update-branding-preview":
      updateBrandingPreview();
      break;
    case "sync-dpop-alg-checkboxes":
      syncDpopAlgCheckboxesFromInput();
      break;
    case "populate-test-auth-context":
      populateTestAuthContext();
      break;
    case "clear-duration-input-error":
      clearDurationInputError(target);
      break;
    case "clear-tenant-attributes-error":
      clearTenantAttributesError(target.dataset.fieldId, target.dataset.errorId);
      break;
    case "sync-webhook-secret-clear":
      syncWebhookSecretClearState(target.dataset.secretId, target.dataset.clearId, target.dataset.source);
      break;
    case "update-stage-condition-field":
      updateStageConditionField(Number(target.dataset.stageIdx), target.dataset.field, target.value);
      break;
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

function handleDelegatedFocusOut(event) {
  const target = event.target?.closest?.("[data-action]");
  if (!target) return;
  if (target.dataset.action === "normalize-duration-input" || target.dataset.durationUnit) {
    normalizeDurationInput(target);
  }
}

function handleDelegatedSubmit(event) {
  const target = event.target?.closest?.("form[data-action]");
  if (!target) return;
  event.preventDefault();
}

function setupDelegatedEventHandlers() {
  if (delegatedHandlersRegistered) return;
  delegatedHandlersRegistered = true;
  document.addEventListener("click", (event) => {
    const devMenu = document.getElementById("devToolsMenu");
    if (devMenu?.classList?.contains("open")) {
      const inside = event.target?.closest?.(".dropdown");
      if (!inside) {
        devMenu.classList.remove("open");
        document.getElementById("devToolsToggleBtn")?.setAttribute("aria-expanded", "false");
      }
    }
    handleDelegatedClick(event);
  });
  document.addEventListener("change", (event) => {
    const el = event.target;
    if (el?.id === "polDcrEnabled" || el?.id === "polCimdEnabled" || el?.id === "polRegEnabled" || el?.id === "polRegCaptchaEnabled" || el?.id === "polRegCaptchaProvider") {
      syncPolicyConditionalDisclosure();
    }
    if (el?.closest?.("#polDcrAuthMethodsGrid, #polDcrGrantsGrid")) {
      syncDcrHiddenFromCheckboxGrids();
    }
    markDirtyBarForElement(el);
    handleDelegatedChange(event);
  });
  document.addEventListener("input", (event) => {
    const el = event.target;
    if (el?.id === "serverBaseUrlInput") {
      clearFieldError("serverBaseUrlInput", "serverBaseUrlError");
      updateServerBaseUrlPreview();
    }
    markDirtyBarForElement(el);
    handleDelegatedInput(event);
  });
  document.addEventListener("focusout", handleDelegatedFocusOut);
  document.addEventListener("submit", handleDelegatedSubmit);
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("hashchange", () => {
      applyHashRoute({ fallbackToDashboard: true });
    });
    window.addEventListener("popstate", () => {
      applyHashRoute({ fallbackToDashboard: true });
    });
  }
}

function updateHookStageDots() {
  const stages = ["pre_auth", "post_auth", "pre_token_issue"];
  for (const stage of stages) {
    const dot = document.getElementById(`dot-${stage}`);
    if (!dot) continue;
    const rawHook = state.hooks?.[stage];
    const script = typeof rawHook === "string" ? rawHook : "";
    const hasScript = Boolean(script.trim());
    const rawRest = state.hooks?.[`${stage}_rest`]?.url ?? "";
    const hasRest = Boolean(String(rawRest).trim());
    dot.classList?.toggle("status-dot-active", hasScript || hasRest);
  }
}

function markDirtyBarForElement(el) {
  if (!el || typeof el.closest !== "function") return;
  if (el.closest("#view-dcr")) setDirtyBarState("dcrDirtyBar", true);
  else if (el.closest("#view-cimd")) setDirtyBarState("cimdDirtyBar", true);
  else if (el.closest("#view-registration")) setDirtyBarState("registrationDirtyBar", true);
  else if (el.closest("#view-policies")) setDirtyBarState("policiesDirtyBar", true);
  else if (el.closest("#view-branding")) setDirtyBarState("brandingDirtyBar", true);
  else if (el.closest("#view-hooks")) {
    setDirtyBarState("hooksDirtyBar", true);
    if (el.id === "hookEditor") state.hooks[state.activeHookStage] = el.value;
    if (el.id === "restHookUrl") {
      const restKey = `${state.activeHookStage}_rest`;
      const trimmed = el.value.trim();
      if (trimmed) {
        state.hooks[restKey] = { ...(state.hooks[restKey] || {}), url: trimmed };
      } else if (state.hooks[restKey]) {
        state.hooks[restKey] = null;
      }
    }
    updateHookStageDots();
  }
}

function applyHashRoute({ fallbackToDashboard = false } = {}) {
  const route = parseHashRoute();
  if (!route) {
    if (fallbackToDashboard) {
      switchView("dashboard", { updateHash: false });
    }
    return;
  }
  if (!isViewAllowedInMode(route.view, state.consoleMode)) {
    switchView("dashboard", { updateHash: true, replaceHash: true });
    return;
  }
  if (route.view === "user-detail" && route.param) {
    openUserDetail(route.param);
  } else if (route.view === "group-detail" && route.param) {
    openGroupDetail(route.param);
  } else if (route.view === "organization-detail" && route.param) {
    openOrgDetail(route.param);
  } else if (route.view === "policies") {
    switchView("policies", { updateHash: false, param: route.param });
    if (route.param) selectPolicyTab(route.param);
  } else {
    switchView(route.view, { updateHash: false });
    if (route.view === "webhooks") loadWebhooks();
    if (route.view === "organizations") loadOrganizations();
    if (route.view === "rbac") loadRbac();
  }
}

function showLoginErrorFromQuery() {
  const loginErrorEl = document.getElementById("loginError");
  if (!loginErrorEl) return;
  const params = new URLSearchParams(window.location.search || "");
  const authError = params.get("auth_error");
  if (authError) {
    loginErrorEl.textContent = authError;
    loginErrorEl.classList?.remove("hidden");
    loginErrorEl.style.display = "block";
  }
}

function showLoginGate() {
  const gate = document.getElementById("loginGate");
  const shell = document.getElementById("appShell");
  const modeBadge = document.getElementById("loginGateModeBadge");
  if (modeBadge) {
    const isTenant = state.consoleMode === "tenant";
    modeBadge.textContent = isTenant ? "Tenant Console" : "Global Admin";
    modeBadge.className = `badge ${isTenant ? "badge-amber" : "badge-blue"}`;
  }
  if (shell) shell.style.display = "none";
  if (gate) gate.style.display = "block";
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
      loginErrorEl.classList?.remove("hidden");
      loginErrorEl.style.display = "block";
    }
    showLoginGate();
    return;
  }
  if (!res.ok) {
    if (res.status !== 401 && loginErrorEl) {
      const err = await parseApiError(res);
      loginErrorEl.textContent = err.message;
      loginErrorEl.classList?.remove("hidden");
      loginErrorEl.style.display = "block";
    }
    showLoginGate();
    return;
  }
  const info = await res.json();
  if (!info.authenticated) {
    showLoginGate();
    return;
  }
  if (state.consoleMode === "tenant" && (info.mode !== "tenant" || info.tenant !== state.routeTenant)) {
    if (loginErrorEl) {
      loginErrorEl.textContent = `Signed in as ${info.mode || "global"} (${info.tenant}); please sign in to tenant "${state.routeTenant}".`;
      loginErrorEl.classList?.remove("hidden");
      loginErrorEl.style.display = "block";
    }
    showLoginGate();
    return;
  }
  state.consoleMode = info.mode || state.consoleMode;
  state.scopes = info.scopes || [];
  state.tenant = info.tenant || state.tenant;
  document.querySelectorAll('[data-global-only="true"]').forEach((el) => {
    el.style.display = state.consoleMode === "global" ? "" : "none";
  });
  document.getElementById("activeTenantBadge").textContent = state.tenant;
  const modePill = document.getElementById("consoleModePill");
  if (modePill) {
    modePill.textContent = state.consoleMode === "tenant" ? "Tenant" : "Global";
    modePill.className = `badge ${state.consoleMode === "tenant" ? "badge-amber" : "badge-slate"}`;
  }
  const identityPill = document.getElementById("adminIdentityPill");
  if (identityPill && (info.email || info.sub)) {
    identityPill.textContent = info.email || info.sub;
    identityPill.classList?.remove("hidden");
  }
  document.getElementById("discoveryLink").href = `/t/${encodeURIComponent(state.tenant || "")}/.well-known/openid-configuration`;
  document.getElementById("loginGate").style.display = "none";
  document.getElementById("appShell").style.display = "flex";
  if (state.clients.length === 0) {
    renderTableSkeleton("tenantsTable", 7, 3);
    renderTableSkeleton("clientsTable", 6, 3);
    renderTableSkeleton("usersTable", 9, 3);
    renderTableSkeleton("groupsTable", 5, 3);
    renderTableSkeleton("keysTable", 7, 3);
  }
  applyHashRoute();
  try {
    await refreshAll();
    updateHookStageDots();
  } catch (err) {
    showError(err, { showRetry: !(err instanceof ApiError && err.reauthRequired) });
  }
}

init();
