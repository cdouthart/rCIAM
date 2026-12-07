const ALL_GRANTS = [
  "authorization_code",
  "client_credentials",
  "refresh_token",
  "urn:ietf:params:oauth:grant-type:device_code",
  "urn:ietf:params:oauth:grant-type:token-exchange",
  "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "urn:ietf:params:oauth:grant-type:saml2-bearer",
];

const state = {
  tenant: "dev",
  tenants: [],
  clients: [],
  resources: [],
  users: [],
  groups: [],
  editingUserGroupsId: null,
  keys: [],
  idps: [],
  contracts: [],
  globalContracts: [],
  editingContractGlobal: false,
  editingContractSlug: null,
  focusedContractSourceInput: null,
  testingContractSlug: null,
  testingContractGlobal: false,
  settings: null,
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
};

function startBffLogin() {
  const slug = document.getElementById("loginTenant").value.trim() || "dev";
  window.location.href = `/bff/login?tenant=${encodeURIComponent(slug)}`;
}

async function bffLogout() {
  await fetch("/bff/logout", { method: "POST", credentials: "same-origin" });
  window.location.reload();
}

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 3200);
}

async function api(path, options = {}) {
  const res = await fetch(`/bff/api${path}`, {
    ...options,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(txt || `HTTP ${res.status}`);
  }
  return res.status === 204 || res.status === 201 ? null : res.json();
}

function switchView(name) {
  document.querySelectorAll(".view").forEach((v) => (v.style.display = "none"));
  document.getElementById(`view-${name}`).style.display = "block";
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === name);
  });
}

function openModal(id) { document.getElementById(id).classList.add("open"); }
function closeModal(id) {
  document.getElementById(id).classList.remove("open");
  if (id === "clientModal") {
    clearGeneratedClientKey();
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
  document.getElementById("tEnabled").checked = existing ? existing.enabled : true;
  openModal("tenantModal");
}

function editTenant(slug) {
  const found = state.tenants.find((t) => t.slug === slug);
  if (found) openTenantModal(found);
}
function openUserModal() { openModal("userModal"); }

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
  document.getElementById("iOidcScopes").value = oidc?.scopes || "openid profile email";

  const saml = existing?.saml;
  document.getElementById("iSamlEntity").value = saml?.entity_id || "";
  document.getElementById("iSamlSso").value = saml?.sso_url || "";
  document.getElementById("iSamlCert").value = saml?.idp_certificate_pem || "";

  toggleIdpFields();
  toggleOidcAuthFields();
  openModal("idpModal");
}

function editIdp(slug) {
  const found = state.idps.find((i) => i.slug === slug);
  if (found) openIdpModal(found);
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
    return `<label class="checkbox-item"><input type="checkbox" value="${g}" ${checked}/> <span>${g.replace("urn:ietf:params:oauth:grant-type:", "")}</span></label>`;
  }).join("");
}

function getCheckedGrants(containerId) {
  return Array.from(document.querySelectorAll(`#${containerId} input:checked`)).map((i) => i.value);
}

async function refreshAll() {
  const [tenants, clients, resources, users, groups, keys, idps, tenantInfo, globalScopes, contracts, globalContracts] = await Promise.all([
    api("/tenants"),
    api("/clients"),
    api("/resources").catch(() => []),
    api("/users"),
    api("/groups"),
    api("/keys"),
    api("/idps"),
    api("/tenant/settings"),
    api("/scopes/global"),
    api("/contracts").catch(() => []),
    api("/global-contracts").catch(() => []),
  ]);
  state.tenants = tenants;
  state.clients = clients;
  state.resources = resources || [];
  state.users = users;
  state.groups = groups;
  state.keys = keys;
  state.idps = idps;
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
  renderGroups();
  renderKeys();
  renderIdps();
  renderPolicy();
  renderContracts();
  renderExternalApis();
  selectHookStage(state.activeHookStage, false);
}

function renderDashboard() {
  document.getElementById("kpiTenants").textContent = state.tenants.length;
  document.getElementById("kpiClients").textContent = state.clients.length;
  document.getElementById("kpiUsers").textContent = state.users.length;
  document.getElementById("kpiKeys").textContent = state.keys.length;
  document.getElementById("kpiIdps").textContent = state.idps.length;
  const t = state.tenant;
  document.getElementById("quickEndpoints").innerHTML = `
    <div><strong>Issuer:</strong> <code>/t/${t}</code></div>
    <div><strong>Discovery:</strong> <code>/t/${t}/.well-known/openid-configuration</code></div>
    <div><strong>JWKS:</strong> <code>/t/${t}/.well-known/jwks.json</code></div>
    <div><strong>Token:</strong> <code>/t/${t}/oauth/token</code></div>
    <div><strong>Authorize:</strong> <code>/t/${t}/oauth/authorize</code></div>
  `;
}

function renderTenants() {
  document.getElementById("tenantsTable").innerHTML = state.tenants.map((t) => {
    const s = t.settings || {};
    const caps = [];
    if (s.dpop?.enabled) caps.push('<span class="badge badge-blue">DPoP</span>');
    if (s.dcr?.enabled) caps.push('<span class="badge badge-green">DCR</span>');
    if (s.cimd?.enabled) caps.push('<span class="badge badge-amber">CIMD</span>');
    if ((s.allowed_grants || []).includes("urn:ietf:params:oauth:grant-type:token-exchange")) {
      caps.push('<span class="badge badge-slate">OBO</span>');
    }
    return `
    <tr>
      <td><code>${t.slug}</code></td>
      <td>${t.display_name}</td>
      <td><code>${t.issuer}</code></td>
      <td>${caps.join(" ") || "-"}</td>
      <td><code>${Object.keys(s.attributes || {}).length ? JSON.stringify(s.attributes) : "-"}</code></td>
      <td><span class="badge ${t.enabled ? "badge-green" : "badge-slate"}">${t.enabled ? "Enabled" : "Disabled"}</span></td>
      <td>${s.access_token_ttl_secs ?? 900}s</td>
      <td style="white-space:nowrap;">
        <button class="btn btn-secondary btn-sm" onclick="editTenant('${t.slug}')">Edit</button>
        <button class="btn btn-secondary btn-sm" onclick="exportConfig('yaml', '${t.slug}')">YAML</button>
        <button class="btn btn-secondary btn-sm" onclick="exportConfig('json', '${t.slug}')">JSON</button>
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
    const authDetail = c.auth_method === "private_key_jwt"
      ? `<div><code>${c.auth_method}</code></div><div style="font-size:0.75rem;color:var(--muted);">${keyCount ? `${keyCount} JWK(s)` : ""}${keyCount && c.jwks_uri ? " · " : ""}${c.jwks_uri ? "jwks_uri" : ""}</div>`
      : `<code>${c.auth_method}</code>`;
    const resPol = c.resource_policy || { mode: "inherit_tenant_default", rules: [] };
    const modeLabel = (resPol.mode || "inherit_tenant_default").replace(/_/g, " ");
    const rulesHtml = (resPol.rules || []).length
      ? resPol.rules.map((r) => `<div><code>${r.resource_identifier}</code></div>`).join("")
      : "";
    const resources = `<div><span class="badge badge-slate">${modeLabel}</span></div>${rulesHtml}`;
    const flags = [
      `<span class="badge ${c.enabled ? "badge-green" : "badge-slate"}">${c.enabled ? "Enabled" : "Disabled"}</span>`,
    ];
    if (c.dpop_bound_access_tokens) flags.push('<span class="badge badge-blue">DPoP</span>');
    if (c.consent_required === false) flags.push('<span class="badge badge-amber">No Consent</span>');
    if (c.obo_policy && ((c.obo_policy.allowed_subject_clients || []).length || (c.obo_policy.allowed_audiences || []).length)) {
      flags.push('<span class="badge badge-slate">OBO</span>');
    }
    return `
    <tr>
      <td><code>${c.id}</code></td>
      <td>${c.name}</td>
      <td><span class="badge ${c.kind === "confidential" ? "badge-amber" : "badge-blue"}">${c.kind}</span></td>
      <td>${authDetail}</td>
      <td>${c.allowed_grants.map((g) => `<code>${g.replace("urn:ietf:params:oauth:grant-type:", "")}</code>`).join(" ")}</td>
      <td><code>${c.allowed_scopes || "-"}</code></td>
      <td>${resources}</td>
      <td>${c.redirect_uris.map((u) => `<div><code>${u}</code></div>`).join("") || "-"}</td>
      <td>${flags.join(" ")}</td>
      <td><button class="btn btn-secondary btn-sm" onclick="editClient('${c.id}')">Edit</button></td>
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
    .map(([k, vals]) => `<span class="badge badge-blue" style="margin-right:0.25rem;">${k}=${(vals || []).join(",")}</span>`)
    .join("");
}

function renderUsers() {
  const q = (document.getElementById("userSearch").value || "").toLowerCase();
  const rows = state.users.filter((u) => u.email.toLowerCase().includes(q) || (u.display_name || "").toLowerCase().includes(q));
  document.getElementById("usersTable").innerHTML = rows.map((u) => `
    <tr>
      <td>${u.email}</td>
      <td>${u.display_name || "-"}</td>
      <td>${(u.groups || []).map((g) => `<span class="badge badge-slate" style="margin-right:0.25rem;">${g}</span>`).join("") || "-"}</td>
      <td>${renderTagBadges(u.tags)}</td>
      <td><span class="badge ${u.email_verified ? "badge-green" : "badge-amber"}">${u.email_verified ? "Verified" : "Pending"}</span></td>
      <td><span class="badge ${u.enabled ? "badge-green" : "badge-slate"}">${u.enabled ? "Active" : "Disabled"}</span></td>
      <td><code>${u.id}</code></td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="openUserGroupsModal('${u.id}')">Groups</button>
        <button class="btn btn-secondary btn-sm" onclick="openUserTagsModal('${u.id}')">Tags</button>
      </td>
    </tr>
  `).join("");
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
  document.getElementById("groupsTable").innerHTML = state.groups.map((g) => `
    <tr>
      <td><strong>${g.name}</strong></td>
      <td>${g.description || "-"}</td>
      <td><code>${g.id}</code></td>
    </tr>
  `).join("");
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
        <input type="checkbox" value="${g.id}" ${selected.has(g.id) ? "checked" : ""} /> ${g.name}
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

function renderKeys() {
  document.getElementById("keysTable").innerHTML = state.keys.map((k) => `
    <tr>
      <td><code>${k.id}</code></td>
      <td><code>${k.algorithm}</code></td>
      <td><span class="badge ${k.status === "active" ? "badge-green" : "badge-amber"}">${k.status}</span></td>
      <td>${new Date(k.created_at).toLocaleString()}</td>
      <td>${k.retires_at ? new Date(k.retires_at).toLocaleString() : "-"}</td>
      <td>${k.status === "active" ? `<button class="btn btn-secondary btn-sm" onclick="deactivateKey('${k.id}')">Deactivate</button>` : "-"}</td>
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
        return `<div><code>${k.kid || "(no kid)"}</code> <span class="badge badge-slate">${alg}</span></div>`;
      }).join("")
      : `<span style="color:var(--muted);">-</span>`;
    return `
      <tr>
        <td><code>${c.id}</code></td>
        <td>${c.name}</td>
        <td>${keyBadges}</td>
        <td>${c.jwks_uri ? `<code>${c.jwks_uri}</code>` : "-"}</td>
        <td><button class="btn btn-secondary btn-sm" onclick="editClient('${c.id}')">Manage Keys</button></td>
      </tr>
    `;
  }).join("");
}

function renderIdps() {
  document.getElementById("idpsTable").innerHTML = state.idps.map((i) => `
    <tr>
      <td><code>${i.slug}</code></td>
      <td>${i.display_name}</td>
      <td><span class="badge badge-blue">${i.protocol.toUpperCase()}</span></td>
      <td>${renderTagBadges(i.tags)}</td>
      <td><span class="badge ${i.enabled ? "badge-green" : "badge-slate"}">${i.enabled ? "Enabled" : "Disabled"}</span></td>
      <td><code>/t/${state.tenant}/federation/${i.protocol === "saml2" ? "saml" : "oidc"}/${i.slug}/login</code></td>
      <td><button class="btn btn-secondary btn-sm" onclick="editIdp('${i.slug}')">Edit</button></td>
    </tr>
  `).join("");
}

function renderPolicy() {
  if (!state.settings) return;
  document.getElementById("polAccessTtl").value = state.settings.access_token_ttl_secs;
  document.getElementById("polIdTtl").value = state.settings.id_token_ttl_secs;
  document.getElementById("polRefreshTtl").value = state.settings.refresh_token_ttl_secs;
  document.getElementById("polKeyGrace").value = state.settings.key_grace_period_secs ?? 86400;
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
  document.getElementById("polTeMaxTtl").value = te.max_ttl_secs ?? 300;
  document.getElementById("polTeBlockedScopes").value =
    (te.blocked_scopes || ["rciam:admin", "rciam:admin:global", "offline_access"]).join(" ");
  document.getElementById("polTeAllowedAudiences").value = (te.allowed_audiences || []).join(", ");

  const dpop = state.settings.dpop || {};
  document.getElementById("polDpopEnabled").checked = dpop.enabled ?? true;
  document.getElementById("polDpopRequirePublic").checked = dpop.require_dpop_for_public_clients ?? false;
  document.getElementById("polDpopRequireNonce").checked = dpop.require_nonce ?? false;
  document.getElementById("polDpopMaxAge").value = dpop.proof_max_age_secs ?? 60;
  document.getElementById("polDpopAlgs").value = (dpop.allowed_algs || ["ES256", "ES384", "EdDSA", "RS256"]).join(" ");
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
  document.getElementById("polRegVerifTtl").value = reg.verification_token_ttl_secs ?? 86400;
  document.getElementById("polRegRateMax").value = reg.rate_limit_max_requests ?? 10;
  document.getElementById("polRegRateWindow").value = reg.rate_limit_window_secs ?? 300;
  const regCap = reg.captcha || {};
  document.getElementById("polRegCaptchaEnabled").checked = regCap.enabled ?? false;
  document.getElementById("polRegCaptchaProvider").value = regCap.provider || "builtin";
  document.getElementById("polRegCaptchaSiteKey").value = regCap.site_key || "";
  document.getElementById("polRegCaptchaSecretKey").value = regCap.secret_key || "";
  const regBot = reg.bot_detection || {};
  document.getElementById("polRegBotHoneypot").checked = regBot.honeypot_enabled ?? true;
  document.getElementById("polRegBotMinSecs").value = regBot.min_submit_secs ?? 2;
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

  renderScopes();
}

function renderScopes() {
  const globalScopes = state.globalScopes || [];
  const globalNames = new Set(globalScopes.map((s) => s.name));
  document.getElementById("globalScopesTable").innerHTML = globalScopes.map((s) => `
    <tr>
      <td><code>${s.name}</code></td>
      <td>${s.description || "-"}</td>
      <td><span class="badge ${s.standard ? "badge-blue" : "badge-green"}">${s.standard ? "Global Standard (OIDC)" : "Global Custom"}</span></td>
      <td>${s.standard ? "-" : `<button class="btn btn-secondary btn-sm" onclick="removeGlobalScope('${s.name}')">Remove</button>`}</td>
    </tr>
  `).join("");

  const tenantScopes = (state.settings?.supported_scopes || []).filter((s) => !globalNames.has(s.name));
  document.getElementById("scopesTable").innerHTML = tenantScopes.length
    ? tenantScopes.map((s) => `
      <tr>
        <td><code>${s.name}</code></td>
        <td>${s.description || "-"}</td>
        <td><span class="badge badge-amber">Tenant Custom</span></td>
        <td><button class="btn btn-secondary btn-sm" onclick="removeScope('${s.name}')">Remove</button></td>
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
  const restTimeoutRaw = document.getElementById("restHookTimeout").value;
  const restFailOpen = document.getElementById("restHookFailOpen").checked;
  state.hooks[`${stage}_rest`] = restUrl
    ? {
      url: restUrl,
      api_name: restApi,
      timeout_ms: restTimeoutRaw ? Number(restTimeoutRaw) : null,
      fail_open: restFailOpen,
    }
    : null;
}

function selectHookStage(stage, capturePrev = true) {
  if (capturePrev) {
    captureCurrentHookStage();
  }
  state.activeHookStage = stage;
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.stage === stage));
  document.getElementById("hookEditor").value = state.hooks[stage] || "";

  const rest = state.hooks[`${stage}_rest`] || null;
  document.getElementById("restHookUrl").value = rest?.url || "";
  document.getElementById("restHookApi").value = rest?.api_name || "";
  document.getElementById("restHookTimeout").value = rest?.timeout_ms ?? "";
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
        <td><strong>${a.name}</strong></td>
        <td><code>${a.base_url}</code></td>
        <td><span class="badge badge-slate">${a.auth?.type || "none"}</span></td>
        <td>${a.timeout_ms ?? 5000}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick="openApiModal('${a.name}')">Edit</button>
          <button class="btn btn-secondary btn-sm" onclick="deleteExternalApi('${a.name}')">Delete</button>
        </td>
      </tr>
    `).join("");
  }

  const sel = document.getElementById("restHookApi");
  const prev = sel.value;
  sel.innerHTML = `<option value="">(None / Direct URL)</option>` +
    apis.map((a) => `<option value="${a.name}">${a.name} (${a.auth?.type || "none"})</option>`).join("");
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
  document.getElementById("apiTimeoutMs").value = existing?.timeout_ms ?? 5000;

  const auth = existing?.auth || { type: "none" };
  document.getElementById("apiAuthType").value = auth.type || "none";
  document.getElementById("apiBasicUser").value = auth.username || "";
  document.getElementById("apiBasicPass").value = auth.password || "";
  document.getElementById("apiKeyHeader").value = auth.header_name || "X-API-Key";
  document.getElementById("apiKeyPrefix").value = auth.prefix || "";
  document.getElementById("apiKeyValue").value = auth.api_key || "";
  document.getElementById("apiCcClientId").value = auth.client_id || "rciam-hook-client";
  document.getElementById("apiCcAud").value = auth.audience || "";
  document.getElementById("apiCcScopes").value = (auth.scopes || []).join(" ");
  document.getElementById("apiCcTtl").value = auth.ttl_secs ?? 300;
  toggleApiAuthFields();
  openModal("apiModal");
}

async function submitExternalApi() {
  const name = document.getElementById("apiName").value.trim();
  const base_url = document.getElementById("apiBaseUrl").value.trim();
  const timeoutRaw = document.getElementById("apiTimeoutMs").value;
  if (!name || !base_url) { toast("Name and Base URL are required."); return; }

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
    const scopes = document.getElementById("apiCcScopes").value.split(/\s+/).filter(Boolean);
    auth = {
      type: "client_credentials",
      client_id: document.getElementById("apiCcClientId").value.trim() || "rciam-hook-client",
      audience: document.getElementById("apiCcAud").value.trim() || null,
      scopes,
      ttl_secs: Number(document.getElementById("apiCcTtl").value) || 300,
    };
  }

  const entry = {
    name,
    base_url,
    timeout_ms: timeoutRaw ? Number(timeoutRaw) : null,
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
  await api("/keys/rotate", { method: "POST" });
  toast("All active keys rotated with grace period.");
  await refreshAll();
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
        toast("Tenant attributes must be a JSON object.");
        return;
      }
    } catch (e) {
      toast(`Invalid Tenant Attributes JSON: ${e.message}`);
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
  const res = await fetch(`/bff/api/config/import?${params.toString()}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": contentType },
    body: payload,
  });
  if (!res.ok) {
    const txt = await res.text();
    return toast(txt || `Import failed (HTTP ${res.status})`, true);
  }
  const summary = await res.json();
  closeModal("configImportModal");
  toast(`Imported: ${summary.tenants} tenant(s), ${summary.clients} client(s), ${summary.users} user(s), ${summary.groups} group(s), ${summary.identity_providers} IdP(s).`);
  await refreshAll();
}

async function exportConfig(format, tenantSlug = null) {
  const params = new URLSearchParams({ format });
  if (tenantSlug) params.set("tenant", tenantSlug);
  const res = await fetch(`/bff/api/config/export?${params.toString()}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!res.ok) {
    const txt = await res.text();
    return toast(txt || `Export failed (HTTP ${res.status})`, true);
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
          <code>${k.kid || "(no kid)"}</code>
          <span style="color:var(--muted);margin-left:0.4rem;">${label}</span>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="removeClientJwk(${idx})">Remove</button>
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
  await api("/clients", {
    method: "POST",
    body: JSON.stringify({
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
      token_contract: document.getElementById("cTokenContract").value || null,
      consent_required: document.getElementById("cConsentRequired").checked,
      dpop_bound_access_tokens: document.getElementById("cDpopBound").checked,
      enabled: document.getElementById("cEnabled").checked,
      obo_policy: {
        allow_impersonation: parseOptionalBool(document.getElementById("cOboAllowImpersonation").value),
        require_actor_token: parseOptionalBool(document.getElementById("cOboRequireActorToken").value),
        allowed_subject_clients: document.getElementById("cOboSubjectClients").value.split(",").map((s) => s.trim()).filter(Boolean),
        allowed_audiences: document.getElementById("cOboAllowedAudiences").value.split(",").map((s) => s.trim()).filter(Boolean),
      },
    }),
  });
  closeModal("clientModal");
  toast("Client saved.");
  await refreshAll();
}

async function submitUser() {
  await api("/users", {
    method: "POST",
    body: JSON.stringify({
      email: document.getElementById("uEmail").value.trim(),
      display_name: document.getElementById("uName").value.trim() || null,
      password: document.getElementById("uPass").value || null,
      tags: parseTags(document.getElementById("uTags").value),
    }),
  });
  closeModal("userModal");
  toast("User created.");
  await refreshAll();
}

async function submitIdp() {
  const protocol = document.getElementById("iProto").value;
  const authMethod = document.getElementById("iOidcAuthMethod").value;
  const secret = document.getElementById("iOidcSecret").value || null;
  const privKey = document.getElementById("iOidcPrivKey").value.trim() || null;
  const kid = document.getElementById("iOidcKid").value.trim() || null;

  const payload = {
    slug: document.getElementById("iSlug").value.trim(),
    display_name: document.getElementById("iName").value.trim(),
    protocol,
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
      scopes: document.getElementById("iOidcScopes").value.trim() || "openid profile email",
    } : null,
    saml: protocol === "saml2" ? {
      entity_id: document.getElementById("iSamlEntity").value.trim(),
      sso_url: document.getElementById("iSamlSso").value.trim(),
      idp_certificate_pem: document.getElementById("iSamlCert").value.trim(),
    } : null,
  };
  await api("/idps", { method: "POST", body: JSON.stringify(payload) });
  closeModal("idpModal");
  toast("Identity Provider saved.");
  await refreshAll();
}

async function saveTenantPolicy(successMessage = "Token policy updated.") {
  let attributes = {};
  const rawAttrs = (document.getElementById("polTenantAttrs").value || "").trim();
  if (rawAttrs) {
    try {
      const parsed = JSON.parse(rawAttrs);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        attributes = parsed;
      } else {
        toast("Tenant attributes must be a JSON object.");
        return;
      }
    } catch (e) {
      toast(`Invalid Tenant Attributes JSON: ${e.message}`);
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
  const updated = {
    access_token_ttl_secs: Number(document.getElementById("polAccessTtl").value),
    id_token_ttl_secs: Number(document.getElementById("polIdTtl").value),
    refresh_token_ttl_secs: Number(document.getElementById("polRefreshTtl").value),
    key_grace_period_secs: Number(document.getElementById("polKeyGrace").value),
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
      max_ttl_secs: Number(document.getElementById("polTeMaxTtl").value) || 300,
      blocked_scopes: document.getElementById("polTeBlockedScopes").value.split(/\s+/).filter(Boolean),
      allowed_audiences: document.getElementById("polTeAllowedAudiences").value.split(",").map((s) => s.trim()).filter(Boolean),
    },
    dpop: {
      enabled: document.getElementById("polDpopEnabled").checked,
      require_dpop_for_public_clients: document.getElementById("polDpopRequirePublic").checked,
      require_nonce: document.getElementById("polDpopRequireNonce").checked,
      proof_max_age_secs: Number(document.getElementById("polDpopMaxAge").value) || 60,
      allowed_algs: document.getElementById("polDpopAlgs").value.split(/\s+/).filter(Boolean),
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
      verification_token_ttl_secs: Number(document.getElementById("polRegVerifTtl").value) || 86400,
      default_groups: document.getElementById("polRegDefaultGroups").value.split(",").map((s) => s.trim()).filter(Boolean),
      rate_limit_max_requests: Number(document.getElementById("polRegRateMax").value) || 10,
      rate_limit_window_secs: Number(document.getElementById("polRegRateWindow").value) || 300,
      captcha: {
        enabled: document.getElementById("polRegCaptchaEnabled").checked,
        provider: document.getElementById("polRegCaptchaProvider").value || "builtin",
        site_key: document.getElementById("polRegCaptchaSiteKey").value.trim() || null,
        secret_key: document.getElementById("polRegCaptchaSecretKey").value.trim() || null,
      },
      bot_detection: {
        honeypot_enabled: document.getElementById("polRegBotHoneypot").checked,
        min_submit_secs: Number(document.getElementById("polRegBotMinSecs").value) || 0,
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
  };
  await api("/tenant/settings", { method: "PUT", body: JSON.stringify(updated) });
  toast(successMessage);
  await refreshAll();
}

async function saveHooks() {
  captureCurrentHookStage();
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
              <td>v${c.version || 1}</td>
              <td style="display:flex;gap:0.4rem;">
                <button class="btn btn-secondary btn-sm" onclick="editContract('${esc(c.slug)}', false)">Edit</button>
                <button class="btn btn-secondary btn-sm" onclick="openContractTestModal('${esc(c.slug)}', false)">Test</button>
                <button class="btn btn-danger btn-sm" onclick="deleteContract('${esc(c.slug)}')">Delete</button>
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
              <td>v${c.version || 1}</td>
              <td style="display:flex;gap:0.4rem;">
                <button class="btn btn-secondary btn-sm" onclick="editContract('${esc(c.slug)}', true)">Edit</button>
                <button class="btn btn-secondary btn-sm" onclick="openContractTestModal('${esc(c.slug)}', true)">Test</button>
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
      <button type="button" class="btn btn-danger btn-sm" onclick="this.closest('.tc-rule-row').remove()">✕</button>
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
                onclick="applyDiscoveredAttribute('${esc(item.path)}', '${esc(item.claim)}', '${esc(item.type)}')">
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

async function deleteContract(slug) {
  await api(`/contracts/${encodeURIComponent(slug)}`, { method: "DELETE" });
  toast(`Deleted contract ${slug}.`);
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
      <td><code>${r.identifier}</code></td>
      <td>${r.name || "-"}</td>
      <td><code>${r.allowed_scopes || "*"}</code></td>
      <td>${r.token_ttl_secs ?? "Tenant default"}</td>
      <td><code>${r.token_contract || "-"}</code></td>
      <td><span class="badge ${r.enabled ? "badge-green" : "badge-slate"}">${r.enabled ? "Enabled" : "Disabled"}</span></td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="editResource('${r.id}')">Edit</button>
        <button class="btn btn-secondary btn-sm" onclick="deleteResource('${r.id}')">Delete</button>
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
    opts.push(`<option value="${val}" ${selected === val ? "selected" : ""}>Tenant: ${c.slug}</option>`);
  });
  (state.globalContracts || []).forEach((c) => {
    const val = `global:${c.slug}`;
    opts.push(`<option value="${val}" ${selected === val ? "selected" : ""}>Global: ${c.slug}</option>`);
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
  document.getElementById("rTokenTtl").value = existing?.token_ttl_secs ?? "";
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
  const ttlRaw = document.getElementById("rTokenTtl").value.trim();
  const payload = {
    id,
    identifier: document.getElementById("rIdentifier").value.trim(),
    name: document.getElementById("rName").value.trim(),
    description: document.getElementById("rDescription").value.trim(),
    allowed_scopes: document.getElementById("rAllowedScopes").value.trim(),
    token_ttl_secs: ttlRaw ? Number(ttlRaw) : null,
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
    .map((r) => `<option value="${r.identifier}">${r.name || r.identifier}</option>`)
    .join("");
  const scopesVal = Array.isArray(rule?.allowed_scopes)
    ? rule.allowed_scopes.join(" ")
    : (typeof rule?.allowed_scopes === "string" ? rule.allowed_scopes : "");
  const grantsVal = Array.isArray(rule?.allowed_grants) ? rule.allowed_grants.join(", ") : "";
  row.innerHTML = `
    <div>
      <input type="text" class="crr-id" list="${datalistId}" placeholder="Resource identifier" value="${rule?.resource_identifier || ""}" />
      <datalist id="${datalistId}">${optionsHtml}</datalist>
    </div>
    <input type="text" class="crr-scopes" placeholder="Scopes override (space-sep)" value="${scopesVal}" />
    <input type="text" class="crr-grants" placeholder="Grants override (comma-sep)" value="${grantsVal}" />
    <button type="button" class="btn btn-secondary btn-sm" onclick="this.parentElement.remove()">✕</button>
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

async function init() {
  const res = await fetch("/bff/me", { credentials: "same-origin" });
  if (!res.ok) return;
  const info = await res.json();
  if (!info.authenticated) return;
  state.tenant = info.tenant;
  document.getElementById("activeTenantBadge").textContent = info.tenant;
  document.getElementById("discoveryLink").href = `/t/${info.tenant}/.well-known/openid-configuration`;
  document.getElementById("loginGate").style.display = "none";
  document.getElementById("appShell").style.display = "flex";
  await refreshAll();
}

init();
