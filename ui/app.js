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
  users: [],
  groups: [],
  editingUserGroupsId: null,
  keys: [],
  idps: [],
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
  document.getElementById("cResources").value = (existing?.allowed_resources || []).join(", ");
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
  const [tenants, clients, users, groups, keys, idps, tenantInfo, globalScopes] = await Promise.all([
    api("/tenants"),
    api("/clients"),
    api("/users"),
    api("/groups"),
    api("/keys"),
    api("/idps"),
    api("/tenant/settings"),
    api("/scopes/global"),
  ]);
  state.tenants = tenants;
  state.clients = clients;
  state.users = users;
  state.groups = groups;
  state.keys = keys;
  state.idps = idps;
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
  renderUsers();
  renderGroups();
  renderKeys();
  renderIdps();
  renderPolicy();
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
    const resources = (c.allowed_resources || []).length
      ? c.allowed_resources.map((r) => `<div><code>${r}</code></div>`).join("")
      : "-";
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
  document.getElementById("polAllowedResources").value = (state.settings.allowed_resources || []).join(", ");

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
  document.getElementById("polDcrAllowedResources").value = (dcr.allowed_resources || []).join(", ");
  document.getElementById("polDcrSoftwareJwks").value = dcr.trusted_software_statement_jwks
    ? JSON.stringify(dcr.trusted_software_statement_jwks, null, 2)
    : "";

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
      allowed_resources: document.getElementById("cResources").value.split(",").map((s) => s.trim()).filter(Boolean),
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

async function saveTenantPolicy() {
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
    allowed_resources: document.getElementById("polAllowedResources").value.split(",").map((s) => s.trim()).filter(Boolean),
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
      allowed_resources: document.getElementById("polDcrAllowedResources").value.split(",").map((s) => s.trim()).filter(Boolean),
      default_consent_required: document.getElementById("polDcrDefaultConsent").checked,
      require_https_redirect_uris: document.getElementById("polDcrRequireHttpsRedirect").checked,
      trusted_software_statement_jwks: swJwks,
    },
  };
  await api("/tenant/settings", { method: "PUT", body: JSON.stringify(updated) });
  toast("Token & scope policy updated.");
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
