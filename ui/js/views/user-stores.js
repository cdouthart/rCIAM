import { apiFetch } from "/js/api.js";
import { esc } from "/js/dom.js";
import { state } from "/js/state.js";

function tenantAdminUrl(path = "") {
  const slug = encodeURIComponent(state.tenant || state.currentTenant || "default");
  return `/t/${slug}/admin/user-stores${path}`;
}

export async function loadUserStores() {
  const tbody = document.getElementById("userStoresTableBody");
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="6" class="text-muted">Loading user stores...</td></tr>';
  try {
    const stores = await apiFetch(tenantAdminUrl());
    state.userStores = Array.isArray(stores) ? stores : [];
    renderUserStoresTable(state.userStores);
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" class="text-danger">Failed to load user stores: ${esc(err.message || String(err))}</td></tr>`;
  }
}

export function renderUserStoresTable(stores) {
  const tbody = document.getElementById("userStoresTableBody");
  if (!tbody) return;
  if (!stores.length) {
    tbody.innerHTML =
      '<tr><td colspan="6" class="text-muted">No external user stores configured. Built-in local Postgres store is active.</td></tr>';
    return;
  }
  tbody.innerHTML = stores
    .map(
      (s) => `
      <tr>
        <td><code>${esc(s.slug)}</code></td>
        <td>${esc(s.display_name)}</td>
        <td><span class="badge badge-blue">${esc(s.kind)}</span></td>
        <td>${esc(String(s.priority))}</td>
        <td><span class="badge ${s.enabled ? "badge-green" : "badge-gray"}">${s.enabled ? "Enabled" : "Disabled"}</span></td>
        <td class="actions-cell">
          <button type="button" class="btn btn-sm btn-secondary" data-action="test-user-store" data-slug="${esc(s.slug)}">Test</button>
          <button type="button" class="btn btn-sm btn-danger" data-action="delete-user-store" data-slug="${esc(s.slug)}">Delete</button>
        </td>
      </tr>`
    )
    .join("");
}

export async function testUserStoreBySlug(slug) {
  const out = document.getElementById("userStoreTestOutput");
  const identifier = window.prompt(`Optional username/email to test lookup in "${slug}":`, "") || null;
  try {
    const res = await apiFetch(tenantAdminUrl(`/${encodeURIComponent(slug)}/test`), {
      method: "POST",
      body: JSON.stringify({ identifier }),
    });
    if (out) {
      out.style.display = "block";
      out.className = res.success ? "alert alert-success" : "alert alert-danger";
      const groups =
        res.sample_user && Array.isArray(res.sample_user.groups)
          ? ` | Groups: ${res.sample_user.groups.join(", ") || "none"}`
          : "";
      out.textContent = `${res.message} (${res.latency_ms}ms)${groups}`;
    }
  } catch (err) {
    if (out) {
      out.style.display = "block";
      out.className = "alert alert-danger";
      out.textContent = `Test error: ${err.message || String(err)}`;
    }
  }
}

export async function deleteUserStoreBySlug(slug) {
  if (!window.confirm(`Delete user store "${slug}"? Synced group memberships from this store will be removed.`)) {
    return;
  }
  await apiFetch(tenantAdminUrl(`/${encodeURIComponent(slug)}`), { method: "DELETE" });
  await loadUserStores();
}

export async function submitNewUserStore(event) {
  event.preventDefault();
  const kind = document.getElementById("usKind").value;
  const payload = {
    slug: document.getElementById("usSlug").value.trim(),
    display_name: document.getElementById("usDisplayName").value.trim(),
    kind,
    priority: Number(document.getElementById("usPriority").value || 100),
    enabled: document.getElementById("usEnabled").checked,
    allow_email_linking: document.getElementById("usAllowEmailLinking").checked,
  };
  if (kind === "ldap") {
    payload.ldap = {
      url: document.getElementById("usLdapUrl").value.trim(),
      tls_mode: document.getElementById("usLdapTlsMode").value,
      bind_dn: document.getElementById("usLdapBindDn").value.trim(),
      bind_password: document.getElementById("usLdapBindPassword").value || null,
      user_search_base: document.getElementById("usLdapUserBase").value.trim(),
      user_search_filter: document.getElementById("usLdapUserFilter").value.trim() || "(|(uid={0})(mail={0}))",
      member_of_attribute: document.getElementById("usLdapMemberOf").value.trim() || "memberOf",
      password_reset_mode: document.getElementById("usLdapResetMode").value,
      lldap_http_url: document.getElementById("usLldapUrl").value.trim() || null,
      lldap_admin_user: document.getElementById("usLldapAdmin").value.trim() || null,
      lldap_admin_password: document.getElementById("usLldapPass").value || null,
      self_service_reset_url: document.getElementById("usSelfServiceUrl").value.trim() || null,
    };
  } else if (kind === "external_postgres") {
    payload.external_postgres = {
      connection_url: document.getElementById("usPgUrl").value.trim() || null,
      lookup_query: document.getElementById("usPgLookup").value.trim(),
      groups_query: document.getElementById("usPgGroups").value.trim() || null,
      password_update_query: document.getElementById("usPgUpdate").value.trim() || null,
      hash_algorithm: document.getElementById("usPgHashAlg").value,
    };
  }
  await apiFetch(tenantAdminUrl(), { method: "POST", body: JSON.stringify(payload) });
  event.target.reset();
  await loadUserStores();
}
