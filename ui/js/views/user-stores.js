import { api } from "/js/api.js";
import { esc } from "/js/dom.js";
import { state } from "/js/state.js";

export async function loadUserStores() {
  const tbody = document.getElementById("userStoresTableBody");
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="6" class="text-muted">Loading user stores...</td></tr>';
  try {
    const stores = await api("/user-stores");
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
          <button type="button" class="btn btn-sm btn-secondary" data-action="edit-user-store" data-slug="${esc(s.slug)}">Edit</button>
          <button type="button" class="btn btn-sm btn-secondary" data-action="test-user-store" data-slug="${esc(s.slug)}">Test</button>
          <button type="button" class="btn btn-sm btn-danger" data-action="delete-user-store" data-slug="${esc(s.slug)}">Delete</button>
        </td>
      </tr>`
    )
    .join("");
}

export function syncUserStoreKindSections() {
  const kind = document.getElementById("usKind")?.value || "ldap";
  const ldapSection = document.getElementById("usLdapSection");
  const pgSection = document.getElementById("usPgSection");
  if (ldapSection) ldapSection.style.display = kind === "ldap" ? "" : "none";
  if (pgSection) pgSection.style.display = kind === "external_postgres" ? "" : "none";
}

export function editUserStoreBySlug(slug) {
  const store = (state.userStores || []).find((s) => s.slug === slug);
  if (!store) return;

  const editingEl = document.getElementById("usEditingSlug");
  const titleEl = document.getElementById("userStoreFormTitle");
  const submitBtn = document.getElementById("usSubmitBtn");
  const cancelBtn = document.getElementById("usCancelEditBtn");
  const slugEl = document.getElementById("usSlug");

  if (editingEl) editingEl.value = store.slug;
  if (titleEl) titleEl.textContent = `Edit User Store: ${store.slug}`;
  if (submitBtn) submitBtn.textContent = "Update User Store";
  if (cancelBtn) cancelBtn.style.display = "inline-block";
  if (slugEl) {
    slugEl.value = store.slug;
    slugEl.disabled = true;
  }

  document.getElementById("usDisplayName").value = store.display_name || "";
  document.getElementById("usKind").value = store.kind || "ldap";
  document.getElementById("usPriority").value = String(store.priority ?? 100);
  document.getElementById("usEnabled").checked = Boolean(store.enabled);
  document.getElementById("usAllowEmailLinking").checked = Boolean(store.allow_email_linking);

  // Leave secret fields blank on edit so existing encrypted secrets are preserved.
  document.getElementById("usLdapBindPassword").value = "";
  document.getElementById("usPgUrl").value = "";

  if (store.ldap) {
    document.getElementById("usLdapUrl").value = store.ldap.url || "";
    document.getElementById("usLdapTlsMode").value = store.ldap.tls_mode || "none";
    document.getElementById("usLdapBindDn").value = store.ldap.bind_dn || "";
    document.getElementById("usLdapUserBase").value = store.ldap.user_search_base || "";
    document.getElementById("usLdapUserFilter").value = store.ldap.user_search_filter || "(|(uid={0})(mail={0}))";
    document.getElementById("usLdapMemberOf").value = store.ldap.member_of_attribute || "memberOf";
    document.getElementById("usLdapResetMode").value = store.ldap.password_reset_mode || "disabled";
    document.getElementById("usSelfServiceUrl").value = store.ldap.self_service_reset_url || "";
  }
  if (store.external_postgres) {
    document.getElementById("usPgLookup").value = store.external_postgres.lookup_query || "";
    document.getElementById("usPgGroups").value = store.external_postgres.groups_query || "";
    document.getElementById("usPgUpdate").value = store.external_postgres.password_update_query || "";
    document.getElementById("usPgHashAlg").value = store.external_postgres.hash_algorithm || "auto";
  }

  syncUserStoreKindSections();
  document.getElementById("newUserStoreForm")?.scrollIntoView({ behavior: "smooth", block: "start" });
}

export function cancelEditUserStore() {
  const form = document.getElementById("newUserStoreForm");
  if (form) form.reset();
  const editingEl = document.getElementById("usEditingSlug");
  const titleEl = document.getElementById("userStoreFormTitle");
  const submitBtn = document.getElementById("usSubmitBtn");
  const cancelBtn = document.getElementById("usCancelEditBtn");
  const slugEl = document.getElementById("usSlug");

  if (editingEl) editingEl.value = "";
  if (titleEl) titleEl.textContent = "Add User Store";
  if (submitBtn) submitBtn.textContent = "Create User Store";
  if (cancelBtn) cancelBtn.style.display = "none";
  if (slugEl) slugEl.disabled = false;
  syncUserStoreKindSections();
}

export async function testUserStoreBySlug(slug) {
  const out = document.getElementById("userStoreTestOutput");
  const idInput = document.getElementById("userStoreTestIdentifier");
  const identifier = idInput && idInput.value.trim() ? idInput.value.trim() : null;
  try {
    const res = await api(`/user-stores/${encodeURIComponent(slug)}/test`, {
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
  await api(`/user-stores/${encodeURIComponent(slug)}`, { method: "DELETE" });
  const editingEl = document.getElementById("usEditingSlug");
  if (editingEl && editingEl.value === slug) {
    cancelEditUserStore();
  }
  await loadUserStores();
}

export async function submitNewUserStore(event) {
  event.preventDefault();
  const editingSlug = (document.getElementById("usEditingSlug")?.value || "").trim();
  const kind = document.getElementById("usKind").value;
  const payload = {
    slug: editingSlug || document.getElementById("usSlug").value.trim(),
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
  if (editingSlug) {
    await api(`/user-stores/${encodeURIComponent(editingSlug)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  } else {
    await api("/user-stores", { method: "POST", body: JSON.stringify(payload) });
  }
  cancelEditUserStore();
  await loadUserStores();
}
