import { api, apiWithMeta, isAbortError, showError } from "/js/api.js";
import {
  clearFieldError,
  esc,
  formatTags,
  parseTags,
  renderEmptyStateRow,
  renderTableSkeleton,
  renderTagBadges,
  setFieldError,
  toast,
  withButtonLoading,
} from "/js/dom.js";
import { closeModal, openModal } from "/js/modal.js";
import { refreshAll, switchView } from "/js/nav.js";
import { OIDC_PROFILE_ATTRIBUTE_KEYS, state } from "/js/state.js";

let userSearchTimer = null;
let gdSearchTimer = null;
let caSearchTimer = null;
let caSearchSeq = 0;
let caSearchAbortController = null;

function findUserLocally(userId) {
  if (!userId) return null;
  return (
    state.users.find((u) => u.id === userId) ||
    (state.currentDetailUser?.id === userId ? state.currentDetailUser : null) ||
    (state.currentGroupMembers?.users || []).find((u) => u.id === userId) ||
    state.gdAvailableUsers.find((u) => u.id === userId) ||
    state.caCandidateUsers.find((u) => u.id === userId) ||
    null
  );
}

export async function loadUsers({ resetOffset = false, signal = undefined } = {}) {
  if (resetOffset) state.usersOffset = 0;
  const params = new URLSearchParams();
  params.set("limit", String(state.usersPageSize));
  params.set("offset", String(state.usersOffset));
  if (state.usersSearch.trim()) {
    params.set("search", state.usersSearch.trim());
  }
  const { data, totalCount } = await apiWithMeta(`/users?${params.toString()}`, { signal });
  const users = Array.isArray(data) ? data : [];
  state.users = users;
  state.usersTotal = totalCount !== null ? totalCount : state.usersOffset + users.length;
  renderUsers();
  return users;
}

export function onUserSearchInput(value) {
  state.usersSearch = String(value ?? "");
  if (userSearchTimer) clearTimeout(userSearchTimer);
  userSearchTimer = setTimeout(() => {
    loadUsers({ resetOffset: true }).catch((err) => showError(err));
  }, 200);
}

export async function usersPrevPage() {
  if (state.usersOffset <= 0) return;
  state.usersOffset = Math.max(0, state.usersOffset - state.usersPageSize);
  try {
    await loadUsers();
  } catch (err) {
    showError(err);
  }
}

export async function usersNextPage() {
  if (state.usersOffset + state.users.length >= state.usersTotal) return;
  state.usersOffset += state.usersPageSize;
  try {
    await loadUsers();
  } catch (err) {
    showError(err);
  }
}

export function updateUsersBulkBar() {
  const bar = document.getElementById("usersBulkBar");
  const countEl = document.getElementById("usersBulkCount");
  const selectAllEl = document.getElementById("usersSelectAll");
  const count = state.selectedUserIds.size;
  if (bar) bar.classList?.toggle("hidden", count === 0);
  if (countEl) countEl.textContent = `${count} selected`;
  if (selectAllEl) {
    const pageIds = (state.users || []).map((u) => u.id);
    const allSelected = pageIds.length > 0 && pageIds.every((id) => state.selectedUserIds.has(id));
    const someSelected = pageIds.some((id) => state.selectedUserIds.has(id));
    selectAllEl.checked = allSelected;
    selectAllEl.indeterminate = !allSelected && someSelected;
  }
}

export function toggleSelectAllUsers(checked) {
  for (const u of state.users || []) {
    if (checked) state.selectedUserIds.add(u.id);
    else state.selectedUserIds.delete(u.id);
  }
  renderUsers();
}

export function clearUserSelection() {
  state.selectedUserIds.clear();
  renderUsers();
}

export function renderUsers() {
  const tbody = document.getElementById("usersTable");
  if (tbody) {
    const rows = state.users || [];
    if (rows.length) {
      tbody.innerHTML = rows.map((u) => {
        const shortId = u.id && u.id.length > 12 ? `${u.id.slice(0, 8)}…` : (u.id || "-");
        return `
        <tr>
          <td><input type="checkbox" aria-label="Select ${esc(u.email)}"
            ${state.selectedUserIds.has(u.id) ? "checked" : ""}
            data-action="toggle-selected-user" data-user-id="${esc(u.id)}" /></td>
          <td><button type="button" class="link-btn" data-action="open-user-detail" data-user-id="${esc(u.id)}">${esc(u.email)}</button></td>
          <td>${esc(u.display_name || "-")}</td>
          <td>${(u.groups || []).map((g) => `<span class="badge badge-slate badge-ml">${esc(g)}</span>`).join("") || "-"}</td>
          <td>${renderTagBadges(u.tags)}</td>
          <td><span class="badge ${u.email_verified ? "badge-green" : "badge-amber"}">${u.email_verified ? "Verified" : "Pending"}</span></td>
          <td><span class="badge ${u.enabled ? "badge-green" : "badge-slate"}">${u.enabled ? "Active" : "Disabled"}</span>${u.locked ? ` <span class="badge badge-red">Locked</span>` : ""}</td>
          <td><span class="copy-inline"><code title="${esc(u.id)}">${esc(shortId)}</code><button type="button" class="btn btn-secondary btn-copy-xs" data-action="copy-text" data-copy-value="${esc(u.id)}" data-copy-label="User ID">Copy</button></span></td>
          <td class="actions-col"><div class="btn-group">
            ${u.locked ? `<button type="button" class="btn btn-sm" data-action="unlock-user" data-user-id="${esc(u.id)}">Unlock</button>` : ""}
            <button type="button" class="btn btn-secondary btn-sm" data-action="edit-user" data-user-id="${esc(u.id)}">Edit</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="open-user-groups" data-user-id="${esc(u.id)}">Groups</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="open-user-tags" data-user-id="${esc(u.id)}">Tags</button>
          </div></td>
        </tr>
      `;
      }).join("");
    } else {
      renderEmptyStateRow("usersTable", 9, "No matching users", "Create a local user or adjust your search filter.", "open-user-modal", "+ Create User");
    }
  }
  updateUsersBulkBar();

  const infoEl = document.getElementById("usersPaginationInfo");
  const prevBtn = document.getElementById("usersPrevPageBtn");
  const nextBtn = document.getElementById("usersNextPageBtn");
  const total = Number.isFinite(state.usersTotal) ? state.usersTotal : state.users.length;
  if (infoEl) {
    if (!total && !state.users.length) {
      infoEl.textContent = "Showing 0 of 0";
    } else {
      const start = state.usersOffset + (state.users.length ? 1 : 0);
      const end = state.usersOffset + state.users.length;
      infoEl.textContent = `Showing ${start}–${end} of ${total}`;
    }
  }
  if (prevBtn) prevBtn.disabled = state.usersOffset <= 0;
  if (nextBtn) nextBtn.disabled = state.usersOffset + state.users.length >= total;
}

export async function openUserDetail(userId) {
  state.selectedDetailUserId = userId;
  let user = findUserLocally(userId);
  if (!user) {
    try {
      user = await api(`/users/${encodeURIComponent(userId)}`);
    } catch (err) {
      showError(err);
      return;
    }
  }
  state.currentDetailUser = user;
  renderUserDetail();
  switchView("user-detail");
}

export function openCurrentUserEdit() {
  if (state.selectedDetailUserId) openUserModal(state.selectedDetailUserId);
}

export function openCurrentUserTags() {
  if (state.selectedDetailUserId) openUserTagsModal(state.selectedDetailUserId);
}

export function openCurrentUserGroups() {
  if (state.selectedDetailUserId) openUserGroupsModal(state.selectedDetailUserId);
}

export async function unlockUser(userId, btn = null) {
  if (!userId) return;
  try {
    const updated = await withButtonLoading(btn, () =>
      api(`/users/${encodeURIComponent(userId)}/unlock`, { method: "POST" }),
    );
    toast("User account unlocked.");
    if (Array.isArray(state.users)) {
      const idx = state.users.findIndex((u) => u.id === userId);
      if (idx >= 0) state.users[idx] = updated;
    }
    if (state.selectedDetailUserId === userId) {
      state.currentDetailUser = updated;
      renderUserDetail();
    }
    renderUsers();
  } catch (err) {
    showError(err);
  }
}

export function renderUserDetail() {
  if (!state.selectedDetailUserId) return;
  const user = findUserLocally(state.selectedDetailUserId);
  if (!user) return;
  state.currentDetailUser = user;
  document.getElementById("udTitle").textContent = user.display_name || user.email;
  document.getElementById("udSubtitle").textContent = user.email;
  const bcEl = document.getElementById("udBreadcrumbCurrent");
  if (bcEl) bcEl.textContent = user.email;
  document.getElementById("udBadges").innerHTML = `
    <span class="badge ${user.email_verified ? "badge-green" : "badge-amber"}">${user.email_verified ? "Email Verified" : "Email Pending"}</span>
    <span class="badge ${user.enabled ? "badge-green" : "badge-slate"}">${user.enabled ? "Active" : "Disabled"}</span>
    ${user.locked ? `<span class="badge badge-red">Locked</span>` : ""}
  `;
  const lockoutActiveText = user.locked
    ? `Locked until ${esc(user.locked_until || "—")}`
    : "Unlocked";
  const showUnlock = Boolean(user.locked || (user.failed_login_attempts || 0) > 0);
  document.getElementById("udCoreFields").innerHTML = `
    <dt>User ID</dt><dd><code>${esc(user.id)}</code></dd>
    <dt>Email</dt><dd>${esc(user.email)}</dd>
    <dt>Username</dt><dd>${esc(user.username || "—")}</dd>
    <dt>User Store</dt><dd>${user.user_store_id ? `<span class="badge badge-blue">External (${esc(user.external_id || user.user_store_id)})</span>` : `<span class="badge badge-gray">Local</span>`}</dd>
    <dt>Email Verified</dt><dd>${user.email_verified ? "Yes" : "No"}</dd>
    <dt>Display Name (name)</dt><dd>${esc(user.display_name || "—")}</dd>
    <dt>Account Enabled</dt><dd>${user.enabled ? "Yes" : "No"}</dd>
    <dt>Lockout Status</dt><dd>${lockoutActiveText}${showUnlock ? ` <button type="button" class="btn btn-sm" style="margin-left:0.5rem;" data-action="unlock-user" data-user-id="${esc(user.id)}">Unlock Account</button>` : ""}</dd>
    <dt>Failed Login Attempts</dt><dd>${esc(String(user.failed_login_attempts || 0))}</dd>
    <dt>Last Failed Login</dt><dd>${esc(user.last_failed_login_at || "—")}</dd>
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

  void loadUserAuthenticatorsPanel(user.id);
  void loadUserIdentitiesPanel(user.id);
}

let identitiesPanelAbortController = null;

async function loadUserIdentitiesPanel(userId) {
  let host = document.getElementById("udIdentitiesPanel");
  if (!host) {
    const anchor = document.getElementById("udAuthenticatorsPanel")
      || document.getElementById("udGroupChips")?.closest(".card, section")
      || document.getElementById("udTags")?.parentElement;
    if (!anchor || !anchor.parentElement) return;
    host = document.createElement("section");
    host.id = "udIdentitiesPanel";
    host.className = "card";
    host.style.marginTop = "1rem";
    anchor.parentElement.appendChild(host);
  }
  if (identitiesPanelAbortController) {
    identitiesPanelAbortController.abort();
  }
  const controller = new AbortController();
  identitiesPanelAbortController = controller;
  host.innerHTML = `<h3 style="margin-top:0;">Linked Federated Identities</h3><p class="subtitle">Loading...</p>`;
  try {
    const items = await api(`/users/${encodeURIComponent(userId)}/identities`, {
      signal: controller.signal,
    });
    if (controller.signal.aborted || state.selectedDetailUserId !== userId) return;
    const rows = Array.isArray(items) && items.length
      ? items.map((item) => `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;padding:0.45rem 0;border-bottom:1px solid var(--border, #e5e7eb);flex-wrap:wrap;">
          <div>
            <strong>${esc(item.idp_display_name || item.idp_slug || item.idp_id)}</strong>
            <span class="subtitle" style="margin-left:0.4rem;">${esc(item.external_subject)}${item.email ? ` &middot; ${esc(item.email)}` : ""}${item.email_verified ? " &middot; verified" : ""}</span>
            <div class="subtitle" style="font-size:0.75rem;">Linked ${esc(item.linked_at || "—")} &middot; Last login ${esc(item.last_login_at || "—")}</div>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-unlink-identity="${esc(item.id)}">Unlink</button>
        </div>`).join("")
      : `<p class="subtitle">No external identity providers linked.</p>`;
    host.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.5rem;">
        <h3 style="margin:0;">Linked Federated Identities</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="udIdentitiesRefreshBtn">Refresh</button>
      </div>
      ${rows}`;
    const refreshBtn = document.getElementById("udIdentitiesRefreshBtn");
    if (refreshBtn) refreshBtn.onclick = () => void loadUserIdentitiesPanel(userId);
    host.querySelectorAll("[data-unlink-identity]").forEach((btn) => {
      btn.onclick = async () => {
        const identityId = btn.getAttribute("data-unlink-identity");
        if (!identityId || !window.confirm("Unlink this federated identity and revoke IdP-synced memberships/roles?")) return;
        try {
          await api(`/users/${encodeURIComponent(userId)}/identities/${encodeURIComponent(identityId)}`, {
            method: "DELETE",
          });
          toast("Federated identity unlinked.");
          void loadUserIdentitiesPanel(userId);
        } catch (err) {
          toast(err?.message || "Failed to unlink federated identity.", "error");
        }
      };
    });
  } catch (err) {
    if (controller.signal.aborted || state.selectedDetailUserId !== userId) return;
    host.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
        <h3 style="margin:0;">Linked Federated Identities</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="udIdentitiesRetryBtn">Retry</button>
      </div>
      <p class="subtitle" style="margin-top:0.5rem;margin-bottom:0;">Unable to load linked federated identities.</p>`;
    const retryBtn = document.getElementById("udIdentitiesRetryBtn");
    if (retryBtn) retryBtn.onclick = () => void loadUserIdentitiesPanel(userId);
  }
}

let authPanelAbortController = null;

async function loadUserAuthenticatorsPanel(userId) {
  let host = document.getElementById("udAuthenticatorsPanel");
  if (!host) {
    const anchor = document.getElementById("udGroupChips")?.closest(".card, section") || document.getElementById("udTags")?.parentElement;
    if (!anchor || !anchor.parentElement) return;
    host = document.createElement("section");
    host.id = "udAuthenticatorsPanel";
    host.className = "card";
    host.style.marginTop = "1rem";
    anchor.parentElement.appendChild(host);
  }
  if (authPanelAbortController) {
    authPanelAbortController.abort();
  }
  const controller = new AbortController();
  authPanelAbortController = controller;
  host.innerHTML = `<h3 style="margin-top:0;">Authenticators (metadata only)</h3><p class="subtitle">Loading...</p>`;
  try {
    const items = await api(`/users/${encodeURIComponent(userId)}/authenticators`, {
      signal: controller.signal,
    });
    if (controller.signal.aborted || state.selectedDetailUserId !== userId) return;
    const rows = Array.isArray(items) && items.length
      ? items.map((a) => `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;padding:0.45rem 0;border-bottom:1px solid var(--border, #e5e7eb);flex-wrap:wrap;">
          <div>
            <strong>${esc(a.name)}</strong>
            <span class="subtitle" style="margin-left:0.4rem;">${esc(a.kind)} &middot; ${esc(a.status)}${a.synced === true ? " &middot; synced" : a.device_bound === true ? " &middot; device-bound" : ""}</span>
          </div>
          <span class="subtitle">Created ${esc(a.created_at || "—")} &middot; Last used ${esc(a.last_used_at || "never")}</span>
        </div>`).join("")
      : `<p class="subtitle">No authenticators enrolled.</p>`;
    host.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.5rem;">
        <h3 style="margin:0;">Authenticators (metadata only)</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="udAuthRefreshBtn">Refresh</button>
      </div>
      ${rows}
      <p class="subtitle" style="margin-top:0.5rem;margin-bottom:0;">Mutations (suspend, reactivate, revoke, re-enrollment, enrollment invite, email change) require phishing-resistant admin step-up and always notify the user.</p>`;
    const refreshBtn = document.getElementById("udAuthRefreshBtn");
    if (refreshBtn) refreshBtn.onclick = () => void loadUserAuthenticatorsPanel(userId);
  } catch (err) {
    if (controller.signal.aborted || state.selectedDetailUserId !== userId) return;
    host.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
        <h3 style="margin:0;">Authenticators (metadata only)</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="udAuthRetryBtn">Retry</button>
      </div>
      <p class="subtitle" style="margin-top:0.5rem;margin-bottom:0;">Unable to load authenticators.</p>`;
    const retryBtn = document.getElementById("udAuthRetryBtn");
    if (retryBtn) retryBtn.onclick = () => void loadUserAuthenticatorsPanel(userId);
  }
}

export async function addCurrentUserToSelectedGroup() {
  if (!state.selectedDetailUserId) return;
  const user = findUserLocally(state.selectedDetailUserId);
  const groupId = document.getElementById("udAddGroupSelect").value;
  if (!user || !groupId) return;
  const nextGroupIds = Array.from(new Set([...(user.group_ids || []), groupId]));
  await api(`/users/${encodeURIComponent(user.id)}/groups`, {
    method: "PUT",
    body: JSON.stringify({ group_ids: nextGroupIds }),
  });
  user.group_ids = nextGroupIds;
  state.currentDetailUser = user;
  toast("User added to group.");
  await refreshAll();
}

export async function removeCurrentUserFromGroup(groupId) {
  if (!state.selectedDetailUserId) return;
  const user = findUserLocally(state.selectedDetailUserId);
  if (!user) return;
  const nextGroupIds = (user.group_ids || []).filter((id) => id !== groupId);
  await api(`/users/${encodeURIComponent(user.id)}/groups`, {
    method: "PUT",
    body: JSON.stringify({ group_ids: nextGroupIds }),
  });
  user.group_ids = nextGroupIds;
  state.currentDetailUser = user;
  toast("User removed from group.");
  await refreshAll();
}

export function toggleSelectedUser(userId, selected) {
  if (selected) state.selectedUserIds.add(userId);
  else state.selectedUserIds.delete(userId);
  updateUsersBulkBar();
}

export function openUserModal(userId = null) {
  clearFieldError("uEmail", "uEmailError");
  clearFieldError("uPass", "uPassError");
  clearFieldError("uCustomAttributes", "uCustomAttrsError");
  const user = userId ? findUserLocally(userId) : null;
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

export async function submitUser(btn = null) {
  clearFieldError("uEmail", "uEmailError");
  clearFieldError("uPass", "uPassError");
  clearFieldError("uCustomAttributes", "uCustomAttrsError");
  const email = document.getElementById("uEmail").value.trim();
  if (!email) {
    setFieldError("uEmail", "uEmailError", "Email is required.");
    return;
  }
  let attributes = {};
  const customRaw = document.getElementById("uCustomAttributes").value.trim();
  if (customRaw) {
    try {
      const parsed = JSON.parse(customRaw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setFieldError("uCustomAttributes", "uCustomAttrsError", "Custom attributes must be a JSON object.");
        return;
      }
      attributes = { ...parsed };
    } catch (error) {
      setFieldError("uCustomAttributes", "uCustomAttrsError", `Custom attributes JSON is invalid: ${error.message}`);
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

  const targetBtn = btn || document.getElementById("userModalSubmitBtn");
  await withButtonLoading(targetBtn, async () => {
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
  });
}

export function openBatchUserTagsModal() {
  const count = state.selectedUserIds.size;
  document.getElementById("batchUserTagsCount").textContent =
    count ? `${count} user${count === 1 ? "" : "s"} selected. Applying tags replaces each selected user's current tags.` :
      "No users selected.";
  document.getElementById("batchUserTagsInput").value = "";
  openModal("batchUserTagsModal");
}

export async function applyBatchUserTags(btn = null) {
  const ids = Array.from(state.selectedUserIds);
  if (!ids.length) {
    toast("Select at least one user first.", true);
    return;
  }
  const tags = parseTags(document.getElementById("batchUserTagsInput").value);
  await withButtonLoading(btn, async () => {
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
  });
}

export function openUserTagsModal(userId) {
  const user = findUserLocally(userId);
  if (!user) return;
  state.editingUserTagsId = userId;
  document.getElementById("utUserEmail").textContent = user.email;
  document.getElementById("utInput").value = formatTags(user.tags);
  openModal("userTagsModal");
}

export async function submitUserTags(btn = null) {
  if (!state.editingUserTagsId) return;
  const tags = parseTags(document.getElementById("utInput").value);
  await withButtonLoading(btn, async () => {
    await api(`/users/${encodeURIComponent(state.editingUserTagsId)}/tags`, {
      method: "PUT",
      body: JSON.stringify({ tags }),
    });
    closeModal("userTagsModal");
    toast("User tags updated.");
    await refreshAll();
  });
}

export function renderGroups() {
  const tbody = document.getElementById("groupsTable");
  if (!tbody) return;
  if (!state.groups.length) {
    renderEmptyStateRow("groupsTable", 5, "No groups yet", "Create a group to organize users and include group claims in tokens.", "open-group-modal", "+ New Group");
    return;
  }
  tbody.innerHTML = state.groups.map((g) => {
    const count = typeof g.member_count === "number"
      ? g.member_count
      : state.users.filter((u) => (u.group_ids || []).includes(g.id)).length;
    return `
    <tr>
      <td><button type="button" class="link-btn" data-action="open-group-detail" data-group-id="${esc(g.id)}">${esc(g.name)}</button></td>
      <td>${esc(g.description || "-")}</td>
      <td><span class="badge badge-blue">${count}</span></td>
      <td><span class="copy-inline"><code>${esc(g.id)}</code></span></td>
      <td class="actions-col"><div class="btn-group">
        <button type="button" class="btn btn-secondary btn-sm" data-action="edit-group" data-group-id="${esc(g.id)}">Edit</button>
        <button type="button" class="btn btn-secondary btn-sm" data-action="open-group-detail" data-group-id="${esc(g.id)}">Details</button>
      </div></td>
    </tr>
  `;
  }).join("");
}

export function openGroupModal(groupId = null) {
  const existing = groupId ? state.groups.find((g) => g.id === groupId) : null;
  state.editingGroupId = existing ? existing.id : null;
  const titleEl = document.getElementById("groupModalTitle");
  const submitBtn = document.getElementById("groupSubmitBtn");
  if (existing) {
    if (titleEl) titleEl.textContent = `Edit Group: ${existing.name}`;
    if (submitBtn) submitBtn.textContent = "Save Group";
    document.getElementById("gName").value = existing.name || "";
    document.getElementById("gDesc").value = existing.description || "";
  } else {
    if (titleEl) titleEl.textContent = "Create Group";
    if (submitBtn) submitBtn.textContent = "Create Group";
    document.getElementById("gName").value = "";
    document.getElementById("gDesc").value = "";
  }
  openModal("groupModal");
}

export async function submitGroup(btn = null) {
  const name = document.getElementById("gName").value.trim();
  const description = document.getElementById("gDesc").value.trim() || null;
  if (!name) {
    toast("Group name is required.", true);
    return;
  }
  const targetBtn = btn || document.getElementById("groupSubmitBtn");
  await withButtonLoading(targetBtn, async () => {
    if (state.editingGroupId) {
      await api(`/groups/${encodeURIComponent(state.editingGroupId)}`, {
        method: "PUT",
        body: JSON.stringify({ name, description }),
      });
      toast("Group updated.");
    } else {
      await api("/groups", {
        method: "POST",
        body: JSON.stringify({ name, description }),
      });
      toast("Group created.");
    }
    state.editingGroupId = null;
    closeModal("groupModal");
    await refreshAll();
  });
}

export async function loadGroupMembers(groupId, signal = undefined) {
  renderTableSkeleton("gdMembersTable", 5, 3);
  const resp = await api(`/groups/${encodeURIComponent(groupId)}/members`, { signal });
  state.currentGroupMembers = resp || { group_id: groupId, user_ids: [], users: [] };
  return state.currentGroupMembers;
}

export async function searchGroupAvailableUsers(query = "") {
  state.gdUserSearch = String(query ?? "");
  const params = new URLSearchParams({ limit: "50", offset: "0" });
  if (state.gdUserSearch.trim()) {
    params.set("search", state.gdUserSearch.trim());
  }
  const users = await api(`/users?${params.toString()}`);
  state.gdAvailableUsers = Array.isArray(users) ? users : [];
  renderGroupDetailAvailableUsers();
}

export function onGroupDetailSearchInput(value) {
  state.gdUserSearch = String(value ?? "");
  if (gdSearchTimer) clearTimeout(gdSearchTimer);
  gdSearchTimer = setTimeout(() => {
    searchGroupAvailableUsers(state.gdUserSearch).catch((err) => showError(err));
  }, 200);
}

export async function openGroupDetail(groupId) {
  state.selectedDetailGroupId = groupId;
  state.currentGroupMembers = { group_id: groupId, user_ids: [], users: [] };
  state.gdUserSearch = "";
  const searchEl = document.getElementById("gdUserSearch");
  if (searchEl) searchEl.value = "";
  switchView("group-detail");
  try {
    await Promise.all([
      loadGroupMembers(groupId),
      searchGroupAvailableUsers(""),
    ]);
    renderGroupDetail();
  } catch (err) {
    showError(err);
  }
}

export function renderGroupDetail() {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  const memberPayload = state.currentGroupMembers?.group_id === group.id
    ? state.currentGroupMembers
    : null;
  const members = memberPayload
    ? (memberPayload.users || [])
    : state.users.filter((u) => (u.group_ids || []).includes(group.id));
  const totalCount = memberPayload
    ? (Array.isArray(memberPayload.user_ids) ? memberPayload.user_ids.length : members.length)
    : (typeof group.member_count === "number" ? group.member_count : members.length);

  document.getElementById("gdTitle").textContent = group.name;
  document.getElementById("gdSubtitle").textContent = group.description || "No description";
  const gdBcEl = document.getElementById("gdBreadcrumbCurrent");
  if (gdBcEl) gdBcEl.textContent = group.name;
  document.getElementById("gdMemberCountBadge").textContent = `${totalCount} member${totalCount === 1 ? "" : "s"}`;
  document.getElementById("gdMeta").innerHTML = `
    <dt>Group ID</dt><dd><code>${esc(group.id)}</code></dd>
    <dt>Name</dt><dd>${esc(group.name)}</dd>
    <dt>Description</dt><dd>${esc(group.description || "—")}</dd>
    <dt>Members</dt><dd>${totalCount}</dd>
  `;
  document.getElementById("gdMembersTable").innerHTML = members.length
    ? members.map((u) => `
      <tr data-user-id="${esc(u.id)}">
        <td><button type="button" class="link-btn" data-action="open-user-detail" data-user-id="${esc(u.id)}">${esc(u.email)}</button></td>
        <td>${esc(u.display_name || "-")}</td>
        <td><span class="badge ${u.enabled ? "badge-green" : "badge-slate"}">${u.enabled ? "Active" : "Disabled"}</span></td>
        <td><code>${esc(u.id)}</code></td>
        <td class="actions-col"><div class="btn-group">
          <button type="button" class="btn btn-secondary btn-sm" data-action="open-user-detail" data-user-id="${esc(u.id)}">View</button>
          <button type="button" class="btn btn-secondary btn-sm" data-action="remove-user-from-current-group" data-user-id="${esc(u.id)}">Remove</button>
        </div></td>
      </tr>
    `).join("")
    : `<tr><td colspan="5" class="subtitle" style="text-align:center;">No users in this group yet.</td></tr>`;
  renderGroupDetailAvailableUsers();
}

export function renderGroupDetailAvailableUsers() {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  const memberIds = new Set(
    state.currentGroupMembers?.group_id === group.id
      ? (state.currentGroupMembers.user_ids || [])
      : state.users.filter((u) => (u.group_ids || []).includes(group.id)).map((u) => u.id),
  );
  const q = (document.getElementById("gdUserSearch")?.value || state.gdUserSearch || "").toLowerCase();
  const candidates = state.gdAvailableUsers.length ? state.gdAvailableUsers : state.users;
  const available = candidates.filter((u) =>
    !memberIds.has(u.id) &&
    (!q || u.email.toLowerCase().includes(q) || (u.display_name || "").toLowerCase().includes(q))
  );
  const container = document.getElementById("gdAvailableUsers");
  if (!container) return;
  if (!available.length) {
    container.innerHTML = `<span class="subtitle">${q ? "No matching users available to add." : "All matching tenant users are already members of this group."}</span>`;
    return;
  }
  container.innerHTML = available.map((u) => `
    <label class="checkbox-item">
      <input type="checkbox" value="${esc(u.id)}" />
      <span>${esc(u.email)}${u.display_name ? ` <span class="subtitle">(${esc(u.display_name)})</span>` : ""}</span>
    </label>
  `).join("");
}

export async function addSelectedUsersToCurrentGroup(btn = null) {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  const selectedIds = Array.from(document.querySelectorAll("#gdAvailableUsers input[type=checkbox]:checked")).map((cb) => cb.value);
  if (!selectedIds.length) {
    toast("Select at least one user to add.", true);
    return;
  }
  await withButtonLoading(btn, async () => {
    await api(`/groups/${encodeURIComponent(group.id)}/members`, {
      method: "PATCH",
      body: JSON.stringify({ add_user_ids: selectedIds, remove_user_ids: [] }),
    });
    toast(`${selectedIds.length} user${selectedIds.length === 1 ? "" : "s"} added to ${group.name}.`);
    await loadGroupMembers(group.id);
    await refreshAll();
  });
}

export async function removeUserFromCurrentGroup(userId) {
  if (!state.selectedDetailGroupId) return;
  const group = state.groups.find((g) => g.id === state.selectedDetailGroupId);
  if (!group) return;
  await api(`/groups/${encodeURIComponent(group.id)}/members`, {
    method: "PATCH",
    body: JSON.stringify({ add_user_ids: [], remove_user_ids: [userId] }),
  });
  toast(`User removed from ${group.name}.`);
  await loadGroupMembers(group.id);
  await refreshAll();
}

export function openUserGroupsModal(userId) {
  const user = findUserLocally(userId);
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

export async function submitUserGroups(btn = null) {
  if (!state.editingUserGroupsId) return;
  const group_ids = Array.from(document.querySelectorAll("#ugList input[type=checkbox]:checked")).map((cb) => cb.value);
  await withButtonLoading(btn, async () => {
    await api(`/users/${encodeURIComponent(state.editingUserGroupsId)}/groups`, {
      method: "PUT",
      body: JSON.stringify({ group_ids }),
    });
    closeModal("userGroupsModal");
    toast("User groups updated.");
    await refreshAll();
  });
}

export function renderClientAssignmentsUsers() {
  const usersEl = document.getElementById("caUsersList");
  const summaryEl = document.getElementById("caAssignedUsersSummary");
  const candidates = state.caCandidateUsers.length ? state.caCandidateUsers : state.users;
  const visibleIds = new Set(candidates.map((u) => u.id));
  const selectedIds = state.editingClientAssignedUserIds;

  if (usersEl) {
    if (!candidates.length) {
      usersEl.innerHTML = `<span class="subtitle">No matching local users found.</span>`;
    } else {
      usersEl.innerHTML = candidates.map((u) => `
        <label class="checkbox-item">
          <input type="checkbox" value="${esc(u.id)}" ${selectedIds.has(u.id) ? "checked" : ""}
            data-action="toggle-client-assigned-user" data-user-id="${esc(u.id)}" /> ${esc(u.email)}
        </label>
      `).join("");
    }
  }

  if (summaryEl) {
    const outsideIds = Array.from(selectedIds).filter((id) => !visibleIds.has(id));
    if (!selectedIds.size) {
      summaryEl.innerHTML = `<span class="subtitle">No individual users selected.</span>`;
    } else if (!outsideIds.length) {
      summaryEl.innerHTML = `<span class="subtitle">${selectedIds.size} user${selectedIds.size === 1 ? "" : "s"} selected.</span>`;
    } else {
      summaryEl.innerHTML = `
        <div class="subtitle" style="margin-bottom:0.35rem;">
          ${selectedIds.size} user${selectedIds.size === 1 ? "" : "s"} selected (${outsideIds.length} outside current search/page — preserved on save).
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:0.35rem;">
          ${outsideIds.slice(0, 20).map((id) => `
            <span class="chip-item">
              <code>${esc(id)}</code>
              <button type="button" class="chip-remove" aria-label="Remove user ${esc(id)}"
                data-action="remove-client-assigned-user" data-user-id="${esc(id)}">&times;</button>
            </span>
          `).join("")}
          ${outsideIds.length > 20 ? `<span class="subtitle">+${outsideIds.length - 20} more</span>` : ""}
        </div>
      `;
    }
  }
}

export async function searchClientAssignmentUsers(query = "") {
  state.caUserSearch = String(query ?? "");
  const seq = ++caSearchSeq;
  if (caSearchAbortController) {
    caSearchAbortController.abort();
  }
  const controller = new AbortController();
  caSearchAbortController = controller;
  const params = new URLSearchParams({ limit: "50", offset: "0" });
  if (state.caUserSearch.trim()) {
    params.set("search", state.caUserSearch.trim());
  }
  try {
    const users = await api(`/users?${params.toString()}`, { signal: controller.signal });
    if (seq !== caSearchSeq) return;
    state.caCandidateUsers = Array.isArray(users) ? users : [];
    renderClientAssignmentsUsers();
  } catch (err) {
    if (isAbortError(err) || seq !== caSearchSeq) return;
    throw err;
  } finally {
    if (caSearchAbortController === controller) {
      caSearchAbortController = null;
    }
  }
}

export function onClientAssignmentsSearchInput(value) {
  state.caUserSearch = String(value ?? "");
  if (caSearchTimer) clearTimeout(caSearchTimer);
  caSearchTimer = setTimeout(() => {
    searchClientAssignmentUsers(state.caUserSearch).catch((err) => showError(err));
  }, 200);
}

export function toggleClientAssignedUser(userId, checked) {
  if (!userId) return;
  if (checked) state.editingClientAssignedUserIds.add(userId);
  else state.editingClientAssignedUserIds.delete(userId);
  renderClientAssignmentsUsers();
}

export function removeClientAssignedUser(userId) {
  if (!userId) return;
  state.editingClientAssignedUserIds.delete(userId);
  renderClientAssignmentsUsers();
}

export async function openClientAssignmentsModal(clientId) {
  state.editingClientAssignmentsId = clientId;
  state.caUserSearch = "";
  const searchEl = document.getElementById("caUserSearch");
  if (searchEl) searchEl.value = "";
  document.getElementById("caClientId").textContent = clientId;
  const current = await api(`/clients/${encodeURIComponent(clientId)}/assignments`);
  state.editingClientAssignedUserIds = new Set(current?.user_ids || []);
  const selectedGroups = new Set(current?.group_ids || []);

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

  try {
    await searchClientAssignmentUsers("");
  } catch {
    state.caCandidateUsers = [...state.users];
    renderClientAssignmentsUsers();
  }
  openModal("clientAssignmentsModal");
}

export function clearClientAssignments() {
  document.querySelectorAll("#caGroupsList input[type=checkbox], #caUsersList input[type=checkbox]")
    .forEach((cb) => { cb.checked = false; });
  state.editingClientAssignedUserIds.clear();
  renderClientAssignmentsUsers();
}

export async function submitClientAssignments(btn = null) {
  if (!state.editingClientAssignmentsId) return;
  const group_ids = Array.from(document.querySelectorAll("#caGroupsList input[type=checkbox]:checked")).map((cb) => cb.value);
  const user_ids = Array.from(state.editingClientAssignedUserIds);
  await withButtonLoading(btn, async () => {
    await api(`/clients/${encodeURIComponent(state.editingClientAssignmentsId)}/assignments`, {
      method: "PUT",
      body: JSON.stringify({ user_ids, group_ids }),
    });
    closeModal("clientAssignmentsModal");
    toast("Client access assignments updated.");
  });
}
