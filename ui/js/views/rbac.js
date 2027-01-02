import { api } from "/js/api.js";
import { esc, toast } from "/js/dom.js";
import { closeModal, confirmDestructiveAction, openModal } from "/js/modal.js";
import { state } from "/js/state.js";

/**
 * Parses comma- or newline-delimited `source_value=group_name` lines into an object map.
 */
export function parseGroupValueMapping(raw) {
  const out = {};
  if (!raw || typeof raw !== "string") return out;
  for (const line of raw.split(/\n+/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

/**
 * Formats a `group_value_mapping` object into `source=group` lines.
 */
export function formatGroupValueMapping(map) {
  if (!map || typeof map !== "object") return "";
  return Object.entries(map)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

/**
 * Parses JSON or newline-delimited `claim=value->role` role mapping rules.
 */
export function parseRoleMappingRules(raw) {
  if (!raw || typeof raw !== "string" || !raw.trim()) return [];
  const trimmed = raw.trim();
  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed);
    if (!Array.isArray(parsed)) throw new Error("Role mapping rules must be an array");
    return parsed
      .map((r) => ({
        source_claim: String(r?.source_claim || "").trim(),
        match_value: String(r?.match_value || "").trim(),
        target_role_name: String(r?.target_role_name || "").trim(),
      }))
      .filter((r) => r.source_claim && r.match_value && r.target_role_name);
  }
  const out = [];
  for (const line of trimmed.split(/\n+/)) {
    const part = line.trim();
    if (!part) continue;
    const arrow = part.indexOf("->");
    const eq = part.indexOf("=");
    if (eq <= 0 || arrow <= eq) {
      throw new Error(`Invalid rule "${part}". Use claim=value->role_name or a JSON array.`);
    }
    const source_claim = part.slice(0, eq).trim();
    const match_value = part.slice(eq + 1, arrow).trim();
    const target_role_name = part.slice(arrow + 2).trim();
    if (source_claim && match_value && target_role_name) {
      out.push({ source_claim, match_value, target_role_name });
    }
  }
  return out;
}

/**
 * Formats `role_mapping_rules` into `claim=value->role` lines.
 */
export function formatRoleMappingRules(rules) {
  if (!Array.isArray(rules) || !rules.length) return "";
  return rules
    .map((r) => `${r.source_claim}=${r.match_value}->${r.target_role_name}`)
    .join("\n");
}

/**
 * Builds query string for `/admin/users/{id}/effective-access`.
 */
export function buildEffectiveAccessQuery({ clientId, organization, resource, scope } = {}) {
  const params = new URLSearchParams();
  if (clientId && clientId.trim()) params.set("client_id", clientId.trim());
  if (organization && organization.trim()) params.set("organization", organization.trim());
  if (resource && resource.trim()) params.set("resource", resource.trim());
  if (scope && scope.trim()) params.set("scope", scope.trim());
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

/**
 * Formats a role scope badge descriptor.
 */
export function formatRoleScopeBadge(role) {
  if (role?.client_id) {
    return { className: "badge-blue", label: `client: ${role.client_id}` };
  }
  if (role?.is_system) {
    return { className: "badge-amber", label: "system" };
  }
  return { className: "badge-slate", label: "tenant" };
}

export function selectRbacTab(tab) {
  const active = tab || "roles";
  document.querySelectorAll("[data-rbac-tab]").forEach((btn) => {
    const isMatch = btn.dataset.rbacTab === active;
    btn.classList.toggle("active", isMatch);
    btn.setAttribute("aria-selected", isMatch ? "true" : "false");
  });
  document.querySelectorAll("[data-rbac-panel]").forEach((panel) => {
    panel.classList.toggle("hidden", panel.dataset.rbacPanel !== active);
  });
  if (active === "simulator") {
    populateRbacSimulatorSelects();
  }
}

export async function loadRbac() {
  try {
    const [roles, permissions] = await Promise.all([
      api("/roles"),
      api("/permissions"),
    ]);
    state.roles = Array.isArray(roles) ? roles : [];
    state.permissions = Array.isArray(permissions) ? permissions : [];
    renderRbac();
  } catch (err) {
    toast(err.message || "Failed to load RBAC catalog", "error");
  }
}

export function renderRbac() {
  renderRolesTable();
  renderPermissionsTable();
  populateRbacSimulatorSelects();
}

function renderRolesTable() {
  const tbody = document.getElementById("rbacRolesTable");
  if (!tbody) return;
  const rows = state.roles || [];
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No roles defined yet. Create a tenant- or client-scoped role to begin.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map((r) => {
      const badge = formatRoleScopeBadge(r);
      const delDisabled = r.is_system ? "disabled" : "";
      return `<tr>
        <td>
          <strong>${esc(r.name)}</strong>
          ${r.display_name ? `<div class="text-xs text-muted">${esc(r.display_name)}</div>` : ""}
        </td>
        <td><span class="badge ${badge.className}">${esc(badge.label)}</span></td>
        <td class="text-sm text-muted">${esc(r.description || "—")}</td>
        <td class="actions-col">
          <button type="button" class="btn btn-secondary btn-sm" data-action="open-role-perms-modal" data-id="${esc(r.id)}">Permissions</button>
          <button type="button" class="btn btn-secondary btn-sm" data-action="edit-role" data-id="${esc(r.id)}" ${delDisabled}>Edit</button>
          <button type="button" class="btn btn-danger btn-sm" data-action="delete-role" data-id="${esc(r.id)}" data-name="${esc(r.name)}" ${delDisabled}>Delete</button>
        </td>
      </tr>`;
    })
    .join("");
}

function renderPermissionsTable() {
  const tbody = document.getElementById("rbacPermissionsTable");
  if (!tbody) return;
  const filter = document.getElementById("rbacPermResourceFilter")?.value || "";
  const rows = (state.permissions || []).filter((p) => {
    if (!filter) return true;
    if (filter === "__global__") return !p.resource_id;
    return p.resource_id === filter;
  });
  const filterSel = document.getElementById("rbacPermResourceFilter");
  if (filterSel) {
    const prev = filterSel.value;
    const opts = [
      `<option value="">All resources</option>`,
      `<option value="__global__">Tenant-global (no resource)</option>`,
      ...(state.resources || []).map(
        (res) => `<option value="${esc(res.id)}">${esc(res.identifier)}</option>`,
      ),
    ];
    filterSel.innerHTML = opts.join("");
    filterSel.value = prev;
  }
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No permissions match the current filter.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map((p) => {
      const scopeLabel = p.resource_identifier || "tenant-global";
      const badgeCls = p.resource_identifier ? "badge-blue" : "badge-slate";
      return `<tr>
        <td><code>${esc(p.name)}</code>${p.is_system ? ` <span class="badge badge-amber">system</span>` : ""}</td>
        <td><span class="badge ${badgeCls}">${esc(scopeLabel)}</span></td>
        <td class="text-sm text-muted">${esc(p.description || "—")}</td>
        <td class="actions-col">
          <button type="button" class="btn btn-danger btn-sm" data-action="delete-permission" data-id="${esc(p.id)}" data-name="${esc(p.name)}" ${p.is_system ? "disabled" : ""}>Delete</button>
        </td>
      </tr>`;
    })
    .join("");
}

function populateRbacSimulatorSelects() {
  const userSel = document.getElementById("rbacSimUser");
  if (userSel) {
    const prev = userSel.value;
    userSel.innerHTML = (state.users || [])
      .map((u) => `<option value="${esc(u.id)}">${esc(u.email)}</option>`)
      .join("");
    if (prev) userSel.value = prev;
  }
  const clientSel = document.getElementById("rbacSimClient");
  if (clientSel) {
    const prev = clientSel.value;
    clientSel.innerHTML = [
      `<option value="">(any / none)</option>`,
      ...(state.clients || []).map(
        (c) => `<option value="${esc(c.id)}">${esc(c.id)} — ${esc(c.name || "")}</option>`,
      ),
    ].join("");
    if (prev) clientSel.value = prev;
  }
  const permResSel = document.getElementById("rbacPermResource");
  if (permResSel) {
    const prev = permResSel.value;
    permResSel.innerHTML = [
      `<option value="">Tenant-global (platform)</option>`,
      ...(state.resources || []).map(
        (r) => `<option value="${esc(r.id)}">${esc(r.identifier)}</option>`,
      ),
    ].join("");
    if (prev) permResSel.value = prev;
  }
  const roleClientSel = document.getElementById("rbacRoleClient");
  if (roleClientSel) {
    const prev = roleClientSel.value;
    roleClientSel.innerHTML = [
      `<option value="">Tenant-scoped (all clients)</option>`,
      ...(state.clients || []).map(
        (c) => `<option value="${esc(c.id)}">${esc(c.id)}</option>`,
      ),
    ].join("");
    if (prev) roleClientSel.value = prev;
  }
}

export function openRoleModal(existing = null) {
  state.editingRoleId = existing ? existing.id : null;
  document.getElementById("rbacRoleModalTitle").textContent = existing
    ? `Edit Role: ${existing.name}`
    : "Create Role";
  const nameEl = document.getElementById("rbacRoleName");
  nameEl.value = existing ? existing.name : "";
  nameEl.disabled = Boolean(existing);
  const clientEl = document.getElementById("rbacRoleClient");
  populateRbacSimulatorSelects();
  clientEl.value = existing?.client_id || "";
  clientEl.disabled = Boolean(existing);
  document.getElementById("rbacRoleDisplayName").value = existing?.display_name || "";
  document.getElementById("rbacRoleDescription").value = existing?.description || "";
  openModal("rbacRoleModal");
}

export function editRoleById(id) {
  const role = (state.roles || []).find((r) => r.id === id);
  if (role) openRoleModal(role);
}

export async function submitRoleForm() {
  const display_name = document.getElementById("rbacRoleDisplayName").value.trim();
  const description = document.getElementById("rbacRoleDescription").value.trim();
  try {
    if (state.editingRoleId) {
      await api(`/roles/${encodeURIComponent(state.editingRoleId)}`, {
        method: "PATCH",
        body: JSON.stringify({ display_name, description }),
      });
      toast("Role updated.");
    } else {
      const name = document.getElementById("rbacRoleName").value.trim();
      const client_id = document.getElementById("rbacRoleClient").value || null;
      if (!name) {
        toast("Role name is required.", "error");
        return;
      }
      await api("/roles", {
        method: "POST",
        body: JSON.stringify({ name, display_name, description, client_id }),
      });
      toast("Role created.");
    }
    closeModal("rbacRoleModal");
    await loadRbac();
  } catch (err) {
    toast(err.message || "Failed to save role", "error");
  }
}

export async function deleteRoleById(id, name) {
  const ok = await confirmDestructiveAction({
    title: "Delete Role",
    message: `Delete role "${name}" and remove all assignments?`,
    confirmLabel: "Delete Role",
  });
  if (!ok) return;
  try {
    await api(`/roles/${encodeURIComponent(id)}`, { method: "DELETE" });
    toast("Role deleted.");
    await loadRbac();
  } catch (err) {
    toast(err.message || "Failed to delete role", "error");
  }
}

export function openPermissionModal() {
  populateRbacSimulatorSelects();
  document.getElementById("rbacPermName").value = "";
  document.getElementById("rbacPermResource").value = "";
  document.getElementById("rbacPermDescription").value = "";
  openModal("rbacPermModal");
}

export async function submitPermissionForm() {
  const name = document.getElementById("rbacPermName").value.trim();
  const resource_id = document.getElementById("rbacPermResource").value || null;
  const description = document.getElementById("rbacPermDescription").value.trim();
  if (!name) {
    toast("Permission name is required.", "error");
    return;
  }
  try {
    await api("/permissions", {
      method: "POST",
      body: JSON.stringify({ name, resource_id, description }),
    });
    closeModal("rbacPermModal");
    toast("Permission created.");
    await loadRbac();
  } catch (err) {
    toast(err.message || "Failed to create permission", "error");
  }
}

export async function deletePermissionById(id, name) {
  const ok = await confirmDestructiveAction({
    title: "Delete Permission",
    message: `Delete permission "${name}" and detach it from all roles?`,
    confirmLabel: "Delete Permission",
  });
  if (!ok) return;
  try {
    await api(`/permissions/${encodeURIComponent(id)}`, { method: "DELETE" });
    toast("Permission deleted.");
    await loadRbac();
  } catch (err) {
    toast(err.message || "Failed to delete permission", "error");
  }
}

export async function openRolePermsModal(roleId) {
  state.editingRolePermsId = roleId;
  const role = (state.roles || []).find((r) => r.id === roleId);
  document.getElementById("rbacRolePermsTitle").textContent = `Permissions for Role: ${role?.name || roleId}`;
  try {
    const attached = await api(`/roles/${encodeURIComponent(roleId)}/permissions`);
    const selected = new Set((attached || []).map((p) => p.id));
    const listEl = document.getElementById("rbacRolePermsList");
    if (!(state.permissions || []).length) {
      listEl.innerHTML = `<div class="text-muted text-sm">No permissions defined yet.</div>`;
    } else {
      listEl.innerHTML = (state.permissions || [])
        .map((p) => {
          const checked = selected.has(p.id) ? "checked" : "";
          const scope = p.resource_identifier ? ` (${p.resource_identifier})` : " (tenant-global)";
          return `<label class="checkbox-item">
            <input type="checkbox" class="rbac-role-perm-cb" value="${esc(p.id)}" ${checked} />
            <span><code>${esc(p.name)}</code><span class="text-xs text-muted">${esc(scope)}</span></span>
          </label>`;
        })
        .join("");
    }
    openModal("rbacRolePermsModal");
  } catch (err) {
    toast(err.message || "Failed to load role permissions", "error");
  }
}

export async function submitRolePermsForm() {
  if (!state.editingRolePermsId) return;
  const ids = Array.from(document.querySelectorAll(".rbac-role-perm-cb:checked")).map((el) => el.value);
  try {
    await api(`/roles/${encodeURIComponent(state.editingRolePermsId)}/permissions`, {
      method: "PUT",
      body: JSON.stringify({ permission_ids: ids }),
    });
    closeModal("rbacRolePermsModal");
    toast("Role permissions updated.");
  } catch (err) {
    toast(err.message || "Failed to update role permissions", "error");
  }
}

export async function runEffectiveAccessSim() {
  const userId = document.getElementById("rbacSimUser")?.value;
  const out = document.getElementById("rbacSimOutput");
  if (!userId || !out) return;
  const qs = buildEffectiveAccessQuery({
    clientId: document.getElementById("rbacSimClient")?.value || "",
    organization: document.getElementById("rbacSimOrg")?.value || "",
    resource: document.getElementById("rbacSimResource")?.value || "",
    scope: document.getElementById("rbacSimScope")?.value || "",
  });
  try {
    const res = await api(`/users/${encodeURIComponent(userId)}/effective-access${qs}`);
    const renderBadges = (arr, cls) =>
      arr && arr.length
        ? arr.map((x) => `<span class="badge ${cls}">${esc(x)}</span>`).join(" ")
        : `<span class="text-muted text-sm">None</span>`;
    out.innerHTML = `
      <div class="card mt-3">
        <div class="mb-2"><strong>Tenant / Org Roles (<code>roles</code>):</strong> ${renderBadges(res.roles, "badge-blue")}</div>
        <div class="mb-2"><strong>Client Roles (<code>client_roles</code>):</strong> ${renderBadges(res.client_roles, "badge-slate")}</div>
        <div class="mb-2"><strong>Effective Permissions (<code>permissions</code>):</strong> ${renderBadges(res.permissions, "badge-green")}</div>
        ${res.overage ? `<div class="badge badge-amber">Truncated (rbac_overage = true)</div>` : ""}
      </div>
    `;
  } catch (err) {
    out.innerHTML = `<div class="field-error mt-2">${esc(err.message || "Simulation failed")}</div>`;
  }
}

/**
 * Filters roles eligible for assignment to the given subject.
 * Client M2M assignments may only reference tenant-scoped roles or roles scoped to that client.
 */
export function filterAssignableRoles(roles, subjectKind, subjectId) {
  const list = Array.isArray(roles) ? roles : [];
  if (subjectKind !== "client") return list;
  return list.filter((r) => !r?.client_id || r.client_id === subjectId);
}

/**
 * Returns the set of role IDs currently assigned for the given organization scope
 * (`""` / `null` for tenant-wide assignments).
 */
export function selectedRoleIdsForOrg(assignments, subjectKind, orgId) {
  const list = Array.isArray(assignments) ? assignments : [];
  const normalizedOrg = orgId && typeof orgId === "string" ? orgId.trim() : "";
  return new Set(
    list
      .filter((a) => {
        if (subjectKind === "client") return true;
        return normalizedOrg ? a?.organization_id === normalizedOrg : !a?.organization_id;
      })
      .map((a) => (a?.role ? a.role.id : a?.id))
      .filter(Boolean),
  );
}

function renderAssignRolesChecklist() {
  const target = state.assignRolesTarget;
  const listEl = document.getElementById("rbacAssignRolesList");
  if (!target || !listEl) return;
  const orgId = document.getElementById("rbacAssignRolesOrg")?.value || "";
  const assignedSet = selectedRoleIdsForOrg(state.assignRolesExisting, target.kind, orgId);
  const candidates = filterAssignableRoles(state.roles, target.kind, target.id);
  listEl.innerHTML = candidates.length
    ? candidates
        .map((r) => {
          const badge = formatRoleScopeBadge(r);
          return `<label class="checkbox-item">
            <input type="checkbox" class="rbac-assign-role-cb" value="${esc(r.id)}" ${assignedSet.has(r.id) ? "checked" : ""} />
            <span><strong>${esc(r.name)}</strong> <span class="badge ${badge.className}">${esc(badge.label)}</span></span>
          </label>`;
        })
        .join("")
    : `<div class="text-muted text-sm">No eligible roles defined yet.</div>`;
}

export async function openAssignRolesModal(subjectKind, subjectId, label) {
  state.assignRolesTarget = { kind: subjectKind, id: subjectId };
  state.assignRolesExisting = [];
  document.getElementById("rbacAssignRolesTitle").textContent = `Assign Roles: ${label || subjectId}`;
  const orgWrap = document.getElementById("rbacAssignRolesOrgWrap");
  if (orgWrap) orgWrap.style.display = subjectKind === "client" ? "none" : "block";
  const orgEl = document.getElementById("rbacAssignRolesOrg");
  if (orgEl) {
    orgEl.value = "";
    orgEl.oninput = () => renderAssignRolesChecklist();
  }
  try {
    if (!(state.roles || []).length) {
      const roles = await api("/roles");
      state.roles = Array.isArray(roles) ? roles : [];
    }
    const endpoint =
      subjectKind === "user"
        ? `/users/${encodeURIComponent(subjectId)}/roles`
        : subjectKind === "group"
          ? `/groups/${encodeURIComponent(subjectId)}/roles`
          : `/clients/${encodeURIComponent(subjectId)}/roles`;
    const assigned = await api(endpoint);
    state.assignRolesExisting = Array.isArray(assigned) ? assigned : [];
    renderAssignRolesChecklist();
    openModal("rbacAssignRolesModal");
  } catch (err) {
    toast(err.message || "Failed to load assigned roles", "error");
  }
}

export async function submitAssignRolesForm() {
  const target = state.assignRolesTarget;
  if (!target) return;
  const role_ids = Array.from(document.querySelectorAll(".rbac-assign-role-cb:checked")).map((el) => el.value);
  const orgId = document.getElementById("rbacAssignRolesOrg")?.value.trim() || null;
  const endpoint =
    target.kind === "user"
      ? `/users/${encodeURIComponent(target.id)}/roles`
      : target.kind === "group"
        ? `/groups/${encodeURIComponent(target.id)}/roles`
        : `/clients/${encodeURIComponent(target.id)}/roles`;
  const payload = target.kind === "client"
    ? { role_ids }
    : { role_ids, organization_id: orgId };
  try {
    await api(endpoint, { method: "PUT", body: JSON.stringify(payload) });
    closeModal("rbacAssignRolesModal");
    toast("Role assignments updated.");
  } catch (err) {
    toast(err.message || "Failed to assign roles", "error");
  }
}
