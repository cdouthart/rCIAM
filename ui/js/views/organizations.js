import { api } from "/js/api.js";
import { esc, formatIsoTimestampText, toast } from "/js/dom.js";
import { closeModal, confirmDestructiveAction, openModal } from "/js/modal.js";
import { switchView } from "/js/nav.js";
import { state } from "/js/state.js";

/**
 * Splits comma- or newline-delimited email domains into unique lowercase entries.
 */
export function parseVerifiedDomains(raw) {
  if (!raw || typeof raw !== "string") return [];
  const seen = new Set();
  const out = [];
  for (const part of raw.split(/[\n,]+/)) {
    const d = part.trim().replace(/\.+$/, "").toLowerCase();
    if (!d || seen.has(d)) continue;
    seen.add(d);
    out.push(d);
  }
  return out;
}

/**
 * Splits comma- or newline-delimited organization role names into unique trimmed entries.
 */
export function parseOrgRoles(raw) {
  if (!raw || typeof raw !== "string") return [];
  const seen = new Set();
  const out = [];
  for (const part of raw.split(/[\n,]+/)) {
    const r = part.trim();
    if (!r || seen.has(r)) continue;
    seen.add(r);
    out.push(r);
  }
  return out;
}

/**
 * Builds a partial branding_override object containing only non-empty fields,
 * returning null when all fields are empty.
 */
export function buildBrandingOverridePayload(fields = {}) {
  const out = {};
  const keys = [
    "display_name",
    "logo_url",
    "tagline",
    "primary_color",
    "accent_color",
    "color_mode",
    "layout",
  ];
  for (const k of keys) {
    const val = typeof fields[k] === "string" ? fields[k].trim() : "";
    if (val) out[k] = val;
  }
  return Object.keys(out).length ? out : null;
}

/**
 * Maps an invitation status string to badge class and display label.
 */
export function formatInvitationStatusBadge(status) {
  switch (status) {
    case "accepted":
      return { className: "badge-green", label: "accepted" };
    case "revoked":
      return { className: "badge-red", label: "revoked" };
    case "expired":
      return { className: "badge-amber", label: "expired" };
    default:
      return { className: "badge-blue", label: status || "pending" };
  }
}

let orgsLoadSeq = 0;

function showInvitationTokenBanner(token, acceptUrl, emailSent) {
  state.lastOrgInvitationToken = token;
  state.lastOrgInvitationUrl = acceptUrl;
  const banner = document.getElementById("orgInviteSecretBanner");
  const tokenEl = document.getElementById("orgInviteSecretToken");
  const urlEl = document.getElementById("orgInviteSecretUrl");
  const noteEl = document.getElementById("orgInviteSecretNote");
  if (tokenEl) tokenEl.textContent = token;
  if (urlEl) urlEl.textContent = acceptUrl;
  if (noteEl) {
    noteEl.textContent = emailSent
      ? "Invitation email sent. Copy this token now — it will not be shown again."
      : "Copy this invitation token/URL now — it will not be shown again.";
  }
  banner?.classList.remove("hidden");
}

export function dismissOrgInviteBanner() {
  state.lastOrgInvitationToken = null;
  state.lastOrgInvitationUrl = null;
  const banner = document.getElementById("orgInviteSecretBanner");
  const tokenEl = document.getElementById("orgInviteSecretToken");
  const urlEl = document.getElementById("orgInviteSecretUrl");
  if (tokenEl) tokenEl.textContent = "";
  if (urlEl) urlEl.textContent = "";
  banner?.classList.add("hidden");
}

export function copyOrgInviteUrl() {
  const url = state.lastOrgInvitationUrl || "";
  if (!url) return;
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(url).then(
      () => toast("Invitation URL copied to clipboard."),
      () => toast("Unable to copy invitation URL.", true),
    );
  } else {
    toast("Copy not available in this browser.", true);
  }
}

export async function loadOrganizations() {
  const seq = ++orgsLoadSeq;
  const search = (document.getElementById("orgSearch")?.value || "").trim();
  const qs = search ? `?q=${encodeURIComponent(search)}` : "";
  try {
    const items = await api(`/organizations${qs}`);
    if (seq !== orgsLoadSeq) return;
    state.organizations = Array.isArray(items) ? items : [];
    renderOrganizations();
  } catch (err) {
    if (seq !== orgsLoadSeq) return;
    toast(`Failed to load organizations: ${err.message}`, true);
  }
}

export function renderOrganizations() {
  const tbody = document.getElementById("organizationsTable");
  if (!tbody) return;
  const items = state.organizations || [];
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="text-muted">No organizations configured for this tenant.</td></tr>`;
    return;
  }
  tbody.innerHTML = items
    .map((org) => {
      const domains = (org.verified_domains || []).length
        ? org.verified_domains.map((d) => `<span class="badge badge-slate">${esc(d)}</span>`).join(" ")
        : `<span class="text-muted text-xs">None</span>`;
      const statusBadge = org.enabled
        ? `<span class="badge badge-green">Enabled</span>`
        : `<span class="badge badge-red">Disabled</span>`;
      const brandBadge = org.branding_override
        ? ` <span class="badge badge-blue">Custom Branding</span>`
        : "";
      return `<tr>
        <td><div class="font-semibold">${esc(org.display_name)}${brandBadge}</div><div class="text-xs text-muted"><code>${esc(org.slug)}</code></div></td>
        <td>${domains}</td>
        <td>${statusBadge}</td>
        <td class="actions-col">
          <button type="button" class="btn btn-secondary btn-sm" data-action="open-org-detail" data-id="${esc(org.id)}">Manage</button>
          <button type="button" class="btn btn-secondary btn-sm" data-action="edit-org" data-id="${esc(org.id)}">Edit</button>
          <button type="button" class="btn btn-danger btn-sm" data-action="delete-org" data-id="${esc(org.id)}" data-slug="${esc(org.slug)}">Delete</button>
        </td>
      </tr>`;
    })
    .join("");
}

export function openOrgModal(existing = null) {
  state.editingOrgId = existing ? existing.id : null;
  document.getElementById("orgModalTitle").textContent = existing
    ? `Edit Organization: ${existing.slug}`
    : "New Organization";
  document.getElementById("orgSlug").value = existing?.slug || "";
  document.getElementById("orgDisplayName").value = existing?.display_name || "";
  document.getElementById("orgVerifiedDomains").value = (existing?.verified_domains || []).join(", ");
  document.getElementById("orgEnabled").checked = existing ? Boolean(existing.enabled) : true;
  document.getElementById("orgMetadata").value = existing?.metadata && Object.keys(existing.metadata).length
    ? JSON.stringify(existing.metadata, null, 2)
    : "";
  const ov = existing?.branding_override || {};
  document.getElementById("orgBrandDisplayName").value = ov.display_name || "";
  document.getElementById("orgBrandLogoUrl").value = ov.logo_url || "";
  document.getElementById("orgBrandTagline").value = ov.tagline || "";
  document.getElementById("orgBrandPrimaryColor").value = ov.primary_color || "";
  document.getElementById("orgBrandAccentColor").value = ov.accent_color || "";
  document.getElementById("orgBrandColorMode").value = ov.color_mode || "";
  document.getElementById("orgBrandLayout").value = ov.layout || "";
  const errEl = document.getElementById("orgModalError");
  if (errEl) {
    errEl.textContent = "";
    errEl.classList.add("hidden");
  }
  openModal("orgModal");
}

export function editOrgById(id) {
  const found = (state.organizations || []).find((o) => o.id === id)
    || (state.currentOrgDetail?.id === id ? state.currentOrgDetail : null);
  if (found) openOrgModal(found);
}

export async function submitOrgForm() {
  const errEl = document.getElementById("orgModalError");
  const showErr = (msg) => {
    if (errEl) {
      errEl.textContent = msg;
      errEl.classList.remove("hidden");
    } else {
      toast(msg, true);
    }
  };
  const slug = document.getElementById("orgSlug").value.trim().toLowerCase();
  const displayName = document.getElementById("orgDisplayName").value.trim();
  if (!slug || !displayName) {
    showErr("Slug and Display Name are required.");
    return;
  }
  const metaRaw = document.getElementById("orgMetadata").value.trim();
  let metadata = {};
  if (metaRaw) {
    try {
      metadata = JSON.parse(metaRaw);
      if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
        showErr("Metadata must be a JSON object.");
        return;
      }
    } catch (e) {
      showErr(`Invalid metadata JSON: ${e.message}`);
      return;
    }
  }
  const brandingOverride = buildBrandingOverridePayload({
    display_name: document.getElementById("orgBrandDisplayName").value,
    logo_url: document.getElementById("orgBrandLogoUrl").value,
    tagline: document.getElementById("orgBrandTagline").value,
    primary_color: document.getElementById("orgBrandPrimaryColor").value,
    accent_color: document.getElementById("orgBrandAccentColor").value,
    color_mode: document.getElementById("orgBrandColorMode").value,
    layout: document.getElementById("orgBrandLayout").value,
  });
  const payload = {
    slug,
    display_name: displayName,
    verified_domains: parseVerifiedDomains(document.getElementById("orgVerifiedDomains").value),
    branding_override: brandingOverride,
    metadata,
    enabled: document.getElementById("orgEnabled").checked,
  };
  try {
    if (state.editingOrgId) {
      await api(`/organizations/${encodeURIComponent(state.editingOrgId)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      toast("Organization updated.");
    } else {
      await api("/organizations", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      toast("Organization created.");
    }
    closeModal("orgModal");
    await loadOrganizations();
    if (state.selectedOrgId && state.activeView === "organization-detail") {
      await openOrgDetail(state.selectedOrgId);
    }
  } catch (err) {
    showErr(err.message);
  }
}

export async function deleteOrgById(id, slug = "") {
  const confirmed = await confirmDestructiveAction({
    title: `Delete organization "${slug || id}"?`,
    message: "This removes all memberships, IdP bindings, and pending invitations for this organization.",
    confirmLabel: "Delete Organization",
  });
  if (!confirmed) return;
  try {
    await api(`/organizations/${encodeURIComponent(id)}`, { method: "DELETE" });
    toast("Organization deleted.");
    if (state.selectedOrgId === id) {
      state.selectedOrgId = null;
      state.currentOrgDetail = null;
      switchView("organizations");
    }
    await loadOrganizations();
  } catch (err) {
    toast(`Failed to delete organization: ${err.message}`, true);
  }
}

export async function openOrgDetail(orgId) {
  state.selectedOrgId = orgId;
  switchView("organization-detail", { param: orgId });
  dismissOrgInviteBanner();
  try {
    const [org, membersPage, idpBindings, invitations, tenantUsers, tenantIdps] = await Promise.all([
      api(`/organizations/${encodeURIComponent(orgId)}`),
      api(`/organizations/${encodeURIComponent(orgId)}/members?limit=200`),
      api(`/organizations/${encodeURIComponent(orgId)}/idps`),
      api(`/organizations/${encodeURIComponent(orgId)}/invitations`),
      api("/users?limit=200").catch(() => ({ items: [] })),
      api("/idps").catch(() => []),
    ]);
    state.currentOrgDetail = org;
    state.orgMembers = membersPage?.items || [];
    state.orgIdpBindings = Array.isArray(idpBindings) ? idpBindings : [];
    state.orgInvitations = Array.isArray(invitations) ? invitations : [];

    document.getElementById("odBreadcrumbCurrent").textContent = org.display_name;
    document.getElementById("odTitle").textContent = org.display_name;
    const domainsText = (org.verified_domains || []).length
      ? org.verified_domains.join(", ")
      : "No verified domains";
    document.getElementById("odSubtitle").textContent = `${org.slug} · ${domainsText} · ${org.enabled ? "Enabled" : "Disabled"}`;

    const userSelect = document.getElementById("odAddMemberUser");
    if (userSelect) {
      const users = Array.isArray(tenantUsers?.items) ? tenantUsers.items : (Array.isArray(tenantUsers) ? tenantUsers : []);
      userSelect.innerHTML = users
        .map((u) => `<option value="${esc(u.id)}">${esc(u.email)}${u.display_name ? ` (${esc(u.display_name)})` : ""}</option>`)
        .join("");
    }
    const idpSelect = document.getElementById("odBindIdpSelect");
    if (idpSelect) {
      const idps = Array.isArray(tenantIdps) ? tenantIdps : [];
      idpSelect.innerHTML = idps.length
        ? idps.map((i) => `<option value="${esc(i.id)}">${esc(i.display_name)} (${esc(i.slug)})</option>`).join("")
        : `<option value="">No IdPs configured</option>`;
    }

    renderOrgMembers();
    renderOrgIdps();
    renderOrgInvitations();
  } catch (err) {
    toast(`Failed to load organization details: ${err.message}`, true);
  }
}

function renderOrgMembers() {
  const tbody = document.getElementById("odMembersTable");
  if (!tbody) return;
  const members = state.orgMembers || [];
  if (!members.length) {
    tbody.innerHTML = `<tr><td colspan="3" class="text-muted">No members in this organization yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = members
    .map((m) => {
      const rolesHtml = (m.roles || []).length
        ? m.roles.map((r) => `<span class="badge badge-slate">${esc(r)}</span>`).join(" ")
        : `<span class="text-muted text-xs">member</span>`;
      return `<tr>
        <td><div class="font-semibold">${esc(m.email)}</div><div class="text-xs text-muted">${esc(m.display_name || m.user_id)}</div></td>
        <td>${rolesHtml}</td>
        <td class="actions-col">
          <button type="button" class="btn btn-danger btn-sm" data-action="remove-org-member" data-user-id="${esc(m.user_id)}">Remove</button>
        </td>
      </tr>`;
    })
    .join("");
}

function renderOrgIdps() {
  const tbody = document.getElementById("odIdpsTable");
  if (!tbody) return;
  const bindings = state.orgIdpBindings || [];
  if (!bindings.length) {
    tbody.innerHTML = `<tr><td colspan="3" class="text-muted">No identity providers bound to this organization.</td></tr>`;
    return;
  }
  tbody.innerHTML = bindings
    .map((b) => {
      const auto = b.auto_redirect
        ? `<span class="badge badge-green">Auto-Redirect</span>`
        : `<span class="badge badge-slate">Manual</span>`;
      const enabled = b.idp_enabled ? "" : ` <span class="badge badge-red">Disabled</span>`;
      return `<tr>
        <td><div class="font-semibold">${esc(b.idp_display_name)}${enabled}</div><div class="text-xs text-muted"><code>${esc(b.idp_slug)}</code></div></td>
        <td>${auto}</td>
        <td class="actions-col">
          <button type="button" class="btn btn-danger btn-sm" data-action="unbind-org-idp" data-idp-id="${esc(b.idp_id)}">Unbind</button>
        </td>
      </tr>`;
    })
    .join("");
}

function renderOrgInvitations() {
  const tbody = document.getElementById("odInvitationsTable");
  if (!tbody) return;
  const invs = state.orgInvitations || [];
  if (!invs.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="text-muted">No invitations created yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = invs
    .map((inv) => {
      const badge = formatInvitationStatusBadge(inv.status);
      const roles = (inv.roles || []).join(", ") || "—";
      const revokeBtn = inv.status === "pending"
        ? `<button type="button" class="btn btn-danger btn-sm" data-action="revoke-org-invitation" data-invitation-id="${esc(inv.id)}">Revoke</button>`
        : "";
      return `<tr>
        <td>${esc(inv.email)}</td>
        <td>${esc(roles)}</td>
        <td><span class="badge ${badge.className}">${esc(badge.label)}</span></td>
        <td class="text-xs">${esc(formatIsoTimestampText(inv.expires_at))}</td>
        <td class="actions-col">${revokeBtn}</td>
      </tr>`;
    })
    .join("");
}

export async function addOrgMember() {
  const orgId = state.selectedOrgId;
  const userId = document.getElementById("odAddMemberUser")?.value;
  if (!orgId || !userId) return;
  const roles = parseOrgRoles(document.getElementById("odAddMemberRoles")?.value || "");
  try {
    await api(`/organizations/${encodeURIComponent(orgId)}/members`, {
      method: "POST",
      body: JSON.stringify({ user_id: userId, roles }),
    });
    document.getElementById("odAddMemberRoles").value = "";
    toast("Organization member added.");
    await openOrgDetail(orgId);
  } catch (err) {
    toast(`Failed to add member: ${err.message}`, true);
  }
}

export async function removeOrgMember(userId) {
  const orgId = state.selectedOrgId;
  if (!orgId || !userId) return;
  const confirmed = await confirmDestructiveAction({
    title: "Remove organization member?",
    message: "This user will lose access to organization-scoped logins and roles immediately.",
    confirmLabel: "Remove Member",
  });
  if (!confirmed) return;
  try {
    await api(`/organizations/${encodeURIComponent(orgId)}/members/${encodeURIComponent(userId)}`, {
      method: "DELETE",
    });
    toast("Member removed from organization.");
    await openOrgDetail(orgId);
  } catch (err) {
    toast(`Failed to remove member: ${err.message}`, true);
  }
}

export async function bindOrgIdp() {
  const orgId = state.selectedOrgId;
  const idpId = document.getElementById("odBindIdpSelect")?.value;
  const autoRedirect = Boolean(document.getElementById("odBindIdpAutoRedirect")?.checked);
  if (!orgId || !idpId) return;
  try {
    await api(`/organizations/${encodeURIComponent(orgId)}/idps`, {
      method: "POST",
      body: JSON.stringify({ idp_id: idpId, auto_redirect: autoRedirect }),
    });
    document.getElementById("odBindIdpAutoRedirect").checked = false;
    toast("Identity provider bound.");
    await openOrgDetail(orgId);
  } catch (err) {
    toast(`Failed to bind IdP: ${err.message}`, true);
  }
}

export async function unbindOrgIdp(idpId) {
  const orgId = state.selectedOrgId;
  if (!orgId || !idpId) return;
  const confirmed = await confirmDestructiveAction({
    title: "Unbind identity provider?",
    message: "Users from this identity provider will no longer be able to sign in for this organization.",
    confirmLabel: "Unbind IdP",
  });
  if (!confirmed) return;
  try {
    await api(`/organizations/${encodeURIComponent(orgId)}/idps/${encodeURIComponent(idpId)}`, {
      method: "DELETE",
    });
    toast("Identity provider unbound.");
    await openOrgDetail(orgId);
  } catch (err) {
    toast(`Failed to unbind IdP: ${err.message}`, true);
  }
}

export async function createOrgInvitation() {
  const orgId = state.selectedOrgId;
  const email = document.getElementById("odInviteEmail")?.value.trim();
  const roles = parseOrgRoles(document.getElementById("odInviteRoles")?.value || "");
  if (!orgId || !email) {
    toast("Invitation email is required.", true);
    return;
  }
  try {
    const created = await api(`/organizations/${encodeURIComponent(orgId)}/invitations`, {
      method: "POST",
      body: JSON.stringify({ email, roles, send_email: true }),
    });
    document.getElementById("odInviteEmail").value = "";
    document.getElementById("odInviteRoles").value = "";
    toast("Invitation created.");
    await openOrgDetail(orgId);
    if (created?.token) {
      showInvitationTokenBanner(created.token, created.accept_url || "", Boolean(created.email_sent));
    }
  } catch (err) {
    toast(`Failed to create invitation: ${err.message}`, true);
  }
}

export async function revokeOrgInvitation(invitationId) {
  const orgId = state.selectedOrgId;
  if (!orgId || !invitationId) return;
  const confirmed = await confirmDestructiveAction({
    title: "Revoke pending invitation?",
    message: "The invitation link will immediately stop working and cannot be reused.",
    confirmLabel: "Revoke Invitation",
  });
  if (!confirmed) return;
  try {
    await api(`/organizations/${encodeURIComponent(orgId)}/invitations/${encodeURIComponent(invitationId)}`, {
      method: "DELETE",
    });
    toast("Invitation revoked.");
    await openOrgDetail(orgId);
  } catch (err) {
    toast(`Failed to revoke invitation: ${err.message}`, true);
  }
}
