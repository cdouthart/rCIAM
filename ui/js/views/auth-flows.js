import { api } from "/js/api.js";
import { esc, toast, withButtonLoading } from "/js/dom.js";
import { closeModal, confirmDestructiveAction, openModal } from "/js/modal.js";
import { refreshAll } from "/js/nav.js";
import {
  AUTHENTICATOR_LABELS,
  MFA_ENFORCEMENT_LABELS,
  MFA_METHOD_LABELS,
  REQUIREMENT_LABELS,
  state,
} from "/js/state.js";

export function describeCondition(cond) {
  if (!cond) return "Always";
  switch (cond.type) {
    case "has_registered_idps":
      return "tenant has ≥ 1 enabled IDP (0 IDPs → skipped)";
    case "user_has_mfa_enrolled":
      return "user already has MFA enrolled";
    case "auth_method_is":
      return `auth method is "${cond.method || ""}"`;
    case "user_store_is":
      return `user store is "${cond.slug || ""}"`;
    case "organization_is":
      return `organization is "${cond.slug || ""}"`;
    case "has_organization":
      return "has organization context";
    case "has_role":
      return `has role "${cond.role || ""}"`;
    case "has_permission":
      return `has permission "${cond.permission || ""}"`;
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

export function rootToStages(root) {
  if (!root) return [];
  if (root.type === "authenticator") {
    return [{
      id: "stage-1",
      name: "Stage 1",
      requirement: "required",
      condition: null,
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
          requirement: c.requirement || "required",
          condition: c.condition ? structuredClone(c.condition) : null,
          steps: (c.steps || []).map((s) => structuredClone(s)),
        };
      }
      return {
        id: `stage-${idx + 1}`,
        name: `Stage ${idx + 1}`,
        requirement: "required",
        condition: null,
        steps: [structuredClone(c)],
      };
    });
  }
  return [{
    id: root.id || "stage-1",
    name: root.name || "Stage 1",
    requirement: root.requirement || "required",
    condition: root.condition ? structuredClone(root.condition) : null,
    steps: children.map((s) => structuredClone(s)),
  }];
}

export function stagesToRoot(stages, flowName) {
  return {
    type: "sub_flow",
    id: "root",
    name: flowName || "Custom Flow",
    requirement: "required",
    steps: stages.map((st, idx) => {
      const requirement = st.requirement || "required";
      const node = {
        type: "sub_flow",
        id: st.id || `stage-${idx + 1}`,
        name: st.name || `Stage ${idx + 1}`,
        requirement,
        steps: (st.steps || []).map((step) => {
          const clone = structuredClone(step);
          if (clone.config?.script_config?.rest_endpoint) {
            delete clone.config.script_config.rest_endpoint.headers;
          }
          return clone;
        }),
      };
      if (requirement === "conditional" && st.condition) {
        node.condition = structuredClone(st.condition);
      } else {
        node.condition = null;
      }
      return node;
    }),
  };
}

export function summarizeFlowStages(stages) {
  if (!stages.length) return "No stages configured yet. Add a stage to define the login journey.";
  const parts = stages.map((st, idx) => {
    const stageReq = st.requirement || "required";
    const stageSuffix = stageReq === "conditional"
      ? ` [if ${describeCondition(st.condition)}]`
      : stageReq === "disabled"
        ? " [disabled]"
        : stageReq === "alternative"
          ? " [OR]"
          : "";
    const active = (st.steps || []).filter((s) => s.requirement !== "disabled");
    if (!active.length) return `Stage ${idx + 1} (${st.name})${stageSuffix}: no active steps`;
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
    return `Stage ${idx + 1} (${st.name})${stageSuffix}: ${stepDescs.join(" / ")}`;
  });
  return parts.join(" → ");
}

function renderStageChipsHtml(stages) {
  if (!stages.length) {
    return `<span class="text-muted text-xs">No stages configured.</span>`;
  }
  return `<div class="flow-stage-chips">` + stages.map((st, idx) => {
    const req = st.requirement || "required";
    const badgeCls = req === "disabled" ? "badge-slate" : req === "conditional" ? "badge-amber" : "badge-blue";
    const stepLabels = (st.steps || [])
      .filter((s) => (s.requirement || "required") !== "disabled")
      .map((s) => AUTHENTICATOR_LABELS[s.kind] || s.kind)
      .join(" / ");
    const content = stepLabels ? `${st.name || `Stage ${idx + 1}`}: ${stepLabels}` : (st.name || `Stage ${idx + 1}`);
    const arrow = idx < stages.length - 1 ? `<span class="flow-stage-arrow" aria-hidden="true">&rarr;</span>` : "";
    return `<span class="badge ${badgeCls}">${esc(content)}</span>${arrow}`;
  }).join("") + `</div>`;
}

export function renderAuthFlows() {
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
    const stageChipsHtml = renderStageChipsHtml(stages);
    const typeBadge = f.is_builtin
      ? '<span class="badge badge-blue">Built-in</span>'
      : '<span class="badge badge-amber">Custom</span>';
    const statusBadge = f.enabled
      ? '<span class="badge badge-green">Enabled</span>'
      : '<span class="badge badge-slate">Disabled</span>';
    const acrHtml = f.acr_value ? ` · ACR: <code>${esc(f.acr_value)}</code>` : "";
    const descHtml = f.description
      ? `<div class="subtitle mt-1">${esc(f.description)}</div>`
      : "";
    const actions = f.is_builtin
      ? `<button type="button" class="btn btn-secondary btn-sm" data-action="clone-auth-flow" data-slug="${esc(f.slug)}">Clone &amp; Customize</button>`
      : `<div class="btn-group"><button type="button" class="btn btn-secondary btn-sm" data-action="edit-auth-flow" data-slug="${esc(f.slug)}">Edit</button>
         <button type="button" class="btn btn-secondary btn-sm" data-action="clone-auth-flow" data-slug="${esc(f.slug)}">Clone</button>
         <button type="button" class="btn btn-danger btn-sm" data-action="delete-auth-flow" data-slug="${esc(f.slug)}">Delete</button></div>`;

    return `
      <div class="flow-card">
        <div>
          <div class="flow-card-head">
            <div>
              <div class="flow-card-title">${esc(f.display_name)}</div>
              <div class="flow-card-meta"><code>${esc(f.slug)}</code>${acrHtml}</div>
              ${descHtml}
            </div>
            <div class="cell-badges">${typeBadge}${statusBadge}</div>
          </div>
          <div class="flow-card-summary mt-3" title="${esc(summary)}">${stageChipsHtml}</div>
        </div>
        <div class="flow-card-actions">${actions}</div>
      </div>
    `;
  }).join("");
}

export async function saveTenantDefaultAuthFlow(btn = null) {
  if (!state.settings) return;
  const slug = document.getElementById("tenantDefaultFlowSelect").value || null;
  await withButtonLoading(btn, async () => {
    const updated = { ...structuredClone(state.settings), default_auth_flow_slug: slug };
    await api("/tenant/settings", { method: "PUT", body: JSON.stringify(updated) });
    toast("Tenant default authentication flow updated.");
    await refreshAll();
  });
}

export function makeDefaultStep(kind = "password") {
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

export function openAuthFlowModal(existing = null, cloneMode = false) {
  const validationErrorEl = document.getElementById("afValidationError");
  if (validationErrorEl) {
    validationErrorEl.textContent = "";
    validationErrorEl.classList?.add("hidden");
  }
  state.editingAuthFlowSlug = existing && !cloneMode ? existing.slug : null;
  state.flowBuilderRawMode = false;
  document.getElementById("afRawToggleBtn").textContent = "Show Raw JSON";
  document.getElementById("afVisualBuilder").classList?.remove("hidden");
  document.getElementById("afVisualBuilder").style.display = "block";
  document.getElementById("afRawJsonSection").classList?.add("hidden");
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
  const descEl = document.getElementById("afDescription");
  if (descEl) descEl.value = existing?.description || "";
  document.getElementById("afAcrValue").value = existing?.acr_value || "";
  document.getElementById("afEnabled").checked = existing ? existing.enabled : true;

  state.flowBuilderStages = existing
    ? rootToStages(existing.root)
    : [{
      id: "primary",
      name: "Primary Authentication",
      requirement: "required",
      condition: null,
      steps: [makeDefaultStep("password")],
    }];

  renderFlowBuilderStages();
  updateFlowLiveSummary();
  openModal("authFlowModal");
}

export function editAuthFlow(slug) {
  const found = state.authFlows.find((f) => f.slug === slug);
  if (found) openAuthFlowModal(found, false);
}

export function cloneAuthFlow(slug) {
  const found = state.authFlows.find((f) => f.slug === slug);
  if (found) openAuthFlowModal(found, true);
}

export function deleteAuthFlow(slug) {
  confirmDestructiveAction({
    title: "Delete Authentication Flow",
    message: `Delete authentication flow "${slug}"? Clients referencing this flow may fall back or fail to sign in.`,
    confirmLabel: "Delete Flow",
    onConfirm: async () => {
      await api(`/auth-flows/${encodeURIComponent(slug)}`, { method: "DELETE" });
      toast("Authentication flow deleted.");
      await refreshAll();
    },
  });
}

export function updateFlowLiveSummary() {
  const el = document.getElementById("afLiveSummary");
  if (!el) return;
  const summary = summarizeFlowStages(state.flowBuilderStages);
  el.innerHTML = `<strong>Plain-English Summary:</strong> ${esc(summary)}`;
}

export function addAuthFlowStage() {
  const idx = state.flowBuilderStages.length + 1;
  state.flowBuilderStages.push({
    id: `stage-${idx}`,
    name: `Stage ${idx}`,
    requirement: "required",
    condition: null,
    steps: [makeDefaultStep("totp")],
  });
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function moveAuthFlowStage(idx, dir) {
  const target = idx + dir;
  if (target < 0 || target >= state.flowBuilderStages.length) return;
  const [item] = state.flowBuilderStages.splice(idx, 1);
  state.flowBuilderStages.splice(target, 0, item);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function removeAuthFlowStage(idx) {
  state.flowBuilderStages.splice(idx, 1);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function updateStageName(stageIdx, val) {
  state.flowBuilderStages[stageIdx].name = val;
  updateFlowLiveSummary();
}

export function updateStageRequirement(stageIdx, req) {
  const stage = state.flowBuilderStages[stageIdx];
  if (!stage) return;
  stage.requirement = req;
  if (req === "conditional" && !stage.condition) {
    stage.condition = { type: "has_registered_idps" };
  } else if (req !== "conditional") {
    stage.condition = null;
  }
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function updateStageConditionType(stageIdx, condType) {
  const stage = state.flowBuilderStages[stageIdx];
  if (!stage) return;
  stage.condition = createDefaultCondition(condType);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function updateStageConditionField(stageIdx, field, val) {
  const cond = state.flowBuilderStages[stageIdx]?.condition;
  if (!cond) return;
  cond[field] = field === "value" && val === "" ? null : val;
  updateFlowLiveSummary();
}

export function addAuthFlowStep(stageIdx) {
  state.flowBuilderStages[stageIdx].steps.push(makeDefaultStep("password"));
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function moveAuthFlowStep(stageIdx, stepIdx, dir) {
  const steps = state.flowBuilderStages[stageIdx].steps;
  const target = stepIdx + dir;
  if (target < 0 || target >= steps.length) return;
  const [item] = steps.splice(stepIdx, 1);
  steps.splice(target, 0, item);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function removeAuthFlowStep(stageIdx, stepIdx) {
  state.flowBuilderStages[stageIdx].steps.splice(stepIdx, 1);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function updateStepKind(stageIdx, stepIdx, kind) {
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

export function updateStepRequirement(stageIdx, stepIdx, req) {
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

function createDefaultCondition(condType) {
  switch (condType) {
    case "has_registered_idps":
      return { type: "has_registered_idps" };
    case "user_has_mfa_enrolled":
      return { type: "user_has_mfa_enrolled" };
    case "auth_method_is":
      return { type: "auth_method_is", method: "pwd" };
    case "user_store_is":
      return { type: "user_store_is", slug: "" };
    case "organization_is":
      return { type: "organization_is", slug: "" };
    case "has_organization":
      return { type: "has_organization" };
    case "has_role":
      return { type: "has_role", role: "" };
    case "has_permission":
      return { type: "has_permission", permission: "" };
    case "tag_matches":
      return { type: "tag_matches", key: "", value: null };
    case "cel":
      return { type: "cel", expression: "true" };
    default:
      return { type: "has_registered_idps" };
  }
}

export function updateStepConditionType(stageIdx, stepIdx, condType) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.condition = createDefaultCondition(condType);
  renderFlowBuilderStages();
  updateFlowLiveSummary();
}

export function updateStepConditionField(stageIdx, stepIdx, field, val) {
  const cond = state.flowBuilderStages[stageIdx].steps[stepIdx].condition;
  if (!cond) return;
  cond[field] = field === "value" && val === "" ? null : val;
  updateFlowLiveSummary();
}

export function updateStepIdpSlugs(stageIdx, stepIdx, raw) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.config = step.config || {};
  step.config.idp_slugs = raw.split(",").map((s) => s.trim()).filter(Boolean);
  updateFlowLiveSummary();
}

export function updateStepMfaEnforcement(stageIdx, stepIdx, val) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.config = step.config || {};
  step.config.mfa_enforcement = val;
  updateFlowLiveSummary();
}

export function toggleStepAllowedMfaMethod(stageIdx, stepIdx, method, checked) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.config = step.config || {};
  const set = new Set(step.config.allowed_mfa_methods || []);
  if (checked) set.add(method);
  else set.delete(method);
  step.config.allowed_mfa_methods = Array.from(set);
  updateFlowLiveSummary();
}

export function updateStepHrdEnabled(stageIdx, stepIdx, checked) {
  const step = state.flowBuilderStages[stageIdx].steps[stepIdx];
  step.config = step.config || {};
  step.config.enable_email_domain_hrd = Boolean(checked);
  updateFlowLiveSummary();
}

export function ensureScriptConfig(step) {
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

export function updateScriptField(stageIdx, stepIdx, field, val) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  if (field === "rest_url") {
    const trimmed = val.trim();
    if (trimmed) {
      const prev = cfg.rest_endpoint || {};
      cfg.rest_endpoint = {
        url: trimmed,
        api_name: prev.api_name || null,
        timeout_ms: prev.timeout_ms ?? 3000,
        fail_open: Boolean(cfg.fail_open),
      };
    } else if (cfg.rest_endpoint?.api_name) {
      cfg.rest_endpoint = {
        url: "",
        api_name: cfg.rest_endpoint.api_name,
        timeout_ms: cfg.rest_endpoint.timeout_ms ?? 3000,
        fail_open: Boolean(cfg.fail_open),
      };
    } else {
      cfg.rest_endpoint = null;
    }
  } else if (field === "rest_api_name") {
    const apiName = val.trim() || null;
    if (apiName) {
      const prev = cfg.rest_endpoint || {};
      cfg.rest_endpoint = {
        url: prev.url || "",
        api_name: apiName,
        timeout_ms: prev.timeout_ms ?? 3000,
        fail_open: Boolean(cfg.fail_open),
      };
    } else if (cfg.rest_endpoint?.url) {
      cfg.rest_endpoint = {
        url: cfg.rest_endpoint.url,
        api_name: null,
        timeout_ms: cfg.rest_endpoint.timeout_ms ?? 3000,
        fail_open: Boolean(cfg.fail_open),
      };
    } else {
      cfg.rest_endpoint = null;
    }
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

export function addPromptField(stageIdx, stepIdx) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  cfg.prompt_fields = cfg.prompt_fields || [];
  cfg.prompt_fields.push({ name: "field_1", label: "Custom Field", field_type: "text", required: true });
  renderFlowBuilderStages();
}

export function updatePromptField(stageIdx, stepIdx, fIdx, field, val) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  if (cfg.prompt_fields?.[fIdx]) {
    cfg.prompt_fields[fIdx][field] = val;
  }
}

export function removePromptField(stageIdx, stepIdx, fIdx) {
  const cfg = ensureScriptConfig(state.flowBuilderStages[stageIdx].steps[stepIdx]);
  cfg.prompt_fields.splice(fIdx, 1);
  renderFlowBuilderStages();
}

export function renderConditionHtml(stageIdx, stepIdx, cond, target = "step") {
  const t = cond?.type || "has_registered_idps";
  const isKnown = ["has_registered_idps", "user_has_mfa_enrolled", "auth_method_is", "user_store_is", "organization_is", "has_organization", "has_role", "has_permission", "tag_matches", "cel"].includes(t);
  const typeAction = target === "stage" ? "update-stage-condition-type" : "update-step-condition-type";
  const fieldAction = target === "stage" ? "update-stage-condition-field" : "update-step-condition-field";
  const stepAttr = target === "stage" ? "" : ` data-step-idx="${stepIdx}"`;
  const heading = target === "stage" ? "Run This Stage Only When" : "Run This Step Only When";

  let extra = "";
  if (t === "auth_method_is") {
    extra = `<label>Auth Method (e.g. pwd, hwk, fed)</label>
      <input type="text" value="${esc(cond?.method || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="method" />`;
  } else if (t === "user_store_is") {
    extra = `<label>User Store Slug (e.g. local, corp-ldap)</label>
      <input type="text" value="${esc(cond?.slug || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="slug" />`;
  } else if (t === "organization_is") {
    extra = `<label>Organization Slug (e.g. acme-corp)</label>
      <input type="text" value="${esc(cond?.slug || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="slug" />`;
  } else if (t === "has_organization") {
    extra = "";
  } else if (t === "has_role") {
    extra = `<label>Role Name (e.g. tenant_admin)</label>
      <input type="text" value="${esc(cond?.role || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="role" />`;
  } else if (t === "has_permission") {
    extra = `<label>Permission Name (e.g. billing:refund)</label>
      <input type="text" value="${esc(cond?.permission || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="permission" />`;
  } else if (t === "tag_matches") {
    extra = `<div class="row-2" style="margin-top:0.4rem;">
      <div><label style="margin-top:0;">Tag Key</label><input type="text" value="${esc(cond?.key || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="key" /></div>
      <div><label style="margin-top:0;">Expected Value (optional)</label><input type="text" value="${esc(cond?.value || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="value" /></div>
    </div>`;
  } else if (t === "cel") {
    extra = `<label>CEL Expression</label>
      <input type="text" style="font-family:monospace;" value="${esc(cond?.expression || "")}" data-action="${fieldAction}" data-stage-idx="${stageIdx}"${stepAttr} data-field="expression" />`;
  } else if (!isKnown) {
    extra = `<div style="font-size:0.8rem;color:var(--muted);margin-top:0.35rem;">Complex condition (${esc(describeCondition(cond))}) — edit in Raw JSON if needed.</div>`;
  }

  return `
    <div class="flow-step-subbox">
      <label style="margin-top:0;">${heading}</label>
      <select data-action="${typeAction}" data-stage-idx="${stageIdx}"${stepAttr}>
        <option value="has_registered_idps" ${t === "has_registered_idps" ? "selected" : ""}>Tenant has ≥ 1 enabled Identity Provider</option>
        <option value="user_has_mfa_enrolled" ${t === "user_has_mfa_enrolled" ? "selected" : ""}>User already has MFA enrolled</option>
        <option value="auth_method_is" ${t === "auth_method_is" ? "selected" : ""}>Primary auth method matches</option>
        <option value="user_store_is" ${t === "user_store_is" ? "selected" : ""}>User store slug matches</option>
        <option value="organization_is" ${t === "organization_is" ? "selected" : ""}>Organization slug matches</option>
        <option value="has_organization" ${t === "has_organization" ? "selected" : ""}>Has organization context</option>
        <option value="has_role" ${t === "has_role" ? "selected" : ""}>User has role</option>
        <option value="has_permission" ${t === "has_permission" ? "selected" : ""}>User has permission</option>
        <option value="tag_matches" ${t === "tag_matches" ? "selected" : ""}>Required tag matches</option>
        <option value="cel" ${t === "cel" ? "selected" : ""}>Custom CEL expression</option>
      </select>
      ${extra}
    </div>
  `;
}

export function renderStepOptionsHtml(stageIdx, stepIdx, step) {
  if (step.kind === "password" || step.kind === "identifier") {
    const storeSlugs = (step.config?.user_store_slugs || []).join(", ");
    const hrdChecked = step.config?.enable_email_domain_hrd !== false ? "checked" : "";
    const hrdToggle = step.kind === "identifier"
      ? `<label class="checkbox-item mt-2"><input type="checkbox" ${hrdChecked} data-action="update-step-hrd-enabled" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" /> <span>Enable Email-Domain Home-Realm Discovery (HRD)</span></label>`
      : "";
    return `
      <div class="flow-step-subbox">
        <label style="margin-top:0;">Allowed User Stores (comma-separated slugs; empty = all enabled)</label>
        <input type="text" value="${esc(storeSlugs)}" placeholder="local, corp-ldap" data-action="update-step-user-store-slugs" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" />
        ${hrdToggle}
      </div>
    `;
  }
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
    const allowedMethods = new Set(step.config?.allowed_mfa_methods || []);
    const methodChecks = Object.entries(MFA_METHOD_LABELS).map(([method, label]) => `
      <label class="checkbox-item">
        <input type="checkbox" value="${esc(method)}" ${allowedMethods.has(method) ? "checked" : ""}
          data-action="toggle-step-mfa-method" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-method="${esc(method)}" />
        ${esc(label)}
      </label>
    `).join("");
    return `
      <div class="flow-step-subbox">
        <label style="margin-top:0;">MFA Enforcement Policy</label>
        <select data-action="update-step-mfa-enforcement" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}">
          <option value="optional" ${enf === "optional" ? "selected" : ""}>Optional</option>
          <option value="if_enrolled" ${enf === "if_enrolled" ? "selected" : ""}>If Enrolled</option>
          <option value="required_with_inline_enrollment" ${enf === "required_with_inline_enrollment" ? "selected" : ""}>Required (with Inline Enrollment)</option>
        </select>
        <label style="margin-top:0.65rem;">Allowed MFA Methods (optional filter)</label>
        <div class="checkbox-grid">${methodChecks}</div>
      </div>
    `;
  }
  if (step.kind === "custom_script") {
    const cfg = step.config?.script_config || {};
    const fields = cfg.prompt_fields || [];
    const currentApiName = cfg.rest_endpoint?.api_name || "";
    const externalApis = state.settings?.external_apis || [];
    const apiOpts = ['<option value="">(None / Direct URL)</option>'];
    for (const a of externalApis) {
      apiOpts.push(`<option value="${esc(a.name)}" ${currentApiName === a.name ? "selected" : ""}>${esc(a.name)}</option>`);
    }
    if (currentApiName && !externalApis.some((a) => a.name === currentApiName)) {
      apiOpts.push(`<option value="${esc(currentApiName)}" selected>${esc(currentApiName)}</option>`);
    }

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
            <button type="button" class="btn btn-secondary btn-sm" aria-label="Remove prompt field" data-action="remove-prompt-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field-idx="${fIdx}">✕</button>
          </div>
        `).join("")}
      </div>
    ` : "";

    return `
      <div class="flow-step-subbox">
        <label style="margin-top:0;">JavaScript Script (optional)</label>
        <textarea rows="3" style="font-family:monospace;font-size:0.8rem;" data-action="update-script-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="script">${esc(cfg.script || "")}</textarea>
        <div class="row-2" style="margin-top:0.5rem;">
          <div>
            <label style="margin-top:0;">REST Endpoint URL or Path (optional)</label>
            <input type="text" placeholder="https://example.com/auth-step" value="${esc(cfg.rest_endpoint?.url || "")}" data-action="update-script-field" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}" data-field="rest_url" />
          </div>
          <div>
            <label style="margin-top:0;">External API Connection (optional)</label>
            <select data-action="update-script-api-name" data-stage-idx="${stageIdx}" data-step-idx="${stepIdx}">${apiOpts.join("")}</select>
          </div>
        </div>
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

export function renderFlowBuilderStages() {
  const container = document.getElementById("afStagesContainer");
  if (!container) return;
  container.innerHTML = state.flowBuilderStages.map((stage, sIdx) => {
    const stageReq = stage.requirement || "required";
    const stageReqOpts = Object.entries(REQUIREMENT_LABELS).map(([k, lbl]) =>
      `<option value="${esc(k)}" ${stageReq === k ? "selected" : ""}>${esc(lbl)}</option>`
    ).join("");
    const stageCondHtml = stageReq === "conditional" ? renderConditionHtml(sIdx, -1, stage.condition, "stage") : "";

    const stepsHtml = (stage.steps || []).map((step, stIdx) => {
      const authOpts = Object.entries(AUTHENTICATOR_LABELS).map(([k, lbl]) =>
        `<option value="${esc(k)}" ${step.kind === k ? "selected" : ""}>${esc(lbl)}</option>`
      ).join("");
      const reqOpts = Object.entries(REQUIREMENT_LABELS).map(([k, lbl]) =>
        `<option value="${esc(k)}" ${step.requirement === k ? "selected" : ""}>${esc(lbl)}</option>`
      ).join("");
      const condHtml = step.requirement === "conditional" ? renderConditionHtml(sIdx, stIdx, step.condition, "step") : "";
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
              <button type="button" class="btn btn-secondary btn-sm" aria-label="Move step up" data-action="move-auth-flow-step" data-stage-idx="${sIdx}" data-step-idx="${stIdx}" data-dir="-1" title="Move Up">↑</button>
              <button type="button" class="btn btn-secondary btn-sm" aria-label="Move step down" data-action="move-auth-flow-step" data-stage-idx="${sIdx}" data-step-idx="${stIdx}" data-dir="1" title="Move Down">↓</button>
              <button type="button" class="btn btn-secondary btn-sm" aria-label="Remove step" data-action="remove-auth-flow-step" data-stage-idx="${sIdx}" data-step-idx="${stIdx}" title="Remove Step">✕</button>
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
          <div style="display:flex;align-items:center;gap:0.6rem;flex:1;flex-wrap:wrap;">
            <span class="flow-stage-num">Stage ${sIdx + 1}</span>
            <input type="text" aria-label="Stage ${sIdx + 1} name" style="margin-top:0;max-width:240px;" value="${esc(stage.name)}" data-action="update-stage-name" data-stage-idx="${sIdx}" />
            <select aria-label="Stage ${sIdx + 1} requirement" style="margin-top:0;width:auto;" data-action="update-stage-requirement" data-stage-idx="${sIdx}">${stageReqOpts}</select>
          </div>
          <div style="display:flex;gap:0.35rem;">
            <button type="button" class="btn btn-secondary btn-sm" aria-label="Move stage up" data-action="move-auth-flow-stage" data-stage-idx="${sIdx}" data-dir="-1" title="Move Stage Up">↑</button>
            <button type="button" class="btn btn-secondary btn-sm" aria-label="Move stage down" data-action="move-auth-flow-stage" data-stage-idx="${sIdx}" data-dir="1" title="Move Stage Down">↓</button>
            <button type="button" class="btn btn-secondary btn-sm" aria-label="Remove stage" data-action="remove-auth-flow-stage" data-stage-idx="${sIdx}" title="Remove Stage">✕</button>
          </div>
        </div>
        ${stageCondHtml}
        ${stepsHtml}
        <button type="button" class="btn btn-secondary btn-sm" data-action="add-auth-flow-step" data-stage-idx="${sIdx}">+ Add Step</button>
      </div>
    `;
  }).join("");
}

export function toggleAuthFlowRawJson() {
  const btn = document.getElementById("afRawToggleBtn");
  const visual = document.getElementById("afVisualBuilder");
  const rawSec = document.getElementById("afRawJsonSection");
  const rawEl = document.getElementById("afRawJson");
  if (!state.flowBuilderRawMode) {
    const root = stagesToRoot(state.flowBuilderStages, document.getElementById("afDisplayName").value.trim());
    rawEl.value = JSON.stringify(root, null, 2);
    state.flowBuilderRawMode = true;
    btn.textContent = "Show Visual Builder";
    visual.classList?.add("hidden");
    visual.style.display = "none";
    rawSec.classList?.remove("hidden");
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
    visual.classList?.remove("hidden");
    visual.style.display = "block";
    rawSec.classList?.add("hidden");
    rawSec.style.display = "none";
  }
}

export async function submitAuthFlow(btn = null) {
  const validationErrorEl = document.getElementById("afValidationError");
  const showFlowError = (msg) => {
    if (validationErrorEl) {
      validationErrorEl.textContent = msg;
      validationErrorEl.classList?.remove("hidden");
    } else {
      toast(msg, true);
    }
  };
  if (validationErrorEl) {
    validationErrorEl.textContent = "";
    validationErrorEl.classList?.add("hidden");
  }
  const slug = document.getElementById("afSlug").value.trim();
  const displayName = document.getElementById("afDisplayName").value.trim();
  const description = (document.getElementById("afDescription")?.value || "").trim() || null;
  const acrValue = document.getElementById("afAcrValue").value.trim() || null;
  const enabled = document.getElementById("afEnabled").checked;
  if (!slug || !displayName) {
    showFlowError("Slug and Display Name are required.");
    return;
  }
  let root;
  if (state.flowBuilderRawMode) {
    try {
      root = JSON.parse(document.getElementById("afRawJson").value);
    } catch {
      showFlowError("Invalid FlowNode JSON.");
      return;
    }
  } else {
    const emptyStageIdx = (state.flowBuilderStages || []).findIndex(
      (st) => (st.requirement || "required") !== "disabled" && !(st.steps || []).some((s) => (s.requirement || "required") !== "disabled"),
    );
    if (emptyStageIdx >= 0) {
      const stageName = state.flowBuilderStages[emptyStageIdx]?.name || `Stage ${emptyStageIdx + 1}`;
      showFlowError(`"${stageName}" has no active steps. Add a step or disable the stage before saving.`);
      return;
    }
    root = stagesToRoot(state.flowBuilderStages, displayName);
  }

  await withButtonLoading(btn, async () => {
    if (state.editingAuthFlowSlug) {
      await api(`/auth-flows/${encodeURIComponent(state.editingAuthFlowSlug)}`, {
        method: "PUT",
        body: JSON.stringify({
          display_name: displayName,
          description,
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
          description,
          acr_value: acrValue,
          enabled,
          root,
        }),
      });
      toast("Authentication flow created.");
    }
    closeModal("authFlowModal");
    await refreshAll();
  });
}
