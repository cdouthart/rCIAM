export const ALL_GRANTS = [
  "authorization_code",
  "client_credentials",
  "refresh_token",
  "urn:ietf:params:oauth:grant-type:device_code",
  "urn:ietf:params:oauth:grant-type:token-exchange",
  "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "urn:ietf:params:oauth:grant-type:saml2-bearer",
];

export const SECRET_ROTATION_POLICY_LABELS = {
  manual: "Manual only",
  "30_days": "Every 30 days",
  "60_days": "Every 60 days",
  "90_days": "Every 90 days",
  "180_days": "Every 180 days",
  "365_days": "Every 365 days",
};

export const OIDC_PROFILE_ATTRIBUTE_KEYS = [
  "given_name",
  "family_name",
  "middle_name",
  "nickname",
  "preferred_username",
  "profile",
  "picture",
  "website",
  "gender",
  "birthdate",
  "zoneinfo",
  "locale",
  "phone_number",
  "address",
];

export const SIGNING_ALGORITHMS = [
  "EdDSA",
  "ES256",
  "RS256",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
];

export const ENCRYPTION_ALGORITHMS = [
  "ML-KEM-512",
  "ML-KEM-768",
  "ML-KEM-1024",
];

export const DPOP_ALGORITHMS = [
  "ES256",
  "ES384",
  "EdDSA",
  "RS256",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
];

export const MFA_METHOD_LABELS = {
  totp: "TOTP Authenticator",
  email_otp: "Email OTP",
  passkey: "Passkey / WebAuthn",
};

export const AUTHENTICATOR_LABELS = {
  password: "Password",
  passkey: "Passkey / WebAuthn",
  identity_provider: "External IDP (OIDC/SAML)",
  totp: "TOTP Authenticator",
  email_otp: "Email OTP",
  mfa_enrollment: "MFA Enrollment",
  custom_script: "Custom Script / Webhook",
};

export const REQUIREMENT_LABELS = {
  required: "Required",
  alternative: "Alternative (OR)",
  conditional: "Conditional",
  disabled: "Disabled",
};

export const MFA_ENFORCEMENT_LABELS = {
  optional: "Optional",
  if_enrolled: "If Enrolled",
  required_with_inline_enrollment: "Required + Inline Enroll",
};

export const BRANDING_PRESET_DEFAULTS = {
  modern: {
    light: { primary: "#2563eb", accent: "#4f46e5", background: "#f1f5f9", surface: "#ffffff", text: "#0f172a", muted: "#64748b", border: "#e2e8f0" },
    dark: { primary: "#2563eb", accent: "#4f46e5", background: "#0b1120", surface: "#111827", text: "#f8fafc", muted: "#94a3b8", border: "#1e293b" },
  },
  minimal: {
    light: { primary: "#18181b", accent: "#52525b", background: "#ffffff", surface: "#ffffff", text: "#18181b", muted: "#71717a", border: "#e4e4e7" },
    dark: { primary: "#f4f4f5", accent: "#a1a1aa", background: "#09090b", surface: "#18181b", text: "#fafafa", muted: "#a1a1aa", border: "#27272a" },
  },
  corporate: {
    light: { primary: "#1e40af", accent: "#0f766e", background: "#f8fafc", surface: "#ffffff", text: "#0f172a", muted: "#475569", border: "#cbd5e1" },
    dark: { primary: "#3b82f6", accent: "#38bdf8", background: "#0f172a", surface: "#1e293b", text: "#f8fafc", muted: "#94a3b8", border: "#334155" },
  },
};

export const BRANDING_COLOR_TOKENS = [
  { key: "primary_color", suffix: "PrimaryColor", label: "Primary Color", defaultKey: "primary" },
  { key: "accent_color", suffix: "AccentColor", label: "Accent Color", defaultKey: "accent" },
  { key: "background_color", suffix: "BackgroundColor", label: "Background Color", defaultKey: "background" },
  { key: "surface_color", suffix: "SurfaceColor", label: "Surface Color", defaultKey: "surface" },
  { key: "text_color", suffix: "TextColor", label: "Text Color", defaultKey: "text" },
];

export const BRANDING_URL_FIELDS = [
  { id: "brandLogoUrl", key: "logo_url", label: "Logo URL" },
  { id: "brandFaviconUrl", key: "favicon_url", label: "Favicon URL" },
  { id: "brandSupportUrl", key: "support_url", label: "Support URL" },
  { id: "brandPrivacyUrl", key: "privacy_url", label: "Privacy Policy URL" },
  { id: "brandTermsUrl", key: "terms_url", label: "Terms of Service URL" },
];

export const state = {
  consoleMode: "global",
  routeTenant: null,
  scopes: [],
  globalScopes: [],
  tenant: null,
  tenants: [],
  clients: [],
  resources: [],
  roles: [],
  permissions: [],
  users: [],
  usersPageSize: 50,
  usersOffset: 0,
  usersTotal: 0,
  usersSearch: "",
  selectedUserIds: new Set(),
  currentDetailUser: null,
  sessions: [],
  groups: [],
  editingUserId: null,
  editingUserGroupsId: null,
  editingUserTagsId: null,
  editingGroupId: null,
  selectedDetailUserId: null,
  selectedDetailGroupId: null,
  currentGroupMembers: null,
  gdAvailableUsers: [],
  gdUserSearch: "",
  editingClientAssignmentsId: null,
  editingClientAssignedUserIds: new Set(),
  caCandidateUsers: [],
  caUserSearch: "",
  activeView: "dashboard",
  keys: [],
  idps: [],
  authFlows: [],
  editingAuthFlowSlug: null,
  flowBuilderStages: [],
  flowBuilderRawMode: false,
  contracts: [],
  globalContracts: [],
  editingContractGlobal: false,
  editingContractSlug: null,
  focusedContractSourceInput: null,
  testingContractSlug: null,
  testingContractGlobal: false,
  settings: null,
  serverSettings: null,
  brandingPreviewSimMode: "light",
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
  reauthTenant: null,
  activeIdpDryRun: null,
  idpDryRunPollTimer: null,
  idpDryRunPopup: null,
  idpDryRunPopupBlocked: false,
  idpDryRunPollInFlight: false,
  idpDryRunImmediateRepoll: false,
  editingClientSecretRotationId: null,
  activeClientSecretRotationStatus: null,
  lastRotatedClientSecret: null,
  webhooks: [],
  webhookEventTypes: [],
  webhookWildcardPrefixes: [],
  editingWebhookId: null,
  deliveriesWebhookId: null,
  deliveriesOffset: 0,
  deliveriesTotal: 0,
  lastWebhookSigningSecret: null,
  organizations: [],
  selectedOrgId: null,
  currentOrgDetail: null,
  orgMembers: [],
  orgIdpBindings: [],
  orgInvitations: [],
  editingOrgId: null,
  lastOrgInvitationToken: null,
  lastOrgInvitationUrl: null,
  refreshSeq: 0,
  refreshAbortController: null,
};

export const modalStack = [];

export function resetTenantContextState() {
  state.selectedUserIds.clear();
  state.selectedDetailUserId = null;
  state.currentDetailUser = null;
  state.selectedDetailGroupId = null;
  state.currentGroupMembers = null;
  state.gdAvailableUsers = [];
  state.gdUserSearch = "";
  state.editingGroupId = null;
  state.editingClientAssignmentsId = null;
  state.editingClientAssignedUserIds.clear();
  state.caCandidateUsers = [];
  state.caUserSearch = "";
  state.usersOffset = 0;
  state.usersSearch = "";
  state.usersTotal = 0;
  state.settings = null;
  state.hooks = {
    pre_auth: "",
    post_auth: "",
    pre_token_issue: "",
    pre_auth_rest: null,
    post_auth_rest: null,
    pre_token_issue_rest: null,
  };
  state.editingUserId = null;
  state.editingUserGroupsId = null;
  state.editingUserTagsId = null;
  state.editingAuthFlowSlug = null;
  state.editingContractSlug = null;
  state.editingContractGlobal = false;
  state.editingApiName = null;
  state.editingClientSecretRotationId = null;
  state.activeClientSecretRotationStatus = null;
  state.lastRotatedClientSecret = null;
  state.webhooks = [];
  state.webhookEventTypes = [];
  state.webhookWildcardPrefixes = [];
  state.editingWebhookId = null;
  state.deliveriesWebhookId = null;
  state.deliveriesOffset = 0;
  state.deliveriesTotal = 0;
  state.lastWebhookSigningSecret = null;
  state.organizations = [];
  state.selectedOrgId = null;
  state.currentOrgDetail = null;
  state.orgMembers = [];
  state.orgIdpBindings = [];
  state.orgInvitations = [];
  state.editingOrgId = null;
  state.lastOrgInvitationToken = null;
  state.lastOrgInvitationUrl = null;
  if (state.idpDryRunPollTimer) {
    clearTimeout(state.idpDryRunPollTimer);
    state.idpDryRunPollTimer = null;
  }
  state.activeIdpDryRun = null;
  state.idpDryRunPollInFlight = false;
  state.idpDryRunImmediateRepoll = false;
  const searchEl = document.getElementById("userSearch");
  if (searchEl) searchEl.value = "";
  const gdSearchEl = document.getElementById("gdUserSearch");
  if (gdSearchEl) gdSearchEl.value = "";
  const caSearchEl = document.getElementById("caUserSearch");
  if (caSearchEl) caSearchEl.value = "";
}

export function detectConsoleContext() {
  const m = window.location.pathname.match(/^\/t\/([^/]+)\/console\/?$/);
  const titleEl = document.getElementById("loginGateTitle");
  const subEl = document.getElementById("loginGateSubtitle");
  const btnEl = document.getElementById("loginGateBtn");
  if (m) {
    state.consoleMode = "tenant";
    state.routeTenant = decodeURIComponent(m[1]);
    state.tenant = state.routeTenant;
    if (titleEl) titleEl.textContent = `Tenant Admin Console — ${state.routeTenant}`;
    if (subEl) subEl.textContent = `Sign in to manage users, applications, and security settings for tenant "${state.routeTenant}".`;
    if (btnEl) btnEl.textContent = `Sign in to administer ${state.routeTenant}`;
  } else {
    state.consoleMode = "global";
    state.routeTenant = null;
    if (titleEl) titleEl.textContent = "Global Admin Console";
    if (subEl) subEl.textContent = "Sign in to manage tenants and platform-wide identity settings.";
    if (btnEl) btnEl.textContent = "Sign in to administer rCIAM";
  }
}
