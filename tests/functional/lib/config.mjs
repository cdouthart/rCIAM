export const RCIAM_BASE_URL =
  process.env.RCIAM_BASE_URL || "http://localhost:8080";
export const RCIAM_IDP_BASE_URL =
  process.env.RCIAM_IDP_BASE_URL || "http://127.0.0.1:8080";
export const BFF_BASE_URL =
  process.env.BFF_BASE_URL || "http://localhost:3000";
export const MAILPIT_BASE_URL =
  process.env.MAILPIT_BASE_URL || "http://localhost:8025";
export const CHROMIUM_PATH =
  process.env.CHROMIUM_PATH || "/usr/bin/chromium-browser";

export const CALLBACK_HOST = "127.0.0.1";
export const CALLBACK_PORT = 18081;
export const OAUTH_REDIRECT_URI = `http://${CALLBACK_HOST}:${CALLBACK_PORT}/callback`;

export const SAML_IDP_HOST = "127.0.0.1";
export const SAML_IDP_PORT = 18082;
export const SAML_IDP_ENTITY_ID = `http://${SAML_IDP_HOST}:${SAML_IDP_PORT}/saml/metadata`;
export const SAML_IDP_SSO_URL = `http://${SAML_IDP_HOST}:${SAML_IDP_PORT}/sso`;

export const TENANTS = Object.freeze({
  primary: "ft-primary",
  idp: "ft-idp",
  admin: "admin",
});

export const ISSUERS = Object.freeze({
  primary: `${RCIAM_BASE_URL}/t/${TENANTS.primary}`,
  idp: `${RCIAM_IDP_BASE_URL}/t/${TENANTS.idp}`,
});

export const ADMIN_CREDENTIALS = Object.freeze({
  email: "admin@example.com",
  password: "password123",
});

export const USERS = Object.freeze({
  local: {
    email: "ft-local@example.com",
    password: "FtPassword123!",
  },
  mfaTotp: {
    email: "ft-mfa-totp@example.com",
    password: "FtPassword123!",
  },
  mfaEmail: {
    email: "ft-mfa-email@example.com",
    password: "FtPassword123!",
  },
  fedOidc: {
    email: "ft-fed-oidc@example.com",
    password: "FtPassword123!",
    displayName: "Federated OIDC User",
  },
  fedSaml: {
    email: "ft-fed-saml@example.com",
    displayName: "Federated SAML User",
  },
});

export const CLIENTS = Object.freeze({
  webConsent: {
    id: "ft-web-consent",
    redirectUri: OAUTH_REDIRECT_URI,
  },
  webNoConsent: {
    id: "ft-web-noconsent",
    redirectUri: OAUTH_REDIRECT_URI,
  },
  cliDevice: {
    id: "ft-cli-device",
  },
  m2mBasic: {
    id: "ft-m2m-basic",
    secret: "ft-m2m-basic-secret",
  },
  m2mPost: {
    id: "ft-m2m-post",
    secret: "ft-m2m-post-secret",
  },
  m2mJwt: {
    id: "ft-m2m-jwt",
    kid: "ft-m2m-jwt-ed25519-1",
    alg: "EdDSA",
  },
  m2mDpop: {
    id: "ft-m2m-dpop",
    secret: "ft-m2m-dpop-secret",
  },
  orchestratorAgent: {
    id: "ft-orchestrator-agent",
    secret: "ft-orchestrator-secret",
  },
  sqlWorkerAgent: {
    id: "ft-sql-worker-agent",
    secret: "ft-worker-secret",
  },
});

export const IDPS = Object.freeze({
  oidcSlug: "ft-upstream-oidc",
  samlSlug: "ft-upstream-saml",
});

export const AUDIENCES = Object.freeze({
  mcpTools: "https://mcp-tools.internal",
  dbProxy: "https://db-proxy.internal",
});

export const TIMEOUTS = Object.freeze({
  http: 15_000,
  browser: 30_000,
  mailpit: 20_000,
  callback: 20_000,
});

export function tenantUrl(slug, path = "") {
  const normalized = !path ? "" : path.startsWith("/") ? path : `/${path}`;
  return `${RCIAM_BASE_URL}/t/${encodeURIComponent(slug)}${normalized}`;
}

export function idpTenantUrl(slug, path = "") {
  const normalized = !path ? "" : path.startsWith("/") ? path : `/${path}`;
  return `${RCIAM_IDP_BASE_URL}/t/${encodeURIComponent(slug)}${normalized}`;
}
