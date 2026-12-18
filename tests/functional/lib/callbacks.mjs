import http from "node:http";
import {
  CALLBACK_HOST,
  CALLBACK_PORT,
  SAML_IDP_ENTITY_ID,
  SAML_IDP_HOST,
  SAML_IDP_PORT,
  TIMEOUTS,
} from "./config.mjs";
import { buildSamlAssertionXml, buildSamlResponseXml } from "./crypto.mjs";

function listenServer(server, { host, port }) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ host, port }, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
}

function closeServer(server) {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

export async function startOAuthCallbackServer({
  host = CALLBACK_HOST,
  port = CALLBACK_PORT,
} = {}) {
  const received = [];
  const waiters = [];

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", `http://${host}:${port}`);
    if (reqUrl.pathname !== "/callback") {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not found");
      return;
    }

    const payload = {
      code: reqUrl.searchParams.get("code"),
      state: reqUrl.searchParams.get("state"),
      error: reqUrl.searchParams.get("error"),
      errorDescription: reqUrl.searchParams.get("error_description"),
      url: reqUrl.toString(),
      searchParams: Object.fromEntries(reqUrl.searchParams.entries()),
    };

    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(
      "<!doctype html><html><body><h1>OAuth Callback Received</h1></body></html>",
    );

    const idx = waiters.findIndex(
      (w) => !w.expectedState || w.expectedState === payload.state,
    );
    if (idx !== -1) {
      const [waiter] = waiters.splice(idx, 1);
      clearTimeout(waiter.timer);
      waiter.resolve(payload);
    } else {
      received.push(payload);
    }
  });

  await listenServer(server, { host, port });

  return {
    url: `http://${host}:${port}/callback`,
    waitForCallback({ expectedState, timeoutMs = TIMEOUTS.callback } = {}) {
      const matchIdx = received.findIndex(
        (item) => !expectedState || item.state === expectedState,
      );
      if (matchIdx !== -1) {
        return Promise.resolve(received.splice(matchIdx, 1)[0]);
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const i = waiters.findIndex((w) => w.resolve === resolve);
          if (i !== -1) waiters.splice(i, 1);
          reject(
            new Error(
              `Timed out after ${timeoutMs}ms waiting for OAuth callback (state=${expectedState || "*"})`,
            ),
          );
        }, timeoutMs);
        waiters.push({ expectedState, resolve, reject, timer });
      });
    },
    reset() {
      received.length = 0;
    },
    async close() {
      for (const w of waiters.splice(0)) {
        clearTimeout(w.timer);
        w.reject(new Error("OAuth callback server closed"));
      }
      await closeServer(server);
    },
  };
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function decodeSamlRequestAttrs(samlRequestB64) {
  try {
    const xml = Buffer.from(samlRequestB64, "base64").toString("utf8");
    const idMatch = xml.match(/\bID="([^"]+)"/);
    const acsMatch = xml.match(/\bAssertionConsumerServiceURL="([^"]+)"/);
    const issuerMatch = xml.match(/<(?:[a-zA-Z0-9_-]+:)?Issuer[^>]*>([^<]+)<\/(?:[a-zA-Z0-9_-]+:)?Issuer>/);
    return {
      xml,
      id: idMatch?.[1] || null,
      acsUrl: acsMatch?.[1] || null,
      spEntityId: issuerMatch?.[1]?.trim() || null,
    };
  } catch {
    return { xml: null, id: null, acsUrl: null, spEntityId: null };
  }
}

export async function startSamlIdpServer({
  host = SAML_IDP_HOST,
  port = SAML_IDP_PORT,
  entityId = SAML_IDP_ENTITY_ID,
  defaultAcsUrl = "http://localhost:8080/t/ft-primary/federation/saml/ft-upstream-saml/acs",
  defaultIdentity = {
    nameId: "ft-fed-saml@example.com",
    attributes: {
      email: "ft-fed-saml@example.com",
      displayName: "Federated SAML User",
      department: "federated-saml",
    },
  },
  autoSubmit = true,
} = {}) {
  let nextIdentity = { ...defaultIdentity };
  let nextAutoSubmit = autoSubmit;
  const requests = [];

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", `http://${host}:${port}`);

    if (reqUrl.pathname === "/saml/metadata") {
      res.writeHead(200, { "Content-Type": "application/samlmetadata+xml" });
      res.end(
        `<?xml version="1.0" encoding="UTF-8"?>` +
          `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeHtml(entityId)}">` +
          `<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
          `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://${host}:${port}/sso" />` +
          `</md:IDPSSODescriptor></md:EntityDescriptor>`,
      );
      return;
    }

    if (reqUrl.pathname !== "/sso") {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not found");
      return;
    }

    const samlRequest = reqUrl.searchParams.get("SAMLRequest");
    const relayState = reqUrl.searchParams.get("RelayState");
    if (!samlRequest || !relayState) {
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("Missing SAMLRequest or RelayState");
      return;
    }

    const parsedReq = decodeSamlRequestAttrs(samlRequest);
    const acsUrl = parsedReq.acsUrl || defaultAcsUrl;
    const spAudience = parsedReq.spEntityId || "http://localhost:8080/t/ft-primary";

    requests.push({
      samlRequest,
      relayState,
      ...parsedReq,
      receivedAt: Date.now(),
    });

    const assertionXml = buildSamlAssertionXml({
      nameId: nextIdentity.nameId,
      issuer: entityId,
      audience: spAudience,
      recipient: acsUrl,
      attributes: nextIdentity.attributes || {},
    });
    const responseXml = buildSamlResponseXml({
      assertionXml,
      destination: acsUrl,
      inResponseTo: parsedReq.id || undefined,
      issuer: entityId,
    });
    const samlResponseB64 = Buffer.from(responseXml, "utf8").toString("base64");

    const autoSubmitScript = nextAutoSubmit
      ? `<script>window.addEventListener('DOMContentLoaded', () => document.getElementById('samlPostForm').submit());</script>`
      : "";

    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(
      `<!doctype html><html><head><title>Mock SAML IdP</title></head><body>` +
        `<h1>Mock SAML 2.0 Identity Provider</h1>` +
        `<form id="samlPostForm" method="post" action="${escapeHtml(acsUrl)}">` +
        `<input type="hidden" name="SAMLResponse" value="${escapeHtml(samlResponseB64)}" />` +
        `<input type="hidden" name="RelayState" value="${escapeHtml(relayState)}" />` +
        `<button id="samlSignInBtn" type="submit">Sign In</button>` +
        `</form>${autoSubmitScript}</body></html>`,
    );
  });

  await listenServer(server, { host, port });

  return {
    ssoUrl: `http://${host}:${port}/sso`,
    entityId,
    setNextIdentity(identity, { autoSubmit: submit = autoSubmit } = {}) {
      nextIdentity = { ...identity };
      nextAutoSubmit = submit;
    },
    getRequests() {
      return [...requests];
    },
    reset() {
      requests.length = 0;
      nextIdentity = { ...defaultIdentity };
      nextAutoSubmit = autoSubmit;
    },
    async close() {
      await closeServer(server);
    },
  };
}
