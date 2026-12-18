import { MAILPIT_BASE_URL, TIMEOUTS } from "./config.mjs";

async function mailpitFetch(path, options = {}) {
  const url = `${MAILPIT_BASE_URL}${path}`;
  const res = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(TIMEOUTS.http),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Mailpit ${options.method || "GET"} ${path} -> ${res.status}: ${text}`);
  }
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return res.json();
  }
  return null;
}

export async function clearMessages() {
  await mailpitFetch("/api/v1/messages", { method: "DELETE" });
}

export async function listMessages(limit = 50) {
  const data = await mailpitFetch(`/api/v1/messages?limit=${limit}`);
  return data?.messages || [];
}

export async function getMessage(id) {
  return mailpitFetch(`/api/v1/message/${encodeURIComponent(id)}`);
}

function recipientMatches(msg, to) {
  if (!to) return true;
  const target = to.toLowerCase();
  const list = Array.isArray(msg.To) ? msg.To : [];
  return list.some((entry) => (entry?.Address || "").toLowerCase() === target);
}

export async function waitForMessage({
  to,
  subjectIncludes,
  sinceMs = 0,
  timeoutMs = TIMEOUTS.mailpit,
  pollMs = 250,
} = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const messages = await listMessages(50);
    for (const summary of messages) {
      if (!recipientMatches(summary, to)) continue;
      if (
        subjectIncludes &&
        !(summary.Subject || "").toLowerCase().includes(subjectIncludes.toLowerCase())
      ) {
        continue;
      }
      if (sinceMs > 0 && summary.Created) {
        const createdMs = Date.parse(summary.Created);
        if (!Number.isNaN(createdMs) && createdMs + 1000 < sinceMs) {
          continue;
        }
      }
      return getMessage(summary.ID);
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for Mailpit message (to=${to || "*"}, subjectIncludes=${subjectIncludes || "*"})`,
  );
}

export function extractVerificationLink(message, tenantSlug) {
  const body = `${message?.Text || ""}\n${message?.HTML || ""}`;
  const slugPattern = tenantSlug ? tenantSlug.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") : "[^/]+";
  const regex = new RegExp(
    `(?:https?:\\/\\/[^\\s"'<>]+)?(\\/t\\/${slugPattern}\\/auth\\/verify-email\\?token=[^\\s"'<>]+)`,
  );
  const match = body.match(regex);
  if (!match) {
    throw new Error(`Could not find verify-email link in message body:\n${body}`);
  }
  return match[0];
}

export function extractEmailOtpCode(message) {
  const body = `${message?.Text || ""}\n${message?.HTML || ""}`;
  const explicitMatch = body.match(/verification code is:\s*(\d{6})/i);
  if (explicitMatch) {
    return explicitMatch[1];
  }
  const fallbackMatch = body.match(/\b(\d{6})\b/);
  if (fallbackMatch) {
    return fallbackMatch[1];
  }
  throw new Error(`Could not find 6-digit OTP code in message body:\n${body}`);
}
