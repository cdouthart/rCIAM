import http from "node:http";

const HOST = process.env.WEBHOOK_SINK_HOST || "0.0.0.0";
const PORT = Number(process.env.WEBHOOK_SINK_PORT || 18086);

let mode = { status: 200, body: "ok" };
const requests = [];

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/_control/requests") {
    return sendJson(res, 200, { requests, mode });
  }

  if (req.method === "POST" && url.pathname === "/_control/reset") {
    requests.length = 0;
    mode = { status: 200, body: "ok" };
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === "POST" && url.pathname === "/_control/mode") {
    const raw = await readBody(req);
    try {
      const parsed = raw ? JSON.parse(raw) : {};
      mode = {
        status: Number(parsed.status) || 200,
        body:
          typeof parsed.body === "string"
            ? parsed.body
            : Number(parsed.status) >= 400
              ? "sensitive-sink-secret-body"
              : "ok",
      };
      return sendJson(res, 200, { ok: true, mode });
    } catch {
      return sendJson(res, 400, { error: "invalid JSON" });
    }
  }

  if (req.method === "POST" && url.pathname === "/hook") {
    const rawBody = await readBody(req);
    requests.push({
      receivedAt: new Date().toISOString(),
      method: req.method,
      path: url.pathname,
      headers: req.headers,
      rawBody,
    });
    res.writeHead(mode.status, {
      "Content-Type": "text/plain; charset=utf-8",
      "Content-Length": Buffer.byteLength(mode.body),
    });
    res.end(mode.body);
    return;
  }

  res.writeHead(404, { "Content-Type": "text/plain" });
  res.end("Not found");
});

server.listen({ host: HOST, port: PORT }, () => {
  console.log(`[webhook-sink] listening on http://${HOST}:${PORT}`);
});
