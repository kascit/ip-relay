const DEFAULT_ALLOWED = [
  "generativelanguage.googleapis.com",
  "api.groq.com",
  "openrouter.ai",
  "api.openai.com",
  "api.anthropic.com",
  "api.x.ai",
];

const DEFAULT_MAX_BODY_BYTES = 64 * 1024 * 1024; // 64 MiB
const DEFAULT_RESPONSE_HEADER_TIMEOUT_SEC = 90;

const STRIP_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "x-relay-secret",
  "x-real-ip",
  "true-client-ip",
  "forwarded",
  "cdn-loop",
]);

function envIntRange(raw, fallback, min, max) {
  if (raw === undefined || raw === null) {
    return fallback;
  }
  const s = String(raw).trim();
  if (!/^\d+$/.test(s)) {
    return fallback;
  }
  const n = Number.parseInt(s, 10);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    return fallback;
  }
  return n;
}

async function timingSafeSecretEqual(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !provided || !expected) {
    return false;
  }
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(provided)),
    crypto.subtle.digest("SHA-256", enc.encode(expected)),
  ]);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(ha, hb);
  }
  const a = new Uint8Array(ha);
  const b = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function parseConnectionHeaderTokens(headers) {
  const extra = new Set();
  const raw = headers.get("connection");
  if (!raw) return extra;
  for (const part of raw.split(",")) {
    const token = part.trim().toLowerCase();
    if (token) extra.add(token);
  }
  return extra;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("payload_too_large");
    this.name = "PayloadTooLargeError";
  }
}

function createBoundedBodyStream(source, maxBytes, onTooLarge) {
  let total = 0;
  const limiter = new TransformStream({
    transform(chunk, controller) {
      total += chunk.byteLength;
      if (total > maxBytes) {
        onTooLarge();
        controller.error(new PayloadTooLargeError());
        return;
      }
      controller.enqueue(chunk);
    },
  });
  return source.pipeThrough(limiter);
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const colo = request.cf?.colo || "edge";
    const node = `cf-${String(colo).toLowerCase()}`;

    if (url.pathname === "/health") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return Response.json(
          { error: "method_not_allowed" },
          { status: 405, headers: { allow: "GET, HEAD", "x-relay-node": node } }
        );
      }
      if (request.method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: { "content-type": "application/json", "x-relay-node": node },
        });
      }
      return Response.json(
        { ok: true, node, colo, country: request.cf?.country || "unknown", proto: "ip-relay/1" },
        { headers: { "x-relay-node": node } }
      );
    }

    if (!url.pathname.startsWith("/r/")) {
      return Response.json({ error: "not_found" }, { status: 404, headers: { "x-relay-node": node } });
    }

    const expectedSecret = typeof env.RELAY_SECRET === "string" ? env.RELAY_SECRET.trim() : "";
    const provided = request.headers.get("x-relay-secret") || "";
    if (!expectedSecret || !(await timingSafeSecretEqual(provided, expectedSecret))) {
      return Response.json({ error: "unauthorized" }, { status: 401, headers: { "x-relay-node": node } });
    }

    const trimmed = url.pathname.slice(3);
    const slash = trimmed.indexOf("/");
    const rawTargetHost = slash >= 0 ? trimmed.slice(0, slash) : trimmed;
    const targetHost = rawTargetHost.toLowerCase();
    const targetPath = slash >= 0 ? trimmed.slice(slash) : "/";

    const allowed = (env.ALLOWED_HOSTS ? String(env.ALLOWED_HOSTS).split(",") : DEFAULT_ALLOWED)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    if (!targetHost || /\s/.test(rawTargetHost) || !allowed.includes(targetHost)) {
      return Response.json({ error: "host_not_allowed" }, { status: 403, headers: { "x-relay-node": node } });
    }

    let parsedTarget;
    try {
      parsedTarget = new URL(`https://${targetHost}${targetPath}${url.search}`);
    } catch {
      return Response.json({ error: "invalid_target" }, { status: 400, headers: { "x-relay-node": node } });
    }
    if (
      parsedTarget.protocol !== "https:" ||
      parsedTarget.hostname.toLowerCase() !== targetHost ||
      parsedTarget.port !== "" ||
      parsedTarget.username !== "" ||
      parsedTarget.password !== ""
    ) {
      return Response.json({ error: "host_not_allowed" }, { status: 403, headers: { "x-relay-node": node } });
    }

    const maxBodyBytes = envIntRange(env.MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES, 1024, 256 * 1024 * 1024);
    const contentLenRaw = request.headers.get("content-length");
    if (contentLenRaw !== null) {
      if (!/^\d+$/.test(contentLenRaw.trim())) {
        return Response.json({ error: "invalid_content_length" }, { status: 400, headers: { "x-relay-node": node } });
      }
      const contentLen = Number.parseInt(contentLenRaw.trim(), 10);
      if (contentLen > maxBodyBytes) {
        return Response.json({ error: "payload_too_large" }, { status: 413, headers: { "x-relay-node": node } });
      }
    }

    const extraHopHeaders = parseConnectionHeaderTokens(request.headers);
    const fwdHeaders = new Headers();
    for (const [k, v] of request.headers.entries()) {
      const kl = k.toLowerCase();
      if (
        STRIP_HEADERS.has(kl) ||
        extraHopHeaders.has(kl) ||
        kl.startsWith("cf-") ||
        kl.startsWith("x-forwarded-")
      ) {
        continue;
      }
      fwdHeaders.append(k, v);
    }

    // Bound only response-header wait (like Go's http.Transport.ResponseHeaderTimeout)
    // so long-running SSE streams are NOT aborted after headers arrive.
    const timeoutMs =
      envIntRange(env.RESPONSE_HEADER_TIMEOUT_SEC, DEFAULT_RESPONSE_HEADER_TIMEOUT_SEC, 5, 300) * 1000;
    const ac = new AbortController();
    const headerTimer = setTimeout(() => ac.abort(), timeoutMs);

    let bodyTooLarge = false;
    const hasBody = request.method !== "GET" && request.method !== "HEAD";
    const init = {
      method: request.method,
      headers: fwdHeaders,
      redirect: "manual",
      signal: ac.signal,
    };
    if (hasBody && request.body) {
      init.body = createBoundedBodyStream(request.body, maxBodyBytes, () => {
        bodyTooLarge = true;
        ac.abort();
      });
      init.duplex = "half";
    }

    try {
      const resp = await fetch(parsedTarget.toString(), init);
      clearTimeout(headerTimer);
      if (bodyTooLarge) {
        resp.body?.cancel?.().catch(() => {});
        return Response.json(
          { error: "payload_too_large" },
          { status: 413, headers: { "x-relay-node": node } }
        );
      }
      const respHeaders = new Headers(resp.headers);
      respHeaders.set("x-relay-node", node);
      return new Response(resp.body, {
        status: resp.status,
        statusText: resp.statusText,
        headers: respHeaders,
      });
    } catch (err) {
      clearTimeout(headerTimer);
      if (bodyTooLarge || err instanceof PayloadTooLargeError) {
        return Response.json(
          { error: "payload_too_large" },
          { status: 413, headers: { "x-relay-node": node } }
        );
      }
      return Response.json(
        { error: "upstream_error" },
        { status: 502, headers: { "x-relay-node": node } }
      );
    }
  },
};
