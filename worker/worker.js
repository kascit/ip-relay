const DEFAULT_ALLOWED = [
  "generativelanguage.googleapis.com",
  "api.groq.com",
  "openrouter.ai",
  "api.openai.com",
  "api.anthropic.com",
  "api.x.ai",
];

function timingSafeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const colo = request.cf?.colo || "edge";
    const node = `cf-${colo.toLowerCase()}`;

    if (url.pathname === "/health") {
      return Response.json(
        { ok: true, node, colo, country: request.cf?.country || "unknown", proto: "ip-relay/1" },
        { headers: { "x-relay-node": node } }
      );
    }

    if (!url.pathname.startsWith("/r/")) {
      return Response.json({ error: "not_found" }, { status: 404 });
    }

    const provided = request.headers.get("x-relay-secret") || "";
    if (!env.RELAY_SECRET || !timingSafeEqual(provided, env.RELAY_SECRET)) {
      return Response.json({ error: "unauthorized" }, { status: 401 });
    }

    const trimmed = url.pathname.slice(3);
    const slash = trimmed.indexOf("/");
    const targetHost = (slash >= 0 ? trimmed.slice(0, slash) : trimmed).toLowerCase();
    const targetPath = slash >= 0 ? trimmed.slice(slash) : "/";

    const allowed = (env.ALLOWED_HOSTS ? env.ALLOWED_HOSTS.split(",") : DEFAULT_ALLOWED)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    if (!targetHost || !allowed.includes(targetHost)) {
      return Response.json({ error: "host_not_allowed" }, { status: 403 });
    }

    const targetUrl = `https://${targetHost}${targetPath}${url.search}`;
    const fwdHeaders = new Headers();
    for (const [k, v] of request.headers.entries()) {
      const kl = k.toLowerCase();
      if (
        kl === "host" ||
        kl === "x-relay-secret" ||
        kl.startsWith("cf-") ||
        kl.startsWith("x-forwarded-") ||
        kl === "x-real-ip" ||
        kl === "true-client-ip" ||
        kl === "forwarded" ||
        kl === "cdn-loop"
      ) {
        continue;
      }
      fwdHeaders.set(k, v);
    }

    const upstreamReq = new Request(targetUrl, {
      method: request.method,
      headers: fwdHeaders,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "follow",
    });

    const resp = await fetch(upstreamReq);
    const respHeaders = new Headers(resp.headers);
    respHeaders.set("x-relay-node", node);
    return new Response(resp.body, {
      status: resp.status,
      statusText: resp.statusText,
      headers: respHeaders,
    });
  },
};
