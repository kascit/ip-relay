import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.js";

test("health supports GET/HEAD and rejects POST with 405", async () => {
  const getResp = await worker.fetch(new Request("https://relay.example/health"), { RELAY_SECRET: "s3cr3t" });
  assert.equal(getResp.status, 200);
  assert.equal(getResp.headers.get("x-relay-node"), "cf-edge");
  const body = await getResp.json();
  assert.equal(body.ok, true);
  assert.equal(body.proto, "ip-relay/1");

  const headResp = await worker.fetch(new Request("https://relay.example/health", { method: "HEAD" }), {
    RELAY_SECRET: "s3cr3t",
  });
  assert.equal(headResp.status, 200);
  assert.equal(await headResp.text(), "");

  const postResp = await worker.fetch(new Request("https://relay.example/health", { method: "POST" }), {
    RELAY_SECRET: "s3cr3t",
  });
  assert.equal(postResp.status, 405);
  assert.equal(postResp.headers.get("allow"), "GET, HEAD");
});

test("auth fail-closed, allowlist, header stripping, redirect=manual, and 502 on fetch error", async () => {
  const env = { RELAY_SECRET: "s3cr3t", ALLOWED_HOSTS: "api.groq.com" };

  // Missing env RELAY_SECRET -> fail-closed 401
  const noEnvSecret = await worker.fetch(
    new Request("https://relay.example/r/api.groq.com/v1/models", { headers: { "X-Relay-Secret": "s3cr3t" } }),
    {}
  );
  assert.equal(noEnvSecret.status, 401);

  // Missing secret header
  const unauth = await worker.fetch(new Request("https://relay.example/r/api.groq.com/v1/models"), env);
  assert.equal(unauth.status, 401);

  // Wrong secret (different length)
  const wrongLen = await worker.fetch(
    new Request("https://relay.example/r/api.groq.com/v1/models", { headers: { "X-Relay-Secret": "short" } }),
    env
  );
  assert.equal(wrongLen.status, 401);

  // Disallowed host and URL-confusion attempts
  for (const badPath of [
    "/r/evil.example.com/secret",
    "/r/api.groq.com:8443/v1/models",
    "/r/api.groq.com@evil.example.com/v1/models",
  ]) {
    const denied = await worker.fetch(
      new Request(`https://relay.example${badPath}`, { headers: { "X-Relay-Secret": "s3cr3t" } }),
      env
    );
    assert.equal(denied.status, 403, `expected 403 for ${badPath}`);
  }

  // Invalid Content-Length -> 400
  for (const badLen of ["-5", "12abc"]) {
    const badCl = await worker.fetch(
      new Request("https://relay.example/r/api.groq.com/v1/models", {
        method: "POST",
        headers: { "X-Relay-Secret": "s3cr3t", "Content-Length": badLen },
      }),
      env
    );
    assert.equal(badCl.status, 400, `expected 400 for Content-Length=${badLen}`);
  }

  // Oversized Content-Length -> 413
  const tooBig = await worker.fetch(
    new Request("https://relay.example/r/api.groq.com/v1/models", {
      method: "POST",
      headers: { "X-Relay-Secret": "s3cr3t", "Content-Length": "999999999" },
    }),
    { ...env, MAX_BODY_BYTES: "2048" }
  );
  assert.equal(tooBig.status, 413);

  // Successful forward with stubbed global fetch
  const origFetch = globalThis.fetch;
  let seenUrl = "";
  let seenInit = null;
  globalThis.fetch = async (u, init) => {
    seenUrl = u;
    seenInit = init;
    return new Response('{"data":[]}', { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    const ok = await worker.fetch(
      new Request("https://relay.example/r/api.groq.com/openai/v1/models?limit=1", {
        method: "GET",
        headers: {
          "X-Relay-Secret": "s3cr3t",
          "X-Forwarded-For": "1.2.3.4",
          "CF-Connecting-IP": "1.2.3.4",
          "Proxy-Connection": "keep-alive",
          Connection: "x-hop-custom",
          "X-Hop-Custom": "drop-me",
          Authorization: "Bearer upstream-key",
        },
      }),
      env
    );
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("x-relay-node"), "cf-edge");
    assert.equal(seenUrl, "https://api.groq.com/openai/v1/models?limit=1");
    assert.equal(seenInit.redirect, "manual");
    assert.ok(seenInit.signal);
    assert.equal(seenInit.signal.aborted, false);
    assert.equal(seenInit.headers.get("x-relay-secret"), null);
    assert.equal(seenInit.headers.get("x-forwarded-for"), null);
    assert.equal(seenInit.headers.get("cf-connecting-ip"), null);
    assert.equal(seenInit.headers.get("proxy-connection"), null);
    assert.equal(seenInit.headers.get("x-hop-custom"), null);
    assert.equal(seenInit.headers.get("authorization"), "Bearer upstream-key");

    // Fetch error -> 502 JSON so HAProxy retries
    globalThis.fetch = async () => {
      throw new Error("network down");
    };
    const errResp = await worker.fetch(
      new Request("https://relay.example/r/api.groq.com/openai/v1/models", {
        headers: { "X-Relay-Secret": "s3cr3t" },
      }),
      env
    );
    assert.equal(errResp.status, 502);
    assert.equal(errResp.headers.get("x-relay-node"), "cf-edge");
    const errJson = await errResp.json();
    assert.equal(errJson.error, "upstream_error");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("streaming body without Content-Length enforces MAX_BODY_BYTES with 413", async () => {
  const env = { RELAY_SECRET: "s3cr3t", ALLOWED_HOSTS: "api.groq.com", MAX_BODY_BYTES: "1024" };
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_u, init) => {
    const reader = init.body.getReader();
    while (true) {
      const { done } = await reader.read();
      if (done) break;
    }
    return new Response("ok", { status: 200 });
  };
  try {
    const bigStream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(600));
        controller.enqueue(new Uint8Array(600));
        controller.close();
      },
    });
    const req = new Request("https://relay.example/r/api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: { "X-Relay-Secret": "s3cr3t" },
      body: bigStream,
      duplex: "half",
    });
    const resp = await worker.fetch(req, env);
    assert.equal(resp.status, 413);
    const body = await resp.json();
    assert.equal(body.error, "payload_too_large");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("header timeout timer is cleared once response headers arrive so SSE streams survive", async () => {
  const env = { RELAY_SECRET: "s3cr3t", ALLOWED_HOSTS: "api.groq.com" };
  const origFetch = globalThis.fetch;
  let capturedSignal = null;
  globalThis.fetch = async (_u, init) => {
    capturedSignal = init.signal;
    const sse = new ReadableStream({
      async start(controller) {
        const enc = new TextEncoder();
        controller.enqueue(enc.encode("data: chunk1\n\n"));
        await new Promise((r) => setTimeout(r, 30));
        controller.enqueue(enc.encode("data: chunk2\n\n"));
        controller.close();
      },
    });
    return new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } });
  };
  try {
    const resp = await worker.fetch(
      new Request("https://relay.example/r/api.groq.com/openai/v1/chat/completions", {
        headers: { "X-Relay-Secret": "s3cr3t" },
      }),
      env
    );
    assert.equal(resp.status, 200);
    const text = await resp.text();
    assert.equal(text, "data: chunk1\n\ndata: chunk2\n\n");
    assert.equal(capturedSignal.aborted, false);
  } finally {
    globalThis.fetch = origFetch;
  }
});
