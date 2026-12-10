# ip-relay

Minimal, generic, secret-authenticated HTTPS IP relay (`GET /health` + `ANY /r/<host>/<path>`) with strict host allowlisting and zero-buffer SSE streaming.

- **Go server (`main.go` / `Dockerfile`):** Deploy on Render, Docker (`oci`), Linux (`cachy-nexus`), or Android Termux (`nexer`).
- **Cloudflare Worker (`worker/worker.js`):** Identical protocol on Cloudflare Edge.

## Required Environment Variables
- `RELAY_SECRET`: Shared secret verified via constant-time comparison against `X-Relay-Secret`.
- `NODE_NAME` (optional): Identifier returned in `/health` and `X-Relay-Node`.
- `ALLOWED_HOSTS` (optional): Comma-separated upstream host allowlist.
- `BIND_ADDR` / `PORT` (optional): Listen address (defaults to `0.0.0.0:${PORT:-18080}`).
