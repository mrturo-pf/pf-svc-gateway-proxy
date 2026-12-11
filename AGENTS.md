# AGENTS.md — pf-svc-gateway-proxy

Scale-to-zero FastAPI routing facade for the PF API Gateway. This service owns only
routing, transport, and user-context propagation concerns; business logic remains in
`pf-svc-reference`, `pf-svc-income`, and `pf-svc-user`.

## Gateway ownership

This proxy is part of the only approved production entry path for `pf-svc-*`. Direct
Cloud Run URLs are not consumer endpoints; they are reserved for this proxy, controlled
rollback, and explicitly authorized diagnostics.

## Contract

- Routes are `/reference/{path}`, `/income/{path}`, and `/user/{path}`, plus
  `GET /health`. Any other service prefix returns `404`.
- Strip exactly one service prefix before forwarding.
- Preserve query strings, request bodies, and `X-Request-ID`; forward only an allowlist
  of inbound headers (`Accept`, `Content-Type`, `X-Request-ID`), so the gateway-owned
  `X-API-Key` never reaches a backend.
- Reject `/user/internal/*` with `404`; the private introspection route must not become
  a public facade route.
- Generate a UUIDv4 when `X-Request-ID` is absent; reject malformed values with `400`.
- Forward a Google identity token to each Cloud Run backend.
- Resolve user context from the forwarded Identity Platform bearer token
  (`X-Forwarded-Authorization`, falling back to `Authorization`): verify it, then call
  the private `pf-svc-user` introspection endpoint (`/internal/v1/identity/introspect`)
  and forward `X-PF-User-ID`, `X-PF-User-Status`, and `X-PF-Auth-Time` to the backend.
  Only `ACTIVE` users are forwarded (`403` otherwise); results are cached for at most
  60 seconds. `USER_CONTEXT_REQUIRED=true` makes the token mandatory (`401` when
  absent).
- Never log API keys, tokens, request bodies, or sensitive response payloads.
- Keep `min-instances=0`; do not add an always-on dependency.

## Development

```bash
uv sync --group dev
uv run pytest
uv run ruff check src tests
uv run uvicorn pf_svc_gateway_proxy.main:app --reload --port 8080
```

## Deployment

Deploy only through the approved Cloud Run workflow after the gateway OpenAPI route
map, IAM bindings, timeout behavior, and rollback evidence are reviewed. The proxy must
run in `us-central1` and use a dedicated runtime service account.
