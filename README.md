# pf-svc-gateway-proxy

A small scale-to-zero routing facade behind Google Cloud API Gateway.

## Overview

```text
API Gateway /reference/* ─┐
                          ├─> pf-svc-gateway-proxy ─> pf-svc-reference
API Gateway /income/* ────┘                    ├─> pf-svc-income
API Gateway /user/* ──────┘                    └─> pf-svc-user
```

The proxy strips one public prefix, forwards the original backend path, query string,
body and `X-Request-ID`, strips the gateway-owned `X-API-Key`, and adds a Google
identity token for the target
Cloud Run service. It contains no PF business logic. API Gateway uses
`APPEND_PATH_TO_ADDRESS` to send the full prefixed path to this proxy; the proxy removes
`/reference`, `/income`, or `/user`.

## Quick start

Required environment:

```text
REFERENCE_URL=https://pf-svc-reference-....a.run.app
INCOME_URL=https://pf-svc-income-....a.run.app
USER_URL=https://pf-svc-user-....a.run.app
IDENTITY_PLATFORM_AUDIENCE=coreassistant-474022
USER_CONTEXT_CACHE_SECONDS=60
```

The runtime identity obtains Application Default Credentials in Cloud Run. No service
account key belongs in this repository. User authentication is mandatory with no
configuration switch: every proxied business request without a valid user token is
rejected with `401`; only `GET /health` is public. `USER_URL` is used only for the private
proxy-to-user introspection call and user business forwarding; the proxy rejects
`/user/internal/*` so introspection cannot become a public facade route.

```bash
uv sync --group dev
uv run ruff check src tests
uv run pytest -q
uv run uvicorn pf_svc_gateway_proxy.main:app --reload --port 8080
```

## Contribution workflow

Work on a dedicated branch and merge through a pull request to the protected `main`.
See the root [contribution workflow](https://github.com/mrturo-pf/pf-base/blob/main/AGENTS.md#repository-contribution-workflow) and this
repository's [`AGENTS.md`](AGENTS.md).

## Documentation

- [`AGENTS.md`](AGENTS.md): routing contract and rules for changing this repository.
- [`docs/operations.md`](docs/operations.md): production status and deployed
  integration checks.
