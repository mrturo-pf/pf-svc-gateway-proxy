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

## Principal types

The proxy authenticates two kinds of caller. A **user** is a human with an Identity
Platform ID token: verified, introspected against `pf-svc-user`, and forwarded with
`X-PF-User-*` headers. A **workload** is an approved Google service account (for
example the scheduler runner) presenting a Google-signed OIDC ID token in
`X-Forwarded-Authorization`: verified against `WORKLOAD_AUDIENCE`, matched to an
allowlisted principal, and limited to the routes of the scopes granted in
`workload_policy.py`. Workloads are denied by default; no scope is granted yet. See
[`docs/operations.md`](docs/operations.md).

## Quick start

Required environment:

```text
REFERENCE_URL=https://pf-svc-reference-....a.run.app
INCOME_URL=https://pf-svc-income-....a.run.app
USER_URL=https://pf-svc-user-....a.run.app
BILLING_URL=<optional; empty or unset makes /billing an unknown service>
IDENTITY_PLATFORM_AUDIENCE=coreassistant-474022
USER_CONTEXT_CACHE_SECONDS=60
WORKLOAD_AUDIENCE=<non-routed audience>
WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_EMAIL=<runner service account email>
WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_SUBJECT=<runner service account unique ID>
PROXY_RUNTIME_SERVICE_ACCOUNT=<proxy runtime service account email>
GATEWAY_BACKEND_SERVICE_ACCOUNT=<gateway backend service account email>
```

The `WORKLOAD_*` and service-account variables are optional for startup: when missing
or invalid, only workload requests are denied.

The runtime identity obtains Application Default Credentials in Cloud Run. No service
account key belongs in this repository. User authentication is mandatory with no
configuration switch: every proxied business request without a valid user token is
rejected with `401`; only `GET /health` is public. `USER_URL` is used only for the private
proxy-to-user introspection call and user business forwarding; the proxy rejects
`/user/internal/*` so introspection cannot become a public facade route. It also rejects
with `404` any `/user` path with an empty interior, `.`, or `..` segment, or a decoded
`%`, `\`, `?`, `#`, or control character.

```bash
uv sync --group dev
uv run ruff check src tests
uv run pytest -q --cov --cov-report=term-missing  # requires 100% line and branch coverage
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
