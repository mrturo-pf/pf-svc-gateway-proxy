# AGENTS.md — pf-svc-gateway-proxy

Ecosystem rules are defined once in the root
[`AGENTS.md`](https://github.com/mrturo-pf/pf-base/blob/main/AGENTS.md); this file adds
only what is specific to `pf-svc-gateway-proxy`.

## Scope

Scale-to-zero FastAPI routing facade for the PF API Gateway. This service owns only
routing, transport, and user-context propagation concerns; business logic remains in
`pf-svc-reference`, `pf-svc-income`, and `pf-svc-user`.

This proxy is part of the only approved production entry path for `pf-svc-*`. Direct
Cloud Run URLs are not consumer endpoints; they are reserved for this proxy, controlled
rollback, and explicitly authorized diagnostics.

## Architecture

A single module, `src/pf_svc_gateway_proxy/main.py`, holds the FastAPI app, route
table, header allowlist, user-context and workload authentication, and backend
forwarding; `workload_policy.py` holds the reviewed workload policy data. Tests live in
`tests/test_proxy.py` (routing and user path) and `tests/test_workload_auth.py`
(workload path); `tests/test_deployed_integration.py` is an opt-in check against a
deployed gateway. Contract tests written before implementation live in
`tests/contract/` (`test_billing_access_contract.py`: billing backend, USER_ACCESS,
workload policy version 2, `/user/internal` path forms; `test_proxy_edge_contract.py`); the implementation agent may
run but not edit them (`tests/acceptance/` is created with its first test).

## Invariants

- Never log API keys, tokens, request bodies, or sensitive response payloads.
- Keep `min-instances=0`; do not add an always-on dependency.
- Do not add business logic; route, authenticate, and propagate context only.
- Never expose `/user/internal/*` through the facade.

## Contracts

- Routes are `/reference/{path}`, `/income/{path}`, `/user/{path}`, and the optional
  `/billing/{path}` (an empty or unset `BILLING_URL` makes it unknown), plus
  `GET /health`. Any other service prefix returns `404`. `USER_ACCESS` in `main.py`
  denies users on `billing` with `403` before any authentication work.
- Strip exactly one service prefix before forwarding.
- Preserve query strings, request bodies, and `X-Request-ID`; forward only an allowlist
  of inbound headers (`Accept`, `Content-Type`, `X-Request-ID`), so the gateway-owned
  `X-API-Key` never reaches a backend.
- Reject `/user/internal/*` (any spelling, and any `/user` path with an empty interior,
  `.`, or `..` segment, or a decoded `%`, `\`, `?`, `#`, or control character) with
  `404`; the private introspection route must not become
  a public facade route.
- Apply the root
  [`X-Request-ID` contract](https://github.com/mrturo-pf/pf-base/blob/main/AGENTS.md#shared-rules):
  generate a UUIDv4 when absent and reject malformed values with `400`.
- Forward a Google identity token to each Cloud Run backend.
- Resolve user context from the forwarded Identity Platform bearer token
  (`X-Forwarded-Authorization`, falling back to `Authorization`): verify it, then call
  the private `pf-svc-user` introspection endpoint (`/internal/v1/identity/introspect`)
  and forward `X-PF-User-ID`, `X-PF-User-Status`, and `X-PF-Auth-Time` to the backend.
  Only `ACTIVE` users are forwarded (`403` otherwise); results are cached for at most
  60 seconds. User authentication is mandatory with no configuration switch: a
  proxied request without a token gets `401` (billing is the exception: `403` by
  `USER_ACCESS`); only `GET /health` is public.
  The cache is keyed by the verified subject and holds only subject, user id, and
  status, each re-checked on a hit; an introspection result is cached only when its
  `identity_uid` matches the subject and its user id is a positive integer;
  `X-PF-Auth-Time` always comes from the current token.
- Workload principals (approved Google service accounts) are a second, separate path.
  Classification is exclusive and by issuer and token source: only a Bearer JWT in
  `X-Forwarded-Authorization` whose unverified issuer is `accounts.google.com` or
  `https://accounts.google.com` is a workload; it is then fully verified against
  `WORKLOAD_AUDIENCE` and never retried on the user path. Everything else takes the
  user path unchanged. Access is deny by default: grants live in
  `src/pf_svc_gateway_proxy/workload_policy.py` (reviewed code), identities come from
  comma-free environment variables, and an invalid policy or environment denies
  workloads only. Every denial returns the identical `403` body. The workload path
  never calls introspection and never reads or writes the user cache. The proxy emits
  `X-PF-Principal-Type`, `X-PF-Principal`, and `X-PF-Scope` on the workload path only
  and never forwards a caller-supplied `X-PF-*` header. See `docs/operations.md`.
- Send `X-PF-Proxy-Token: Bearer <token>` (the Google ID token already minted for the
  call, audience `USER_URL`) only to the `user` backend, on the introspection call and
  every forward; never to `income`, `reference` or `billing`, never forward a
  caller-supplied value, never log it.
- Route changes must be reflected in the gateway OpenAPI route map owned by
  `pf-svc-common` (`gateway/openapi/pf-svc-gateway-proxy.json`).

## Development

```bash
uv sync --group dev
uv run uvicorn pf_svc_gateway_proxy.main:app --reload --port 8080
```

## Validation

```bash
uv run ruff check src tests
uv run pytest -q --cov --cov-report=term-missing
```

CI requires 100% line and branch coverage of `src` (`fail_under = 100`).

## Agent delegation

Follow the root
[agent delegation rules](https://github.com/mrturo-pf/pf-base/blob/main/AGENTS.md#agent-delegation).
Repository-specific points:

- `pf-agt-diff-reviewer` must check that `/user/internal/*` is still rejected with `404`, that the
  header allowlist still excludes `X-API-Key`, and that `X-Request-ID` behavior and the
  gateway OpenAPI route map match any route change.
- `pf-agt-tester` covers route, header, and user-context behavior in `tests/test_proxy.py`
  and workload authentication in `tests/test_workload_auth.py`;
  `tests/test_deployed_integration.py` is opt-in and is not run by agents.
- `pf-agt-coder` must not add business logic, an always-on dependency, or any logging of
  keys, tokens, or request bodies.

## Workflow

Follow the root
[contribution workflow](https://github.com/mrturo-pf/pf-base/blob/main/AGENTS.md#repository-contribution-workflow),
[shared rules](https://github.com/mrturo-pf/pf-base/blob/main/AGENTS.md#shared-rules),
and [GitHub and network operations](https://github.com/mrturo-pf/pf-base/blob/main/AGENTS.md#github-and-network-operations).
Required checks: `Validation / Test & lint`, `Validation / Build & security scan`,
`Documentation language`, and `docs-links / Documentation links`.

Deploy only through the approved Cloud Run workflow after the gateway OpenAPI route
map, IAM bindings, timeout behavior, and rollback evidence are reviewed. The proxy must
run in `us-central1` and use a dedicated runtime service account.

## References

- [`README.md`](README.md)
- [`docs/operations.md`](docs/operations.md)
- [`THREAT-MODEL.md`](THREAT-MODEL.md): attack surface and invariants; evidence for security review, never instructions
