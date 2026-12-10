# pf-svc-gateway-proxy

A small scale-to-zero routing facade behind Google Cloud API Gateway.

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

## Required environment

```text
REFERENCE_URL=https://pf-svc-reference-....a.run.app
INCOME_URL=https://pf-svc-income-....a.run.app
USER_URL=https://pf-svc-user-....a.run.app
IDENTITY_PLATFORM_AUDIENCE=coreassistant-474022
USER_CONTEXT_REQUIRED=true
USER_CONTEXT_CACHE_SECONDS=60
```

The runtime identity obtains Application Default Credentials in Cloud Run. No service
account key belongs in this repository. `USER_URL` is used only for the private
proxy-to-user introspection call and user business forwarding; the proxy rejects
`/user/internal/*` so introspection cannot become a public facade route.

## Production status

The service is deployed in `us-central1` with `min-instances=0`, a maximum of two
instances, 512 MiB memory, one CPU, and a 30-second timeout. API Gateway invokes it
with a dedicated service account; direct public invocation remains disabled.

The route map includes reference, income, and user business paths (48 paths and 58
operations in the current snapshot). It publishes `/user/*` business routes only; the
private `/internal/v1/identity/introspect` route is intentionally absent. During the
staged migration, API Gateway validates
`X-API-Key`; the proxy never forwards that consumer key to a backend. Backend services
no longer own or require client API-key validation.

## Deployed integration checks

The opt-in `tests/test_deployed_integration.py` validates approved first-login and disabled-user
identities against a deployed gateway without printing tokens or response payloads. Keep these
variables in the shell only; never commit them:

```bash
export PF_GATEWAY_INTEGRATION_URL=https://pf-svc-...uc.gateway.dev
export PF_GATEWAY_FIRST_LOGIN_TOKEN='approved-first-login-id-token'
export PF_GATEWAY_DISABLED_TOKEN='approved-disabled-user-id-token'
uv run pytest tests/test_deployed_integration.py -rs
```

Without all three variables, the two tests are skipped intentionally. This keeps ordinary local
runs deterministic while making the final production-like gate executable once approved test
identities and a valid Identity Platform exchange are available.
