# Operations

Operational state and deployed checks for `pf-svc-gateway-proxy`.

## Production status

The service is deployed in `us-central1` with `min-instances=0`, a maximum of two
instances, 512 MiB memory, one CPU, and a 30-second timeout. API Gateway invokes it
with a dedicated service account; direct public invocation remains disabled.

Cloud Run runs native HTTP probes against the unauthenticated `GET /health` on port 8080.
The startup probe allows up to 120 seconds for a scale-to-zero cold start; the liveness
probe restarts an instance after about 150 seconds of continuous failure. Probes bypass
IAM, so the service stays `--no-allow-unauthenticated`.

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
