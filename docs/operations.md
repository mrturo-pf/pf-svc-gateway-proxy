# Operations

Operational state and deployed checks for `pf-svc-gateway-proxy`.

## Production status

The service is deployed in `us-central1` with `min-instances=0`, a maximum of two
instances, 512 MiB memory, one CPU, and a 300-second timeout. API Gateway invokes it
with a dedicated service account; direct public invocation remains disabled.

Cloud Run runs native HTTP probes against the unauthenticated `GET /health` on port 8080.
The startup probe allows up to 120 seconds for a scale-to-zero cold start; the liveness
probe restarts an instance after about 150 seconds of continuous failure. Probes bypass
IAM, so the service stays `--no-allow-unauthenticated`.

The route map includes reference, income, and user business paths (48 paths and 58
operations in the current snapshot). It publishes `/user/*` business routes only; the
private `/internal/v1/identity/introspect` route is intentionally absent. During the
staged migration, API Gateway authenticates the caller; the consumer `X-API-Key` was
retired by `IMP-021` and is not a valid credential, and the proxy strips any `X-API-Key`
and never forwards it to a backend. Backend services do not own or require client API-key
validation.


## Billing backend, user access, and `/user/internal`

`billing` is an optional backend like `user`: an empty or unset `BILLING_URL` makes
`/billing/*` an unknown service (`404`, `Unknown backend service.`) before any
authentication; when set, requests are forwarded with the proxy's Google identity token.
`deploy.yml` reads the optional `BILLING_URL` GitHub variable, fails the deploy when a
non-empty value is not an `https://` URL on a `*.run.app` host, and grants the proxy
runtime account `roles/run.invoker` on `pf-ops-billing` only when it is non-empty.

`USER_ACCESS` in `main.py` maps every routable service (`ROUTABLE_SERVICES`) to
`allowed` or `denied` for the user path (reference, income, and user are allowed;
billing is denied). Any value other than exactly `allowed`, a missing entry, or a table
that is not a map denies. A denied user-path request (any method) gets `403`
`{"detail": "Operation not permitted."}` (identical to the workload denial) before token
verification, introspection, or user-cache access, and logs `user_path_denied` with
`service`, `method`, and `reason_code` (`workload_only` or `user_access_invalid`).
Billing is therefore reachable only by a granted workload.

The proxy rejects with `404` (`Unknown backend route.`) any `/user/*` path whose decoded
form contains an empty interior segment, a `.` or `..` segment (a trailing slash is
allowed), a first segment `internal`, or any `%`, `\`, `?`, `#`, or control character
(below 0x20, NUL, newline, or 0x7f), including `%2e`, `%2e%2e`, `//`, and `%69nternal`
spellings.

Known limit (pre-existing, not fixed here): the `..` and `.` hardening applies to
`/user` only. `/income` and `/reference` normalization through `..%2f` is existing
behavior reachable only by authenticated users and does not reach billing.

## Workload authentication

Besides users, the proxy accepts approved service accounts (workloads). The policy is
the reviewed Python module `src/pf_svc_gateway_proxy/workload_policy.py`
(`WORKLOAD_POLICY`, `ENABLED_SCOPES`): schema `version` 2 only (any other value voids
the policy), a catalog of scopes (`reference.sync`, `reference.export`,
`reference.write`, and `billing.report`), each with routes constrained by service
(`reference` or `billing`, equal to the scope prefix; `income` and `user` can never be
granted), exact method, exact path, query, and body, plus the principals
(`scheduler-runner`) and the scopes granted to each. `scheduler-runner` is granted
`reference.sync` and `billing.report` (the daily cost report, IMP-056); a grant is added or removed by a reviewed pull request (reverting
it is the rollback), and only scopes in `ENABLED_SCOPES` can be granted. The policy
and the environment are validated on every workload request;
an invalid policy denies workloads only, never the user path or startup. Re-validating
on every request is a deliberate deviation from "lazy, once": it is cheap and safer,
because a broken environment can never be cached as valid.

Before a token is classified as a workload candidate, its total length (at most 8192
characters) and each segment (at most 4096 characters) are bounded; real Google ID
tokens are about 1 KB to 2 KB. Larger tokens are not decoded and take the unchanged
user path. Classification never raises, and any verifier failure other than a
transport error is a `401` (`invalid_token`), never a `500`.

Environment variables (set by `deploy.yml` from the GitHub `GCP` environment variables
and the workflow's service-account values; no value may contain a comma):

| Variable | Meaning |
| --- | --- |
| `WORKLOAD_AUDIENCE` | Audience of workload ID tokens: at most 256 characters, no whitespace or commas, never a backend URL, `IDENTITY_PLATFORM_AUDIENCE`, or a `*.run.app` URL |
| `WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_EMAIL` | Allowlisted service account email |
| `WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_SUBJECT` | Its unique ID (`sub`); email and `sub` must both match |
| `PROXY_RUNTIME_SERVICE_ACCOUNT` | Denylisted: the proxy runtime account |
| `GATEWAY_BACKEND_SERVICE_ACCOUNT` | Denylisted: the gateway backend account |

A missing variable produces a workflow warning, not a failed deploy. `deploy.yml` also
blanks, with a warning, any value that contains a character outside `[A-Za-z0-9@._:/-]`,
contains a newline, or starts with `^`; the proxy then denies workloads. The deploy never
fails on these checks.

`WORKLOAD_AUDIENCE` rules: it must parse as an absolute URL (`scheme://`) with a
non-empty host, so a URN such as `urn:pf:workload` is rejected; its host may not be a
`*.run.app` host (or `run.app` itself, case-insensitive, any port or path); it may not be
a backend URL or the Identity Platform audience, and it has at most 256 characters. The
proxy itself rejects whitespace and commas; the deploy workflow additionally keeps only
values made of `[A-Za-z0-9@._:/-]` (see the screening above). The intended audience is a
path on the gateway host.

Identity rule: the allowlisted email must be a user-managed service account of the exact
form `<name>@<project>.iam.gserviceaccount.com`, where `<name>` has 6 to 30 characters,
starts with a lowercase letter, contains only lowercase letters, digits, and hyphens, and
does not end with a hyphen. Google-managed identities are denied: projects starting with
`gcp-sa-` or ending in `-robot` or `-robot-prod`, `service-<digits>` agents, and the
appspot, cloudbuild, cloudservices, and default compute accounts. A denied identity
appears only as reason `principal_identity_denied`.

Classification is by issuer and token source: only a Bearer JWT in
`X-Forwarded-Authorization` whose issuer is `accounts.google.com` or
`https://accounts.google.com` is a workload; everything else takes the unchanged user
path, and a failed workload token is never retried as a user token. The workload path
does not use introspection or the user cache. The proxy adds `X-PF-Principal-Type`,
`X-PF-Principal` (role name), and `X-PF-Scope` on this path only and never forwards
caller-supplied `X-PF-*` headers.

Calls to the `user` backend (the introspection call and every forward) also carry
`X-PF-Proxy-Token: Bearer <token>`, a copy of the Google identity token already minted for
that call (audience `USER_URL`, no extra token fetch) so `pf-svc-user` can verify the proxy
identity. It is never sent to `income`, `reference` or `billing`, a caller-supplied value
is never forwarded, and the token is never logged.

| Case | Status | Body |
| --- | --- | --- |
| Bad signature, expired, wrong audience, missing `email_verified`, `email`, or `sub`, or invalid `WORKLOAD_AUDIENCE` | `401` | `{"detail": "Invalid workload authentication."}` |
| Google certificate fetch or transport failure | `502` | `{"detail": "Workload authentication unavailable."}` |
| Unknown principal, scope not granted, service not `reference` or `billing`, route not in the catalog, constraint violated, percent-encoded path, or invalid policy | `403` | `{"detail": "Operation not permitted."}` (identical in every case) |

Each workload request logs one `workload_auth_decision` event with `principal_type`,
`principal` (role name or `unknown`), `scope`, `service`, `method`, `path`, `outcome`
(`allowed`, `denied`, `invalid_token`, `config_invalid`, `auth_unavailable`),
`reason_code`, `request_id`, and, for unknown principals, `email_is_service_account`.
Tokens, headers, bodies, and the email or `sub` of an unknown principal are never
logged. `proxy_request_*` events carry `principal_type` (`user` or `workload`).

To enable a scope, open a separate pull request that adds it to the principal's
`scopes` (and to `ENABLED_SCOPES` when new). Primary rollback: revert that pull
request; the next workload call gets `403`.

Emergency rollback and restore (the owner runs them; replace the placeholders):

```bash
gcloud run services describe pf-svc-gateway-proxy --project=<PROJECT_ID> --region=us-central1
gcloud run revisions list --service=pf-svc-gateway-proxy --project=<PROJECT_ID> --region=us-central1
gcloud run services update-traffic pf-svc-gateway-proxy --project=<PROJECT_ID> --region=us-central1 --to-revisions=<PREVIOUS_REVISION>=100
gcloud run services update-traffic pf-svc-gateway-proxy --project=<PROJECT_ID> --region=us-central1 --to-latest
```

The previous revision must already contain the user-cache binding fix; an older one
would undo it. Pinned-traffic note: while traffic is pinned to a named revision, a new
deploy receives 0% and the post-deploy `/health` check hits the old revision, so a green
deploy does not prove the new code serves. After any shift, run `--to-latest` and
confirm 100% on the newest revision before trusting a smoke test.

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
