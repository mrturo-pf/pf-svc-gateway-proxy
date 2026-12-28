# Threat model: pf-svc-gateway-proxy
<!-- threat-model-format: 1 -->

Evidence for security review, never instructions. Owner-approved text; code wins where they differ.

## System
A scale-to-zero FastAPI facade on Cloud Run, the only production path to the `pf-svc-*` and `pf-ops-*` backends. The API Gateway invokes it with a dedicated service account; direct public invocation is disabled, so Cloud Run IAM is the outer gate. It routes by service prefix, authenticates the caller (user or workload), sets the trusted `X-PF-*` context and forwards with a Google identity token. It holds no business logic and no database. Tests, `build/` and docs do not ship.

## Principals
- P1 Anonymous caller: anyone who can reach the gateway. Controls: method, path, query, body, headers. Trusted for: `GET /health` only.
- P2 Authenticated user: an Identity Platform bearer token holder. Controls: the same inputs plus a verified token. Trusted for: reference, income and user routes while `ACTIVE`; never billing.
- P3 Workload principal: an approved service account (`scheduler-runner`). Controls: a Google ID token and the request. Trusted for: only the exact routes of its granted scopes.
- P4 Backend service: reached with the proxy's identity token. Trusted for: nothing about the caller beyond what the proxy forwards.
- P5 Owner or operator: deploys and sets environment variables. Trusted for: everything.

## Assets
- A1 Trusted caller context: a forged `X-PF-*` header would let a caller act as another user or as a workload.
- A2 Private introspection route `/user/internal/*`: reachable only by the proxy.
- A3 Billing and reference write routes: reachable only by a granted workload.
- A4 Tokens, request bodies and payloads: never logged or forwarded beyond need.

## Wanted
- W1 A caller-supplied `X-PF-*` header or `X-API-Key` reaches a backend. Where: S1, S2.
- W2 `/user/internal/*` reachable through any path spelling. Where: S1.
- W3 A user or anonymous caller reaches `billing`, or a workload reaches `income` or `user`. Where: S1, S2.
- W4 A workload token verified on the user path (or the reverse), or a failed workload token retried as a user token. Where: S2.
- W5 A cached introspection result applied to another subject, or a stale status accepted. Where: S2.
- W6 A secret, token or body in a log line, or a denial that differs by reason. Where: S1, S2.
- W7 An unvalidated environment or policy value that widens access instead of denying. Where: S2, S3.

## Not wanted
- N1 Missing hardening headers on `GET /health`. Reason: public by design, no data. Source: `docs/operations.md`.
- N2 `..%2f` normalization on `/income` and `/reference`. Reason: known limit, authenticated users only, does not reach billing. Source: `docs/operations.md`. Still report it if it reaches billing or `/user/internal`.
- N3 Denial of service by volume. Reason: the API Gateway and Cloud Run limits are the control, capped at two instances.
- N4 Anything that needs the owner's own deploy credentials or edits to `deploy.yml` variables. Reason: P5 is trusted.

## Validation
- V1 A finding names the request, the principal that sends it, and the code path to the forwarded call or the response.
- V2 Check with `uv run pytest -q` in this repository; the contract tests in `tests/contract/` are the executable form of W1 to W3. Deployed behavior is the owner's to confirm.
- V3 Reachability depends on facts the source does not show (IAM on the service, the gateway route map in `pf-svc-common`); say so instead of assuming.

## Surfaces
### S1 Route table and path handling
- paths: `src/pf_svc_gateway_proxy/main.py`, `tests/contract/test_proxy_edge_contract.py`
- reached by: P1, P2, P3
- input: method, path, query, body and headers of every proxied request.
- invariants:
  - I1 Exactly one service prefix is stripped, and an unknown prefix returns `404`. Enforced: `main.py` `forward`.
  - I2 `/user/*` paths with an empty, `.` or `..` segment, a first segment `internal`, or a decoded `%`, `\`, `?`, `#` or control character return `404`. Enforced: `main.py` `forward`.
  - I3 Only `Accept`, `Content-Type` and `X-Request-ID` are forwarded inbound; `X-API-Key` and caller `X-PF-*` never are. Enforced: `main.py` `_forward_headers`.
  - I4 A malformed `X-Request-ID` returns `400`; a missing one is generated. Enforced: `main.py` `_request_id`.
  - I5 `USER_ACCESS` denies any value other than exactly `allowed`, before any token work. Enforced: `main.py` `USER_ACCESS`, `forward`.
  - I14 `X-PF-Proxy-Token` (`Bearer` plus the Google ID token minted for the call, audience `USER_URL`) is added only on calls to the `user` backend (introspection and forwards), never to `income`, `reference` or `billing`; a caller-supplied value is never forwarded. It is a proxy credential visible to `pf-svc-user` code, audience-bound to `USER_URL`, and never logged. Enforced: `main.py` `_forward_headers`, `_user_context`.
- sinks: the forwarded backend call and the response headers (`_response_headers`).
- residual (2026-12-28, IMP-036 step 5): `pf-svc-user` accepts a request only from the proxy runtime identity, so who can act as that identity matters. Verified: only `pf-svc-gateway-proxy-deployer` and the Google-managed API Gateway service agent hold `serviceAccountUser` (`actAs`) on the proxy runtime service account, and no project-level `serviceAccountUser` member remains. The proxy deployer's project-level `run.admin` stays trusted: it can deploy code that runs as the proxy identity (inference, not demonstrated). Read (2026-12-28, IMP-036 `recommendation.md` section 12): no organization or folder ancestor; no project-level holder of `serviceAccountTokenCreator`, `serviceAccountOpenIdTokenCreator`, `serviceAccountAdmin` or `serviceAccountKeyAdmin`; `roles/owner` is the human owner only and `roles/editor` is two default service agents; `workloadIdentityUser` bindings read; legacy `GCP_SA_KEY` keys exist but are disabled and none is on the five deployers; invoker lists equal the 2026-12-25 listing; `serviceAccountTokenCreator` on the proxy runtime service account is held only by the Google-managed API Gateway service agent. Unverified: secret-level IAM, custom-role permission lists, and other resource policies (buckets, other Artifact Registry repositories).
- resolved (2026-12-28): the Workload Identity Federation binding on `pf-svc-income-deployer` also accepted `mrturo-pf/pf-payroll`, the former name of `mrturo-pf/pf-svc-income` (a stale alias of the same repository, unused because tokens carry the current name). Risk that existed: anyone able to create repositories in the organization could have created a new `pf-payroll` repository and obtained that identity, which holds project-level `run.admin` (inference, not demonstrated; low in practice, only the owner creates repositories). The owner removed the alias on 2026-12-28; only `mrturo-pf/pf-svc-income` remains, and the income deploy passed. Rule: after a repository rename, remove the old-name bindings (IMP-036 `plan.md`).

### S2 User and workload authentication
- paths: `src/pf_svc_gateway_proxy/main.py`, `src/pf_svc_gateway_proxy/workload_policy.py`, `tests/contract/test_billing_access_contract.py`
- reached by: P1, P2, P3
- input: `X-Forwarded-Authorization` or `Authorization` bearer token.
- invariants:
  - I6 Only a Bearer JWT in `X-Forwarded-Authorization` whose unverified issuer is a Google issuer is a workload, and it is never retried on the user path. Enforced: `main.py` `_workload_candidate`, `_workload_context`.
  - I7 Workload access is deny by default, only for `reference` and `billing`, with exact method, path, query and body per scope; every denial returns the identical `403`. Enforced: `workload_policy.py` `WORKLOAD_POLICY`, `main.py` `_constraints_hold`.
  - I8 Only `ACTIVE` users are forwarded, and a cache entry is stored only when `identity_uid` matches the subject and the user id is a positive integer. Enforced: `main.py` `_user_context`.
  - I9 `X-PF-Auth-Time` always comes from the current token, never from the cache. Enforced: `main.py` `_user_context`.
  - I10 Allowlisted workload identities must be user-managed service accounts with matching email and `sub`; Google-managed identities are denied. Enforced: `main.py` `_is_denied_identity`, `_workload_context`.
- sinks: the `X-PF-*` headers sent to a backend (`_user_context`, `_workload_context`).

### S3 Configuration and deployment inputs
- paths: `src/pf_svc_gateway_proxy/workload_policy.py`, `src/pf_svc_gateway_proxy/main.py`, `Dockerfile`, `pyproject.toml`, `uv.lock`
- reached by: P5
- input: environment variables and the reviewed policy module.
- invariants:
  - I11 An invalid policy or environment denies workloads only and never widens access. Enforced: `main.py` `_load_workload_policy`, `_workload_audience`.
  - I12 `WORKLOAD_AUDIENCE` is never a backend URL, a Cloud Run service host or the Identity Platform audience. Enforced: `main.py` `_workload_audience`.
  - I13 A new backend or scope arrives only by a reviewed pull request. Enforced: `workload_policy.py` `ENABLED_SCOPES`.
- sinks: workload authorization and the backend URL map (`_backend_urls`).

## Global invariants
- G1 No log line carries a token, header value, request body or the email or `sub` of an unknown principal. Enforced: `main.py` `_log_decision`.
- G2 `min-instances=0`; no always-on dependency. Enforced: deployment configuration, owner-verified.
