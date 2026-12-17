"""Contract tests for the billing backend, user access and workload policy v2.

Contract: improvements/records/IMP-029-scheduler-workload-authentication/
contract.md amendment 1 (sections 2, 3, 4 including G3 USER_ACCESS, 5, 6a, 7, 9,
13) and records/IMP-056-ecosystem-billing-report/plan.md step 3. Black-box tests of
the proxy app with fake backends and fake token verifiers: no network, no real
identity. Written before the implementation; they fail until it exists.
"""

from __future__ import annotations

import base64
import copy
import json
import time
from collections.abc import Callable
from typing import ClassVar
from urllib.parse import unquote

import httpx
import pytest
from starlette.responses import JSONResponse

from pf_svc_gateway_proxy import main

_REAL_ASYNC_CLIENT = httpx.AsyncClient
_VALID_ID = "550e8400-e29b-41d4-a716-446655440000"
_FWD = "X-Forwarded-Authorization"
_GOOGLE_ISSUERS = ["accounts.google.com", "https://accounts.google.com"]
_USER_ISSUER = "https://securetoken.google.com/coreassistant-474022"
_AUD = "https://gateway.test/workload-auth"
_RUNNER_EMAIL = "scheduler-runner@pf-test.iam.gserviceaccount.com"
_RUNNER_SUB = "123456789012345678901"
_PROXY_SA = "proxy-runtime@pf-test.iam.gserviceaccount.com"
_GATEWAY_SA = "gateway-backend@pf-test.iam.gserviceaccount.com"
_EMAIL_ENV = "WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_EMAIL"
_SUBJECT_ENV = "WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_SUBJECT"
_DENIED = {"detail": "Operation not permitted."}
_DENIED_BODY = JSONResponse(_DENIED).body
_INVALID = {"detail": "Invalid workload authentication."}
_BILLING_REPORT = "/billing/reports/daily"
_ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
_BILLING_ROUTE = {
    "service": "billing",
    "method": "POST",
    "path": "/reports/daily",
    "query": "empty",
    "body": "empty_or_empty_object",
}
_SYNC_ONLY = ("reference.sync",)
_BOTH = ("reference.sync", "billing.report")


class _FakeClient:
    """Capture proxy-originated HTTP calls with synthetic responses."""

    calls: ClassVar[list[dict[str, object]]] = []

    def __init__(self, *args, **kwargs) -> None:
        """Accept the production client constructor arguments."""

    async def __aenter__(self):
        """Return the fake async client."""
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        """Close the fake async client."""

    async def request(self, method, url, **kwargs):
        """Capture a forwarded backend request and return a 200."""
        self.calls.append({"via": "request", "method": method, "url": url, **kwargs})
        return httpx.Response(
            200,
            json={"ok": True},
            headers={
                "content-type": "application/json",
                "X-Request-ID": kwargs["headers"]["X-Request-ID"],
            },
        )

    async def post(self, url, **kwargs):
        """Capture a user introspection call and return an ACTIVE user."""
        self.calls.append({"via": "post", "method": "POST", "url": url, **kwargs})
        return httpx.Response(
            200,
            json={
                "identity_uid": kwargs["json"]["identity_uid"],
                "user_id": 42,
                "status": "ACTIVE",
            },
        )


class _TrippedCache(dict):
    """User cache that fails the test on any read or write."""

    def _trip(self, *args, **kwargs):
        raise AssertionError("the user cache was accessed")

    __getitem__ = __setitem__ = __delitem__ = __contains__ = _trip
    get = setdefault = pop = update = _trip


def _b64(value: object) -> str:
    """Encode one JWT segment."""
    raw = json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwt(claims: dict[str, object]) -> str:
    """Build an unsigned, JWT-looking token the proxy can read unverified."""
    return f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(claims)}.sig"


def _payload(token: str) -> dict[str, object] | None:
    """Decode the payload segment of a JWT-looking token, or None."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        value = json.loads(base64.urlsafe_b64decode(padded))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


class _Verifier:
    """Fake ``verify_oauth2_token`` checking audience, expiry, and issuer."""

    def __init__(self) -> None:
        """Start with no recorded calls and no forced error."""
        self.calls: list[tuple[str, object]] = []
        self.error: Exception | None = None

    def __call__(self, token, request=None, audience=None, **kwargs):
        """Record the call and return the unverified claims when acceptable."""
        self.calls.append((token, audience))
        if self.error is not None:
            raise self.error
        claims = _payload(token)
        if claims is None:
            raise ValueError("Wrong number of segments in token")
        if claims.get("exp", 0) < time.time():
            raise ValueError("Token expired")
        if claims.get("aud") != audience:
            raise ValueError("Token has wrong audience")
        if claims.get("iss") not in _GOOGLE_ISSUERS:
            raise ValueError("Wrong issuer")
        return claims


class _Firebase:
    """Fake ``verify_firebase_token`` accepting securetoken-issued tokens."""

    def __init__(self) -> None:
        """Start with no recorded calls, accepting valid tokens."""
        self.calls: list[str] = []
        self.reject = False

    def __call__(self, token, request=None, audience=None, **kwargs):
        """Record the call; accept only securetoken tokens unless rejecting."""
        self.calls.append(token)
        claims = _payload(token)
        if self.reject or claims is None or claims.get("iss") != _USER_ISSUER:
            raise ValueError("Not an Identity Platform token")
        return {
            "sub": "identity-42",
            "email": "owner@example.com",
            "email_verified": True,
        }


def _workload_token(**overrides: object) -> str:
    """Build a Google-issuer workload token for the runner."""
    claims: dict[str, object] = {
        "iss": "https://accounts.google.com",
        "aud": _AUD,
        "email": _RUNNER_EMAIL,
        "sub": _RUNNER_SUB,
        "email_verified": True,
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
        **overrides,
    }
    return _jwt(claims)


def _user_token() -> str:
    """Build an Identity Platform style user token."""
    return _jwt({"iss": _USER_ISSUER, "sub": "identity-42"})


async def _backend_token(audience: str) -> str:
    """Return a deterministic synthetic identity token."""
    return f"token-for:{audience}"


@pytest.fixture(autouse=True)
def _configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure synthetic backends (billing included), identities, and audience."""
    monkeypatch.setenv("REFERENCE_URL", "https://reference.test")
    monkeypatch.setenv("INCOME_URL", "https://income.test")
    monkeypatch.setenv("USER_URL", "https://user.test")
    monkeypatch.setenv("BILLING_URL", "https://billing.test")
    monkeypatch.setenv("IDENTITY_PLATFORM_AUDIENCE", "coreassistant-474022")
    monkeypatch.setenv("WORKLOAD_AUDIENCE", _AUD)
    monkeypatch.setenv(_EMAIL_ENV, _RUNNER_EMAIL)
    monkeypatch.setenv(_SUBJECT_ENV, _RUNNER_SUB)
    monkeypatch.setenv("PROXY_RUNTIME_SERVICE_ACCOUNT", _PROXY_SA)
    monkeypatch.setenv("GATEWAY_BACKEND_SERVICE_ACCOUNT", _GATEWAY_SA)
    monkeypatch.setattr(main, "_backend_token", lambda a: _backend_token(a))
    _FakeClient.calls = []
    main._user_context_cache.clear()
    monkeypatch.setattr(main.httpx, "AsyncClient", _FakeClient)


@pytest.fixture(autouse=True)
def verifier(monkeypatch: pytest.MonkeyPatch) -> _Verifier:
    """Install the fake workload token verifier."""
    fake = _Verifier()
    monkeypatch.setattr(main.id_token, "verify_oauth2_token", fake)
    return fake


@pytest.fixture(autouse=True)
def firebase(monkeypatch: pytest.MonkeyPatch) -> _Firebase:
    """Install the fake Identity Platform verifier."""
    fake = _Firebase()
    monkeypatch.setattr(main.id_token, "verify_firebase_token", fake)
    return fake


@pytest.fixture
def tripped_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail the test on any user-cache access."""
    monkeypatch.setattr(main, "_user_context_cache", _TrippedCache())


def _install_policy(
    monkeypatch: pytest.MonkeyPatch,
    scopes: tuple[str, ...] = _SYNC_ONLY,
    mutate: Callable[[dict], None] | None = None,
    enabled: tuple[str, ...] = _SYNC_ONLY,
) -> None:
    """Install a version 2 copy of the shipped policy for the given grants.

    The billing.report catalog entry is added when the shipped policy lacks it, so
    that tests of matching do not depend on the catalog test.
    """
    from pf_svc_gateway_proxy import workload_policy

    policy = copy.deepcopy(workload_policy.WORKLOAD_POLICY)
    policy["version"] = 2
    policy["scopes"].setdefault("billing.report", [copy.deepcopy(_BILLING_ROUTE)])
    policy["principals"]["scheduler-runner"]["scopes"] = list(scopes)
    if mutate is not None:
        mutate(policy)
    monkeypatch.setattr(workload_policy, "WORKLOAD_POLICY", policy)
    monkeypatch.setattr(workload_policy, "ENABLED_SCOPES", frozenset(enabled))


async def _call(
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
) -> httpx.Response:
    """Send one request through the app."""
    sent = {"X-Request-ID": _VALID_ID, **(headers or {})}
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        return await client.request(method, path, headers=sent, content=content)


def _fwd(token: str) -> dict[str, str]:
    """Return the forwarded-authorization header for a token."""
    return {_FWD: f"Bearer {token}"}


def _forwarded() -> list[dict[str, object]]:
    """Return calls the proxy forwarded to a business backend."""
    return [c for c in _FakeClient.calls if c["via"] == "request"]


def _lower(headers: dict[str, str]) -> dict[str, str]:
    """Lowercase header names."""
    return {k.lower(): v for k, v in headers.items()}


def _assert_denied(response: httpx.Response, method: str = "POST") -> None:
    """Assert the identical 403, the echoed request ID, and no backend call."""
    assert response.status_code == 403
    if method != "HEAD":
        assert response.content == _DENIED_BODY
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert _FakeClient.calls == []


async def _sync(token: str | None = None) -> httpx.Response:
    """POST /reference/sync as the runner workload."""
    return await _call(
        "POST", "/reference/sync", headers=_fwd(token or _workload_token())
    )


async def _assert_users_unaffected(firebase: _Firebase) -> None:
    """Check reference user access works and billing user access is still denied."""
    response = await _call(
        "GET", "/reference/monetary-units", headers=_fwd(_user_token())
    )
    assert response.status_code == 200
    assert _lower(_forwarded()[-1]["headers"])["x-pf-user-id"] == "42"
    seen = len(firebase.calls)
    denied = await _call("GET", _BILLING_REPORT, headers=_fwd(_user_token()))
    assert denied.status_code == 403
    assert denied.content == _DENIED_BODY
    assert len(firebase.calls) == seen


# --- (1) USER_ACCESS (G3) -----------------------------------------------------

_USER_CASES = [
    pytest.param(dict, False, id="no-token"),
    pytest.param(lambda: _fwd("opaque-token"), False, id="malformed-opaque"),
    pytest.param(lambda: {_FWD: "Basic abc123"}, False, id="malformed-scheme"),
    pytest.param(lambda: {_FWD: "Bearer"}, False, id="malformed-empty-bearer"),
    pytest.param(
        lambda: {"Authorization": "Bearer x.y"}, False, id="malformed-authorization"
    ),
    pytest.param(lambda: _fwd(_user_token()), True, id="identity-platform-token"),
    pytest.param(lambda: _fwd(_user_token()), False, id="valid-user-token"),
    pytest.param(
        lambda: {"Authorization": f"Bearer {_user_token()}"},
        False,
        id="valid-user-token-in-authorization",
    ),
    pytest.param(
        lambda: {"Authorization": f"Bearer {_workload_token()}"},
        False,
        id="google-token-only-in-authorization",
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _ALL_METHODS)
@pytest.mark.parametrize(("headers", "reject"), _USER_CASES)
async def test_billing_is_denied_to_every_non_workload_request(
    tripped_cache: None,
    verifier: _Verifier,
    firebase: _Firebase,
    method: str,
    headers: Callable[[], dict[str, str]],
    reject: bool,
) -> None:
    """Every method and credential without a workload token gets the one 403."""
    firebase.reject = reject

    response = await _call(method, _BILLING_REPORT, headers=headers())

    _assert_denied(response, method)
    assert firebase.calls == []
    assert verifier.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/billing/", "/billing/sync", "/billing/internal/x"])
async def test_billing_user_denial_covers_every_path(
    tripped_cache: None, firebase: _Firebase, path: str
) -> None:
    """The denial is per service, not per route: any billing path is denied."""
    response = await _call("POST", path, headers=_fwd(_user_token()))

    _assert_denied(response)
    assert firebase.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
@pytest.mark.parametrize(
    ("path", "target"),
    [
        pytest.param(
            "/reference/monetary-units", "https://reference.test/monetary-units"
        ),
        pytest.param("/income/payslips", "https://income.test/payslips"),
        pytest.param("/user/workspaces", "https://user.test/workspaces"),
    ],
)
async def test_reference_income_user_access_is_unchanged(
    firebase: _Firebase, method: str, path: str, target: str
) -> None:
    """With billing configured, users keep full access to the other services."""
    response = await _call(method, path, headers=_fwd(_user_token()))

    assert response.status_code == 200
    assert [c["url"] for c in _forwarded()] == [target]
    assert _lower(_forwarded()[0]["headers"])["x-pf-user-id"] == "42"
    assert len([c for c in _FakeClient.calls if c["via"] == "post"]) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/reference/sync", "/income/payslips", "/user/me"])
async def test_no_token_on_other_services_stays_401(
    firebase: _Firebase, path: str
) -> None:
    """A tokenless request to a user-accessible service is still 401."""
    response = await _call("POST", path)

    assert response.status_code == 401
    assert response.json() == {"detail": "User authentication required."}
    assert _FakeClient.calls == []


# --- (2) Google-issuer token in X-Forwarded-Authorization on billing ----------


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _ALL_METHODS)
async def test_bad_signature_google_token_on_billing_is_401(
    tripped_cache: None, verifier: _Verifier, firebase: _Firebase, method: str
) -> None:
    """A JWT-shaped Google token with a bad signature is a workload 401."""
    verifier.error = ValueError("Could not verify token signature")

    response = await _call(method, _BILLING_REPORT, headers=_fwd(_workload_token()))

    assert response.status_code == 401
    if method != "HEAD":
        assert response.json() == _INVALID
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert len(verifier.calls) == 1
    assert firebase.calls == []
    assert _FakeClient.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST", "OPTIONS", "HEAD"])
@pytest.mark.parametrize(
    "token",
    [
        pytest.param(_jwt({"iss": "https://evil.example.com"}), id="non-google-jwt"),
        pytest.param(_jwt({"iss": "accounts.google.com.evil"}), id="lookalike-issuer"),
        pytest.param(_jwt({"sub": "no-issuer"}), id="no-issuer"),
        pytest.param("opaque-token", id="non-jwt"),
        pytest.param("a.b", id="two-segments"),
    ],
)
async def test_non_google_or_non_jwt_token_on_billing_is_user_access_403(
    tripped_cache: None,
    verifier: _Verifier,
    firebase: _Firebase,
    method: str,
    token: str,
) -> None:
    """Anything not classified as a workload gets the USER_ACCESS 403."""
    response = await _call(method, _BILLING_REPORT, headers=_fwd(token))

    _assert_denied(response, method)
    assert verifier.calls == []
    assert firebase.calls == []


# --- (3) Workload policy version 2 ---------------------------------------------


def test_billing_report_scope_is_enabled_and_granted_to_the_runner_only() -> None:
    """The shipped policy enables billing.report and grants it to the runner only."""
    from pf_svc_gateway_proxy import workload_policy

    policy = workload_policy.WORKLOAD_POLICY
    assert policy["version"] == 2
    assert policy["scopes"]["billing.report"] == [_BILLING_ROUTE]
    assert frozenset(_BOTH) == workload_policy.ENABLED_SCOPES
    granted = [
        name
        for name, principal in policy["principals"].items()
        if "billing.report" in principal["scopes"]
    ]
    assert granted == ["scheduler-runner"]
    assert policy["principals"]["scheduler-runner"]["scopes"] == list(_BOTH)


@pytest.mark.asyncio
async def test_shipped_policy_forwards_the_runner_on_billing(
    tripped_cache: None,
) -> None:
    """With the shipped grant a valid runner token reaches the billing report."""
    response = await _call("POST", _BILLING_REPORT, headers=_fwd(_workload_token()))

    assert response.status_code == 200
    (call,) = _forwarded()
    assert call["url"] == "https://billing.test/reports/daily"
    assert _lower(call["headers"])["x-pf-scope"] == "billing.report"


@pytest.mark.asyncio
async def test_valid_principal_granted_nothing_is_denied_on_billing(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None
) -> None:
    """A valid principal with no grants gets 403 on POST /billing/reports/daily."""
    _install_policy(monkeypatch, scopes=())

    response = await _call("POST", _BILLING_REPORT, headers=_fwd(_workload_token()))

    _assert_denied(response)


async def _assert_policy_is_void(
    monkeypatch: pytest.MonkeyPatch, firebase: _Firebase, **install: object
) -> None:
    """Assert a valid baseline allows sync, then the given policy voids it."""
    _install_policy(monkeypatch)
    control = await _sync()
    assert control.status_code == 200, "version 2 baseline policy must be valid"
    _FakeClient.calls.clear()
    _install_policy(monkeypatch, **install)  # type: ignore[arg-type]

    response = await _sync()

    _assert_denied(response)
    _FakeClient.calls.clear()
    await _assert_users_unaffected(firebase)


def _add_route(scope: str, **fields: str):
    """Return a mutator appending a route (valid except for ``fields``) to a scope."""

    def mutate(policy: dict) -> None:
        route = {
            "service": "reference",
            "method": "GET",
            "path": "/items",
            "query": "empty",
            "body": "empty",
            **fields,
        }
        policy["scopes"][scope].append(route)

    return mutate


def _set_version(value: object):
    """Return a mutator setting the policy version."""

    def mutate(policy: dict) -> None:
        policy["version"] = value

    return mutate


def _replace_route_service(scope: str, service: str):
    """Return a mutator moving every route of a scope to another service."""

    def mutate(policy: dict) -> None:
        for route in policy["scopes"][scope]:
            route["service"] = service

    return mutate


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_add_route("reference.sync", service="income"), id="income-sync"),
        pytest.param(_add_route("reference.sync", service="user"), id="user-sync"),
        pytest.param(
            _add_route("billing.report", service="income"), id="income-in-billing"
        ),
        pytest.param(
            _add_route("billing.report", service="user"), id="user-in-billing"
        ),
        pytest.param(
            _replace_route_service("reference.sync", "income"), id="sync-all-income"
        ),
        pytest.param(
            _add_route("reference.sync", service="payments"), id="unknown-service"
        ),
    ],
)
async def test_policy_with_a_service_outside_reference_and_billing_is_void(
    monkeypatch: pytest.MonkeyPatch, firebase: _Firebase, mutate
) -> None:
    """The loader rejects any route outside {reference, billing}; all is denied."""
    await _assert_policy_is_void(monkeypatch, firebase, mutate=mutate)


@pytest.mark.asyncio
@pytest.mark.parametrize("service", ["income", "user"])
async def test_workload_is_denied_on_income_and_user_even_if_policy_grants_them(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None, service: str
) -> None:
    """No policy can open income or user to a workload."""
    _install_policy(monkeypatch, mutate=_add_route("reference.sync", service=service))

    for method, path in (("GET", f"/{service}/items"), ("POST", f"/{service}/sync")):
        _assert_denied(await _call(method, path, headers=_fwd(_workload_token())))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(
            _add_route("reference.sync", service="billing"), id="billing-in-reference"
        ),
        pytest.param(
            _add_route("billing.report", service="reference"), id="reference-in-billing"
        ),
        pytest.param(
            _replace_route_service("reference.sync", "billing"), id="sync-all-billing"
        ),
        pytest.param(
            _replace_route_service("billing.report", "reference"), id="billing-all-ref"
        ),
    ],
)
async def test_scope_prefix_must_equal_its_routes_service(
    monkeypatch: pytest.MonkeyPatch, firebase: _Firebase, mutate
) -> None:
    """A scope whose prefix differs from a route's service voids the policy."""
    await _assert_policy_is_void(monkeypatch, firebase, mutate=mutate)


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [1, 3, 0, "2", 2.0, None, True])
async def test_policy_version_must_be_exactly_2(
    monkeypatch: pytest.MonkeyPatch, firebase: _Firebase, version: object
) -> None:
    """Only the integer 2 is accepted; version 1 is rejected."""
    await _assert_policy_is_void(monkeypatch, firebase, mutate=_set_version(version))


@pytest.mark.asyncio
async def test_granted_but_not_enabled_scope_voids_the_whole_policy(
    monkeypatch: pytest.MonkeyPatch, firebase: _Firebase
) -> None:
    """Granting disabled billing.report also denies reference.sync."""
    await _assert_policy_is_void(
        monkeypatch, firebase, scopes=_BOTH, enabled=_SYNC_ONLY
    )


@pytest.mark.asyncio
async def test_enabled_and_granted_billing_report_is_forwarded(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None
) -> None:
    """With the scope enabled and granted, the report route reaches billing."""
    _install_policy(monkeypatch, scopes=_BOTH, enabled=_BOTH)

    response = await _call("POST", _BILLING_REPORT, headers=_fwd(_workload_token()))

    assert response.status_code == 200
    (call,) = _forwarded()
    assert call["method"] == "POST"
    assert call["url"] == "https://billing.test/reports/daily"
    sent = _lower(call["headers"])
    assert sent["x-pf-principal-type"] == "workload"
    assert sent["x-pf-principal"] == "scheduler-runner"
    assert sent["x-pf-scope"] == "billing.report"
    assert sent["authorization"] == "Bearer token-for:https://billing.test"
    for name in ("x-pf-user-id", "x-pf-user-status", "x-pf-auth-time"):
        assert name not in sent
    assert len(_FakeClient.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"", b"{}"])
async def test_billing_report_accepts_empty_body_and_empty_object(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None, body: bytes
) -> None:
    """The body is empty or exactly {}, and forwarded as received."""
    _install_policy(monkeypatch, scopes=_BOTH, enabled=_BOTH)
    headers = {**_fwd(_workload_token()), "Content-Type": "application/json"}

    response = await _call("POST", _BILLING_REPORT, headers=headers, content=body)

    assert response.status_code == 200
    assert _forwarded()[0]["content"] == body


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        pytest.param("POST", _BILLING_REPORT + "?date=2026-12-01", b"", id="query"),
        pytest.param("POST", _BILLING_REPORT, b'{"date":"2026-12-01"}', id="body"),
        pytest.param("POST", _BILLING_REPORT, b"{ }", id="spaced-braces"),
        pytest.param("POST", _BILLING_REPORT, b"[]", id="list-body"),
        pytest.param("GET", _BILLING_REPORT, b"", id="get"),
        pytest.param("HEAD", _BILLING_REPORT, b"", id="head"),
        pytest.param("OPTIONS", _BILLING_REPORT, b"", id="options"),
        pytest.param("POST", "/billing/reports/daily/", b"", id="trailing-slash"),
        pytest.param("POST", "/billing//reports/daily", b"", id="double-slash"),
        pytest.param("POST", "/billing/reports/Daily", b"", id="case-variant"),
        pytest.param("POST", "/billing/reports/%64aily", b"", id="percent-encoded"),
        pytest.param("POST", "/billing/reports", b"", id="other-path"),
        pytest.param("POST", "/billing/health", b"", id="health"),
    ],
)
async def test_billing_report_grant_is_limited_to_the_exact_route(
    monkeypatch: pytest.MonkeyPatch,
    tripped_cache: None,
    method: str,
    path: str,
    body: bytes,
) -> None:
    """Only POST /reports/daily with an empty query and body is granted."""
    _install_policy(monkeypatch, scopes=_BOTH, enabled=_BOTH)
    headers = {**_fwd(_workload_token()), "Content-Type": "application/json"}

    response = await _call(method, path, headers=headers, content=body)

    _assert_denied(response, method)


def _move_billing_path_to_sync(policy: dict) -> None:
    """Give billing.report the same path suffix as reference.sync."""
    policy["scopes"]["billing.report"][0]["path"] = "/sync"


@pytest.mark.asyncio
async def test_route_granted_for_billing_never_matches_under_reference(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None
) -> None:
    """A billing-only grant on /sync matches /billing/sync and not /reference/sync."""
    _install_policy(
        monkeypatch,
        scopes=("billing.report",),
        enabled=_BOTH,
        mutate=_move_billing_path_to_sync,
    )

    allowed = await _call("POST", "/billing/sync", headers=_fwd(_workload_token()))
    assert allowed.status_code == 200
    assert _lower(_forwarded()[0]["headers"])["x-pf-scope"] == "billing.report"
    assert _forwarded()[0]["url"] == "https://billing.test/sync"
    _FakeClient.calls.clear()

    denied = await _call("POST", "/reference/sync", headers=_fwd(_workload_token()))

    _assert_denied(denied)


@pytest.mark.asyncio
async def test_route_granted_for_reference_never_matches_under_billing(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None
) -> None:
    """A reference-only grant on /sync matches /reference/sync, not /billing/sync."""
    _install_policy(
        monkeypatch,
        scopes=_SYNC_ONLY,
        enabled=_BOTH,
        mutate=_move_billing_path_to_sync,
    )

    allowed = await _call("POST", "/reference/sync", headers=_fwd(_workload_token()))
    assert allowed.status_code == 200
    assert _lower(_forwarded()[0]["headers"])["x-pf-scope"] == "reference.sync"
    _FakeClient.calls.clear()

    denied = await _call("POST", "/billing/sync", headers=_fwd(_workload_token()))

    _assert_denied(denied)


@pytest.mark.asyncio
async def test_each_scope_matches_only_its_own_service_when_both_are_granted(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None
) -> None:
    """With both granted on one suffix, each service reports its own scope."""
    _install_policy(
        monkeypatch, scopes=_BOTH, enabled=_BOTH, mutate=_move_billing_path_to_sync
    )

    ref = await _call("POST", "/reference/sync", headers=_fwd(_workload_token()))
    bill = await _call("POST", "/billing/sync", headers=_fwd(_workload_token()))

    assert ref.status_code == bill.status_code == 200
    scopes = [_lower(c["headers"])["x-pf-scope"] for c in _forwarded()]
    assert scopes == ["reference.sync", "billing.report"]


# --- (4) BILLING_URL optional backend ------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("billing_url", [None, ""])
@pytest.mark.parametrize("method", ["GET", "POST", "OPTIONS", "HEAD"])
@pytest.mark.parametrize(
    "headers",
    [
        pytest.param({}, id="no-token"),
        pytest.param(_fwd(_user_token()), id="user-token"),
        pytest.param(_fwd(_workload_token()), id="workload-token"),
        pytest.param(_fwd("opaque"), id="malformed-token"),
    ],
)
async def test_unset_or_empty_billing_url_is_404_before_authentication(
    monkeypatch: pytest.MonkeyPatch,
    tripped_cache: None,
    verifier: _Verifier,
    firebase: _Firebase,
    billing_url: str | None,
    method: str,
    headers: dict[str, str],
) -> None:
    """Without BILLING_URL, billing is an unknown service whatever the caller."""
    if billing_url is None:
        monkeypatch.delenv("BILLING_URL")
    else:
        monkeypatch.setenv("BILLING_URL", billing_url)

    response = await _call(method, _BILLING_REPORT, headers=headers)

    assert response.status_code == 404
    if method != "HEAD":
        assert response.json() == {"detail": "Unknown backend service."}
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert _FakeClient.calls == []
    assert verifier.calls == []
    assert firebase.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("billing_url", [None, ""])
async def test_missing_billing_url_does_not_affect_other_services(
    monkeypatch: pytest.MonkeyPatch, billing_url: str | None
) -> None:
    """/reference, /income and /user keep working without BILLING_URL."""
    if billing_url is None:
        monkeypatch.delenv("BILLING_URL")
    else:
        monkeypatch.setenv("BILLING_URL", billing_url)

    for path, target in (
        ("/reference/monetary-units", "https://reference.test/monetary-units"),
        ("/income/payslips", "https://income.test/payslips"),
        ("/user/workspaces", "https://user.test/workspaces"),
    ):
        response = await _call("GET", path, headers=_fwd(_user_token()))
        assert response.status_code == 200
        assert _forwarded()[-1]["url"] == target
    unauth = await _call("GET", "/reference/monetary-units")
    assert unauth.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "billing_url", ["https://billing.test", "https://billing.test/"]
)
async def test_non_empty_billing_url_routes_with_the_proxy_identity_token(
    monkeypatch: pytest.MonkeyPatch, tripped_cache: None, billing_url: str
) -> None:
    """A configured billing backend gets the proxy's Google token for its URL."""
    monkeypatch.setenv("BILLING_URL", billing_url)
    _install_policy(monkeypatch, scopes=_BOTH, enabled=_BOTH)

    response = await _call("POST", _BILLING_REPORT, headers=_fwd(_workload_token()))

    assert response.status_code == 200
    (call,) = _forwarded()
    assert call["url"] == "https://billing.test/reports/daily"
    sent = _lower(call["headers"])
    assert sent["authorization"] == "Bearer token-for:https://billing.test"
    assert _FWD.lower() not in sent


# --- (5) USER_ACCESS completeness ------------------------------------------------


def _routable_services() -> frozenset[str]:
    """Return the code constant of routable services, failing clearly if absent."""
    value = getattr(main, "ROUTABLE_SERVICES", None)
    if value is None:
        pytest.fail(
            "main.ROUTABLE_SERVICES is missing: create it as a frozenset constant "
            "of every service the proxy can route, always including 'billing' "
            "(reference, income, user, billing), independent of the environment"
        )
    return frozenset(value)


def _user_access() -> dict[str, object]:
    """Return main.USER_ACCESS, failing clearly if absent."""
    value = getattr(main, "USER_ACCESS", None)
    if not isinstance(value, dict):
        pytest.fail("main.USER_ACCESS is missing or not a dict of service -> value")
    return value


def test_routable_services_constant_always_includes_billing() -> None:
    """The routable set is a code constant covering all four backends."""
    assert _routable_services() >= {"reference", "income", "user", "billing"}


def test_user_access_names_every_routable_service() -> None:
    """USER_ACCESS has an entry for every routable service (new ones are listed)."""
    table = _user_access()

    assert _routable_services() <= set(table)


def test_user_access_values_are_billing_denied_and_the_rest_allowed() -> None:
    """Billing is denied to users; reference, income and user are allowed."""
    table = _user_access()

    assert table["billing"] == "denied"
    for service in ("reference", "income", "user"):
        assert table[service] == "allowed"
    assert set(table.values()) <= {"allowed", "denied"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value",
    [
        pytest.param("denied", id="denied"),
        pytest.param("Allowed", id="capitalised"),
        pytest.param("ALLOWED", id="upper"),
        pytest.param(" allowed", id="leading-space"),
        pytest.param("allowed ", id="trailing-space"),
        pytest.param("yes", id="other-string"),
        pytest.param("", id="empty-string"),
        pytest.param(True, id="true"),
        pytest.param(None, id="none"),
        pytest.param(1, id="int"),
        pytest.param(["allowed"], id="list"),
    ],
)
async def test_any_user_access_value_other_than_exactly_allowed_denies(
    monkeypatch: pytest.MonkeyPatch,
    tripped_cache: None,
    firebase: _Firebase,
    value: object,
) -> None:
    """A service whose entry is not exactly 'allowed' is denied with the 403."""
    table = dict(_user_access())
    table["reference"] = value
    monkeypatch.setattr(main, "USER_ACCESS", table)

    response = await _call(
        "GET", "/reference/monetary-units", headers=_fwd(_user_token())
    )

    _assert_denied(response, "GET")
    assert firebase.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("broken", [{}, None, [], "allowed"], ids=repr)
async def test_missing_entry_or_non_map_user_access_denies(
    monkeypatch: pytest.MonkeyPatch,
    tripped_cache: None,
    firebase: _Firebase,
    broken: object,
) -> None:
    """A missing entry or a table that is not a map denies every user request."""
    _user_access()
    monkeypatch.setattr(main, "USER_ACCESS", broken)

    response = await _call(
        "GET", "/reference/monetary-units", headers=_fwd(_user_token())
    )

    _assert_denied(response, "GET")
    assert firebase.calls == []


# --- (6) /user/internal path forms ---------------------------------------------

_INTERNAL_TAIL = "internal/v1/identity/introspect"
_INTERNAL_FORMS = [
    pytest.param(f"/user/{_INTERNAL_TAIL}", id="plain"),
    pytest.param(f"/user/./{_INTERNAL_TAIL}", id="dot"),
    pytest.param(f"/user/../user/{_INTERNAL_TAIL}", id="dotdot"),
    pytest.param(f"/user/%2e/{_INTERNAL_TAIL}", id="encoded-dot"),
    pytest.param(f"/user/%2E/{_INTERNAL_TAIL}", id="encoded-dot-upper"),
    pytest.param(f"/user/%2e%2e/user/{_INTERNAL_TAIL}", id="encoded-dotdot"),
    pytest.param(f"/user//{_INTERNAL_TAIL}", id="double-slash"),
    pytest.param("/user/%69nternal/v1/identity/introspect", id="encoded-letter"),
    pytest.param("/user/internal", id="bare-internal"),
]


async def _asgi(method: str, raw_path: str, headers: dict[str, str]) -> int:
    """Call the app with a hand-built scope (as a server decodes it); return status."""
    scope: dict[str, object] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": unquote(raw_path),
        "raw_path": raw_path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "server": ("proxy", 80),
        "client": ("127.0.0.1", 1234),
    }
    sent: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    await main.app(scope, receive, send)
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("raw_path", _INTERNAL_FORMS)
async def test_user_internal_forms_are_never_forwarded(
    raw_path: str, method: str
) -> None:
    """No spelling of /user/internal reaches the backend with the proxy token."""
    headers = {"X-Request-ID": _VALID_ID, **_fwd(_user_token())}

    status = await _asgi(method, raw_path, headers)

    assert status in {400, 403, 404}
    assert _forwarded() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("raw_path", _INTERNAL_FORMS)
async def test_user_internal_forms_are_denied_to_workloads_too(
    monkeypatch: pytest.MonkeyPatch, raw_path: str
) -> None:
    """A granted workload cannot reach /user/internal in any form either."""
    _install_policy(monkeypatch, scopes=_BOTH, enabled=_BOTH)
    headers = {"X-Request-ID": _VALID_ID, **_fwd(_workload_token())}

    status = await _asgi("POST", raw_path, headers)

    assert status in {400, 403, 404}
    assert _forwarded() == []


_HARDENED_FORMS = [
    # (a) double-encoded: decodes once to a string that still contains "%"
    pytest.param("/user/%252e%252e/internal/v1/identity/introspect", id="dbl-dotdot"),
    pytest.param("/user/%252e/internal/x", id="dbl-dot"),
    pytest.param("/user/%2569nternal/v1/identity/introspect", id="dbl-letter"),
    pytest.param("/user/%252F..%252Finternal/x", id="dbl-slash-dotdot"),
    # (b) decoded backslash
    pytest.param("/user/%5c..%5cinternal/x", id="backslash-dotdot"),
    pytest.param("/user/..%5cinternal/x", id="dotdot-backslash"),
    # (c) decoded "?" and "#" that would truncate the forwarded URL
    pytest.param("/user/x%3Finternal/y", id="decoded-question"),
    pytest.param("/user/x%23/internal", id="decoded-hash"),
    pytest.param("/user/%3F/internal", id="question-segment"),
    # (d) decoded control characters and NUL
    pytest.param("/user/x%0aintern/y", id="decoded-newline"),
    pytest.param("/user/%00/internal", id="decoded-nul"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("raw_path", _HARDENED_FORMS)
async def test_user_path_hardening_forms_never_reach_the_backend(
    raw_path: str, method: str
) -> None:
    """Paths a backend could normalize into /internal are denied, never a 500."""
    headers = {"X-Request-ID": _VALID_ID, **_fwd(_user_token())}

    status = await _asgi(method, raw_path, headers)

    assert status < 500
    assert status in {400, 403, 404}
    assert _forwarded() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("raw_path", _HARDENED_FORMS)
async def test_user_path_hardening_forms_are_denied_to_workloads_too(
    monkeypatch: pytest.MonkeyPatch, raw_path: str
) -> None:
    """A granted workload cannot reach those forms either."""
    _install_policy(monkeypatch, scopes=_BOTH, enabled=_BOTH)
    headers = {"X-Request-ID": _VALID_ID, **_fwd(_workload_token())}

    status = await _asgi("POST", raw_path, headers)

    assert status < 500
    assert status in {400, 403, 404}
    assert _forwarded() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_user_normal_paths_with_trailing_slash_still_forward(
    method: str,
) -> None:
    """Regression guard: ordinary /user paths, trailing slash included, pass."""
    headers = {"X-Request-ID": _VALID_ID, **_fwd(_user_token())}

    assert await _asgi(method, "/user/me/profile", headers) == 200
    assert await _asgi(method, "/user/me/profile/", headers) == 200

    assert [c["url"] for c in _forwarded()] == [
        "https://user.test/me/profile",
        "https://user.test/me/profile/",
    ]


# --- (7) reference.sync workload path unchanged ----------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"", b"{}"])
async def test_reference_sync_workload_path_is_unchanged(
    tripped_cache: None, verifier: _Verifier, firebase: _Firebase, body: bytes
) -> None:
    """Shipped policy: the runner reaches /reference/sync with workload headers."""
    token = _workload_token()
    headers = {**_fwd(token), "Content-Type": "application/json"}

    response = await _call("POST", "/reference/sync", headers=headers, content=body)

    assert response.status_code == 200
    assert verifier.calls == [(token, _AUD)]
    assert firebase.calls == []
    (call,) = _forwarded()
    assert call["url"] == "https://reference.test/sync"
    assert call["content"] == body
    sent = _lower(call["headers"])
    assert sent["x-pf-principal-type"] == "workload"
    assert sent["x-pf-principal"] == "scheduler-runner"
    assert sent["x-pf-scope"] == "reference.sync"
    assert sent["authorization"] == "Bearer token-for:https://reference.test"
    assert not [k for k in sent if k.startswith("x-pf-user")]
    assert len(_FakeClient.calls) == 1
