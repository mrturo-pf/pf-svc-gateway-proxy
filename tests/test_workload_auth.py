"""Failing-first test matrix for IMP-029 workload authentication in the proxy.

Contract: improvements/records/IMP-029-scheduler-workload-authentication/
contract.md sections 1-5 and 8. The policy lives in
``pf_svc_gateway_proxy.workload_policy``; tokens are verified through
``main.id_token.verify_oauth2_token`` (faked here).
"""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
import time
from typing import ClassVar

import httpx
import pytest
from google.auth import exceptions as google_auth_exceptions
from starlette.responses import JSONResponse
from structlog.testing import capture_logs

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
_OTHER_SUB = "109876543210987654321"
_EMAIL_ENV = "WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_EMAIL"
_SUBJECT_ENV = "WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_SUBJECT"

_DENIED = {"detail": "Operation not permitted."}
_DENIED_BODY = JSONResponse(_DENIED).body
_INVALID = {"detail": "Invalid workload authentication."}
_UNAVAILABLE = {"detail": "Workload authentication unavailable."}
_MISSING = object()
_INTROSPECT_SUFFIX = "/internal/v1/identity/introspect"
_SPOOFED = {
    "X-PF-Principal-Type": "spoof-type",
    "X-PF-Principal": "spoof-principal",
    "X-PF-Scope": "spoof-scope",
    "X-PF-User-ID": "999",
    "X-PF-User-Status": "spoof-status",
    "X-PF-Auth-Time": "spoof-time",
}
_LOG_FIELDS = {
    "event",
    "log_level",
    "request_id",
    "principal_type",
    "principal",
    "scope",
    "service",
    "method",
    "path",
    "outcome",
    "reason_code",
    "email_is_service_account",
}


class _FakeClient:
    """Capture backend and introspection requests with synthetic responses."""

    calls: ClassVar[list[dict[str, object]]] = []

    def __init__(self, *args, **kwargs) -> None:
        """Accept the production client constructor arguments."""

    async def __aenter__(self):
        """Return the fake async client."""
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        """Close the fake async client."""

    async def request(self, method, url, **kwargs):
        """Capture the request and return a backend response."""
        self.calls.append({"method": method, "url": url, **kwargs})
        return httpx.Response(
            200,
            json={"ok": True},
            headers={
                "content-type": "application/json",
                "X-Request-ID": kwargs["headers"]["X-Request-ID"],
            },
        )

    async def post(self, url, **kwargs):
        """Return an ACTIVE local-user introspection response."""
        self.calls.append({"method": "POST", "url": url, **kwargs})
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
        raise AssertionError("the workload path touched the user cache")

    __getitem__ = __setitem__ = __delitem__ = __contains__ = _trip
    get = setdefault = pop = update = _trip


class _Verifier:
    """Fake ``verify_oauth2_token`` that checks audience, expiry, and issuer."""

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
    """Fake ``verify_firebase_token`` that accepts Identity Platform tokens."""

    def __init__(self) -> None:
        """Start with no recorded calls."""
        self.calls: list[str] = []

    def __call__(self, token, request=None, audience=None, **kwargs):
        """Record the call and accept only securetoken-issued tokens."""
        self.calls.append(token)
        claims = _payload(token)
        if claims is None or claims.get("iss") != _USER_ISSUER:
            raise ValueError("Not an Identity Platform token")
        return {
            "sub": "identity-42",
            "email": "owner@example.com",
            "email_verified": True,
        }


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


def _workload_token(**overrides: object) -> str:
    """Build a workload token; pass ``_MISSING`` to drop a claim."""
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
    return _jwt({k: v for k, v in claims.items() if v is not _MISSING})


def _user_token() -> str:
    """Build an Identity Platform style user token."""
    return _jwt({"iss": _USER_ISSUER, "sub": "identity-42"})


async def _backend_token(audience: str) -> str:
    """Return a deterministic synthetic identity token."""
    return f"token-for:{audience}"


@pytest.fixture(autouse=True)
def _configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure synthetic backends, identities, and the workload variables."""
    monkeypatch.setenv("REFERENCE_URL", "https://reference.test")
    monkeypatch.setenv("INCOME_URL", "https://income.test")
    monkeypatch.setenv("USER_URL", "https://user.test")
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


def _install_policy(
    monkeypatch: pytest.MonkeyPatch,
    scopes: tuple[str, ...] = ("reference.sync",),
    mutate=None,
):
    """Install a copy of the policy granting ``scopes`` to scheduler-runner."""
    from pf_svc_gateway_proxy import workload_policy

    policy = copy.deepcopy(workload_policy.WORKLOAD_POLICY)
    policy["principals"]["scheduler-runner"]["scopes"] = list(scopes)
    if mutate is not None:
        mutate(policy)
    monkeypatch.setattr(workload_policy, "WORKLOAD_POLICY", policy)
    return workload_policy


@pytest.fixture
def granted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Grant reference.sync to the runner and forbid any user-path use."""
    _install_policy(monkeypatch)
    _forbid_user_path(monkeypatch)


def _forbid_user_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail the test if the user path or the user cache is used."""

    async def _tripped(*args, **kwargs):
        raise AssertionError("the workload path called _user_context")

    monkeypatch.setattr(main, "_user_context", _tripped)
    monkeypatch.setattr(main, "_user_context_cache", _TrippedCache())


async def _call(
    method: str,
    path: str,
    *,
    token: str | None = None,
    header: str = _FWD,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
) -> httpx.Response:
    """Send one request through the app."""
    sent = {"X-Request-ID": _VALID_ID}
    if token is not None:
        sent[header] = f"Bearer {token}"
    sent.update(headers or {})
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        return await client.request(method, path, headers=sent, content=content)


async def _sync(token: str | None = None, **kwargs) -> httpx.Response:
    """POST /reference/sync with a workload token in the forwarded header."""
    return await _call(
        "POST", "/reference/sync", token=token or _workload_token(), **kwargs
    )


def _backend_calls() -> list[dict[str, object]]:
    """Return captured calls that went to a business backend."""
    return [
        c for c in _FakeClient.calls if not str(c["url"]).endswith(_INTROSPECT_SUFFIX)
    ]


def _introspections() -> list[dict[str, object]]:
    """Return captured user-service introspection calls."""
    return [c for c in _FakeClient.calls if str(c["url"]).endswith(_INTROSPECT_SUFFIX)]


def _lower(headers: dict[str, str]) -> dict[str, str]:
    """Lowercase header names."""
    return {k.lower(): v for k, v in headers.items()}


def _assert_denied(response: httpx.Response, method: str = "POST") -> None:
    """Assert the identical 403 and that nothing reached any backend."""
    assert response.status_code == 403
    if method != "HEAD":
        assert response.content == _DENIED_BODY
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert _FakeClient.calls == []


def _decisions(logs: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return the workload decision events."""
    return [e for e in logs if e["event"] == "workload_auth_decision"]


async def _assert_user_still_works() -> None:
    """Check that a valid Identity Platform user request still succeeds."""
    before = len(_introspections())
    response = await _call("POST", "/reference/sync", token=_user_token())
    assert response.status_code == 200
    assert len(_introspections()) == before + 1
    call = _backend_calls()[-1]
    assert call["url"] == "https://reference.test/sync"
    assert _lower(call["headers"])["x-pf-user-id"] == "42"


# --- Module contract ---------------------------------------------------------


def test_default_policy_grants_the_runner_only_reference_sync() -> None:
    """The shipped policy has the reference.sync route granted to the runner alone."""
    from pf_svc_gateway_proxy import workload_policy

    policy = workload_policy.WORKLOAD_POLICY
    assert policy["version"] == 2
    routes = policy["scopes"]["reference.sync"]
    assert any(r["service"] == "reference" and r["method"] == "POST" for r in routes)
    runner = policy["principals"]["scheduler-runner"]
    assert runner["email_env"] == _EMAIL_ENV
    assert runner["subject_env"] == _SUBJECT_ENV
    assert runner["scopes"] == ["reference.sync", "billing.report"]
    enabled = workload_policy.ENABLED_SCOPES
    assert frozenset({"reference.sync", "billing.report"}) == enabled


@pytest.mark.asyncio
async def test_shipped_default_policy_allows_the_runner_sync() -> None:
    """With the shipped grant a valid runner token reaches /sync."""
    response = await _sync()

    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_policy_module_imports_without_any_environment() -> None:
    """The pure-data policy module imports in a process with an empty environment."""
    code = (
        "import pf_svc_gateway_proxy.workload_policy as m;"
        "assert m.WORKLOAD_POLICY['version'] == 2;"
        "assert 'reference.sync' in m.ENABLED_SCOPES"
    )

    result = subprocess.run(
        [sys.executable, "-c", code],
        env={},
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr


# --- Allowed -----------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("issuer", _GOOGLE_ISSUERS)
@pytest.mark.parametrize("body", [b"", b"{}"])
async def test_valid_workload_sync_is_forwarded_with_principal_headers(
    granted: None, verifier: _Verifier, issuer: str, body: bytes
) -> None:
    """A granted runner reaches /sync with workload headers and no user context."""
    token = _workload_token(iss=issuer)
    headers = {"Content-Type": "application/json"} if body else {}

    response = await _sync(token, headers={**_SPOOFED, **headers}, content=body)

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert verifier.calls == [(token, _AUD)]
    calls = _backend_calls()
    assert len(calls) == 1
    assert calls[0]["method"] == "POST"
    assert calls[0]["url"] == "https://reference.test/sync"
    assert list(calls[0]["params"]) == []
    assert calls[0]["content"] == body
    sent = _lower(calls[0]["headers"])
    assert sent["x-pf-principal-type"] == "workload"
    assert sent["x-pf-principal"] == "scheduler-runner"
    assert sent["x-pf-scope"] == "reference.sync"
    assert sent["x-request-id"] == _VALID_ID
    assert sent["authorization"] == "Bearer token-for:https://reference.test"
    for name in ("x-pf-user-id", "x-pf-user-status", "x-pf-auth-time"):
        assert name not in sent
    assert "spoof" not in repr(sent)
    assert _introspections() == []


# --- 401 invalid workload authentication -------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims",
    [
        pytest.param({"exp": 1}, id="expired"),
        pytest.param({"aud": "https://other.test/aud"}, id="wrong-audience"),
        pytest.param({"email_verified": False}, id="email-unverified"),
        pytest.param({"email_verified": _MISSING}, id="email-verified-missing"),
        pytest.param({"email_verified": "true"}, id="email-verified-not-bool"),
        pytest.param({"email": _MISSING}, id="email-missing"),
        pytest.param({"sub": _MISSING}, id="sub-missing"),
    ],
)
async def test_invalid_workload_token_is_401(
    granted: None, firebase: _Firebase, claims: dict[str, object]
) -> None:
    """A workload token failing verification gets the fixed 401, never retried."""
    response = await _sync(_workload_token(**claims))

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert _FakeClient.calls == []
    assert firebase.calls == []


@pytest.mark.asyncio
async def test_verifier_value_error_is_401(
    granted: None, verifier: _Verifier, firebase: _Firebase
) -> None:
    """A verifier rejection (bad signature) is the fixed 401."""
    verifier.error = ValueError("Could not verify token signature")

    response = await _sync()

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert verifier.calls
    assert _FakeClient.calls == []
    assert firebase.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "audience",
    [
        pytest.param("", id="empty"),
        pytest.param("https://gateway.test/a,b", id="comma"),
        pytest.param("https://gateway.test/a b", id="space"),
        pytest.param("https://gateway.test/a\tb", id="tab"),
        pytest.param("https://reference.test", id="reference-url"),
        pytest.param("https://income.test", id="income-url"),
        pytest.param("https://user.test", id="user-url"),
        pytest.param("coreassistant-474022", id="identity-platform-audience"),
        pytest.param("https://pf-proxy-abc123.a.run.app", id="run-app-url"),
        pytest.param("https://gateway.test/" + "a" * 260, id="too-long"),
        pytest.param(None, id="missing"),
    ],
)
async def test_invalid_workload_audience_is_401(
    monkeypatch: pytest.MonkeyPatch,
    granted: None,
    firebase: _Firebase,
    audience: str | None,
) -> None:
    """A missing or invalid audience rejects every workload token with 401."""
    if audience is None:
        monkeypatch.delenv("WORKLOAD_AUDIENCE")
    else:
        monkeypatch.setenv("WORKLOAD_AUDIENCE", audience)

    response = await _sync(_workload_token(aud=audience))

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert _FakeClient.calls == []
    assert firebase.calls == []


@pytest.mark.asyncio
async def test_invalid_audience_does_not_affect_users(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An invalid workload audience leaves the user path working."""
    _install_policy(monkeypatch)
    monkeypatch.setenv("WORKLOAD_AUDIENCE", "")

    response = await _sync(_workload_token(aud=""))

    assert response.status_code == 401
    assert response.json() == _INVALID
    await _assert_user_still_works()


@pytest.mark.asyncio
async def test_missing_audience_does_not_affect_users(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing WORKLOAD_AUDIENCE denies workloads and leaves users working."""
    _install_policy(monkeypatch)
    monkeypatch.delenv("WORKLOAD_AUDIENCE")

    response = await _sync(_workload_token(aud=None))

    assert response.status_code == 401
    assert response.json() == _INVALID
    await _assert_user_still_works()


# --- 502 transport -----------------------------------------------------------


@pytest.mark.asyncio
async def test_certificate_transport_failure_is_502(
    granted: None, verifier: _Verifier, firebase: _Firebase
) -> None:
    """A Google certificate fetch failure is 502 and never retried as a user."""
    verifier.error = google_auth_exceptions.TransportError("certs unreachable")

    response = await _sync()

    assert response.status_code == 502
    assert response.json() == _UNAVAILABLE
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert _FakeClient.calls == []
    assert firebase.calls == []


# --- 403 identical denial ----------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims",
    [
        pytest.param(
            {"email": "other@pf-test.iam.gserviceaccount.com", "sub": _OTHER_SUB},
            id="unknown-service-account",
        ),
        pytest.param(
            {"email": "human@example.com", "sub": _OTHER_SUB}, id="unknown-human"
        ),
        pytest.param({"sub": _OTHER_SUB}, id="right-email-wrong-subject"),
        pytest.param({"email": "other@example.com"}, id="right-subject-wrong-email"),
        pytest.param(
            {"email": _GATEWAY_SA, "sub": _OTHER_SUB}, id="gateway-service-account"
        ),
        pytest.param(
            {"email": _PROXY_SA, "sub": _OTHER_SUB}, id="proxy-service-account"
        ),
    ],
)
async def test_unknown_principal_gets_identical_403(
    granted: None, claims: dict[str, object]
) -> None:
    """Verified but non-allowlisted identities get the one 403 body."""
    response = await _sync(_workload_token(**claims))

    _assert_denied(response)


@pytest.mark.asyncio
async def test_denial_for_unknown_principal_equals_missing_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unknown principal and an allowlisted one without scope are alike."""
    _install_policy(monkeypatch, scopes=())
    _forbid_user_path(monkeypatch)

    missing_scope = await _sync()
    unknown = await _sync(_workload_token(email="x@example.com", sub=_OTHER_SUB))

    assert missing_scope.status_code == unknown.status_code == 403
    assert missing_scope.content == unknown.content == _DENIED_BODY
    assert dict(missing_scope.headers) == dict(unknown.headers)
    assert _FakeClient.calls == []


@pytest.mark.asyncio
async def test_principal_without_granted_scope_is_403(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A valid principal with empty grants is denied."""
    _install_policy(monkeypatch, scopes=())
    _forbid_user_path(monkeypatch)

    _assert_denied(await _sync())


_DENIED_REQUESTS = [
    pytest.param("GET", "/reference/exchange-rates", b"", id="read-route"),
    pytest.param("GET", "/reference/monetary-units", b"", id="monetary-units"),
    pytest.param("GET", "/reference/sync", b"", id="get-sync"),
    pytest.param("PUT", "/reference/sync", b"", id="put-sync"),
    pytest.param("DELETE", "/reference/sync", b"", id="delete-sync"),
    pytest.param("PATCH", "/reference/sync", b"", id="patch-sync"),
    pytest.param("HEAD", "/reference/sync", b"", id="head-sync"),
    pytest.param("OPTIONS", "/reference/sync", b"", id="options-sync"),
    pytest.param("POST", "/reference/exchange-rates/refresh", b"", id="rates-refresh"),
    pytest.param(
        "POST", "/reference/economic-indices/refresh", b"", id="indices-refresh"
    ),
    pytest.param(
        "POST", "/reference/income-tax-brackets/refresh", b"", id="brackets-refresh"
    ),
    pytest.param("POST", "/reference/exports/jobs/stop", b"", id="export-stop"),
    pytest.param("GET", "/income/payslips", b"", id="income-get"),
    pytest.param("POST", "/income/sync", b"", id="income-post-sync"),
    pytest.param("GET", "/user/workspaces", b"", id="user-get"),
    pytest.param("POST", "/user/sync", b"", id="user-post-sync"),
    pytest.param("POST", "/reference/sync?lookback_days=7", b"", id="query"),
    pytest.param("POST", "/reference/sync?x=1&x=2", b"", id="repeated-query"),
    pytest.param("POST", "/reference/sync", b'{"lookback_days":7300}', id="body"),
    pytest.param("POST", "/reference/sync", b'{"lookback_days":7}', id="body-7"),
    pytest.param("POST", "/reference/sync", b"[]", id="body-list"),
    pytest.param("POST", "/reference/sync", b"null", id="body-null"),
    pytest.param("POST", "/reference/sync", b"{ }", id="body-spaced-braces"),
    pytest.param("POST", "/reference/sync", b"not-json", id="body-garbage"),
    pytest.param("POST", "/reference/sync/", b"", id="trailing-slash"),
    pytest.param("POST", "/reference//sync", b"", id="double-slash"),
    pytest.param("POST", "/reference/Sync", b"", id="case-variant"),
    pytest.param("POST", "/reference/%73ync", b"", id="encoded-letter"),
    pytest.param("POST", "/reference%2Fsync", b"", id="encoded-service-slash"),
    pytest.param("POST", "/reference/sync%2F", b"", id="encoded-trailing-slash"),
    pytest.param("POST", "/reference/sync%20", b"", id="encoded-space"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "path", "body"), _DENIED_REQUESTS)
async def test_granted_runner_is_limited_to_the_exact_sync_route(
    granted: None, method: str, path: str, body: bytes
) -> None:
    """Only reference.sync is granted; every other request gets the same 403."""
    headers = {"Content-Type": "application/json"} if body else {}

    response = await _call(
        method, path, token=_workload_token(), headers=headers, content=body
    )

    _assert_denied(response, method)


# --- Invalid policy or configuration -----------------------------------------


def _set_version(value: object):
    """Return a mutator setting the policy version."""

    def mutate(policy: dict) -> None:
        policy["version"] = value

    return mutate


def _route_field(field: str, value: str):
    """Return a mutator editing the reference.sync route."""

    def mutate(policy: dict) -> None:
        policy["scopes"]["reference.sync"][0][field] = value

    return mutate


def _add_export_scope(policy: dict) -> None:
    """Add a scope that is cataloged but not in ENABLED_SCOPES."""
    policy["scopes"]["reference.export"] = copy.deepcopy(
        policy["scopes"]["reference.sync"]
    )


def _second_principal(email_env: str, subject_env: str):
    """Return a mutator adding another principal with the given variables."""

    def mutate(policy: dict) -> None:
        policy["principals"]["second-runner"] = {
            "email_env": email_env,
            "subject_env": subject_env,
            "scopes": [],
        }

    return mutate


_INVALID_POLICIES = [
    pytest.param(("reference.sync",), _set_version(3), id="unknown-version"),
    pytest.param(("reference.sync",), _set_version("1"), id="string-version"),
    pytest.param(
        ("reference.sync", "reference.bogus"), None, id="granted-unknown-scope"
    ),
    pytest.param(
        ("reference.sync", "reference.export"),
        _add_export_scope,
        id="granted-scope-not-enabled",
    ),
    pytest.param(
        ("reference.sync",), _route_field("service", "income"), id="income-route"
    ),
    pytest.param(("reference.sync",), _route_field("service", "user"), id="user-route"),
    pytest.param(("reference.sync",), _route_field("method", "PUT"), id="put-route"),
    pytest.param(
        ("reference.sync",), _route_field("method", "DELETE"), id="delete-route"
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("scopes", "mutate"), _INVALID_POLICIES)
async def test_invalid_policy_denies_workloads_but_not_users(
    monkeypatch: pytest.MonkeyPatch, scopes: tuple[str, ...], mutate
) -> None:
    """An invalid policy denies every workload and leaves users untouched."""
    _install_policy(monkeypatch, scopes=scopes, mutate=mutate)

    response = await _sync()

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _FakeClient.calls == []
    await _assert_user_still_works()


@pytest.mark.asyncio
@pytest.mark.parametrize("service", ["income", "user"])
async def test_policy_granting_a_non_reference_service_cannot_open_it(
    monkeypatch: pytest.MonkeyPatch, service: str
) -> None:
    """Even a policy that routes a scope to income or user denies the workload."""
    _install_policy(monkeypatch, mutate=_route_field("service", service))
    _forbid_user_path(monkeypatch)

    for method, path in (("GET", f"/{service}/items"), ("POST", f"/{service}/sync")):
        _assert_denied(await _call(method, path, token=_workload_token()), method)


@pytest.mark.asyncio
async def test_enabled_scopes_gate_the_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A scope removed from ENABLED_SCOPES invalidates the policy granting it."""
    module = _install_policy(monkeypatch)
    monkeypatch.setattr(module, "ENABLED_SCOPES", frozenset())

    response = await _sync()

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _FakeClient.calls == []
    await _assert_user_still_works()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("env", "claims"),
    [
        pytest.param({_EMAIL_ENV: None}, {}, id="email-missing"),
        pytest.param({_SUBJECT_ENV: None}, {}, id="subject-missing"),
        pytest.param({_EMAIL_ENV: ""}, {}, id="email-empty"),
        pytest.param({_SUBJECT_ENV: ""}, {}, id="subject-empty"),
        pytest.param({_EMAIL_ENV: "not-an-email"}, {}, id="email-malformed"),
        pytest.param(
            {_EMAIL_ENV: f"{_RUNNER_EMAIL},other@pf-test.iam.gserviceaccount.com"},
            {},
            id="email-comma-list",
        ),
        pytest.param({_EMAIL_ENV: f" {_RUNNER_EMAIL}"}, {}, id="email-whitespace"),
        pytest.param({_SUBJECT_ENV: "abc"}, {"sub": "abc"}, id="subject-not-digits"),
        pytest.param({_SUBJECT_ENV: "1,2"}, {"sub": "1,2"}, id="subject-comma"),
        pytest.param({_SUBJECT_ENV: "12 34"}, {"sub": "12 34"}, id="subject-space"),
        pytest.param(
            {_EMAIL_ENV: _PROXY_SA}, {"email": _PROXY_SA}, id="proxy-sa-allowlisted"
        ),
        pytest.param(
            {_EMAIL_ENV: _GATEWAY_SA},
            {"email": _GATEWAY_SA},
            id="gateway-sa-allowlisted",
        ),
        pytest.param({"PROXY_RUNTIME_SERVICE_ACCOUNT": None}, {}, id="proxy-sa-unset"),
        pytest.param(
            {"GATEWAY_BACKEND_SERVICE_ACCOUNT": None}, {}, id="gateway-sa-unset"
        ),
    ],
)
async def test_bad_identity_configuration_denies_workloads_not_users(
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str | None],
    claims: dict[str, object],
) -> None:
    """Malformed or missing identity variables deny workloads only."""
    for name, value in env.items():
        if value is None:
            monkeypatch.delenv(name)
        else:
            monkeypatch.setenv(name, value)
    _install_policy(monkeypatch)

    response = await _sync(_workload_token(**claims))

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _FakeClient.calls == []
    await _assert_user_still_works()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("second_email", "second_subject"),
    [
        pytest.param(_RUNNER_EMAIL, _OTHER_SUB, id="shared-email"),
        pytest.param(
            "second@pf-test.iam.gserviceaccount.com",
            _RUNNER_SUB,
            id="shared-subject",
        ),
    ],
)
async def test_principals_sharing_an_identity_invalidate_the_policy(
    monkeypatch: pytest.MonkeyPatch, second_email: str, second_subject: str
) -> None:
    """Two principals with one email or subject deny every workload."""
    monkeypatch.setenv("WORKLOAD_PRINCIPAL_SECOND_EMAIL", second_email)
    monkeypatch.setenv("WORKLOAD_PRINCIPAL_SECOND_SUBJECT", second_subject)
    _install_policy(
        monkeypatch,
        mutate=_second_principal(
            "WORKLOAD_PRINCIPAL_SECOND_EMAIL", "WORKLOAD_PRINCIPAL_SECOND_SUBJECT"
        ),
    )

    response = await _sync()

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _FakeClient.calls == []
    await _assert_user_still_works()


@pytest.mark.asyncio
async def test_distinct_second_principal_does_not_block_the_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second principal with its own identity leaves the policy valid."""
    monkeypatch.setenv(
        "WORKLOAD_PRINCIPAL_SECOND_EMAIL", "second@pf-test.iam.gserviceaccount.com"
    )
    monkeypatch.setenv("WORKLOAD_PRINCIPAL_SECOND_SUBJECT", _OTHER_SUB)
    _install_policy(
        monkeypatch,
        mutate=_second_principal(
            "WORKLOAD_PRINCIPAL_SECOND_EMAIL", "WORKLOAD_PRINCIPAL_SECOND_SUBJECT"
        ),
    )
    _forbid_user_path(monkeypatch)

    response = await _sync()

    assert response.status_code == 200
    assert _lower(_backend_calls()[0]["headers"])["x-pf-principal"] == (
        "scheduler-runner"
    )


# --- Exclusive classification ------------------------------------------------


@pytest.mark.asyncio
async def test_google_token_only_in_authorization_is_not_a_workload(
    monkeypatch: pytest.MonkeyPatch, verifier: _Verifier, firebase: _Firebase
) -> None:
    """The gateway's own Google token in Authorization takes the user path."""
    _install_policy(monkeypatch)
    token = _workload_token()

    control = await _sync(token)
    assert control.status_code == 200
    _FakeClient.calls.clear()
    verifier.calls.clear()

    response = await _call(
        "POST", "/reference/sync", token=token, header="Authorization"
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid user authentication."}
    assert verifier.calls == []
    assert firebase.calls == [token]
    assert _FakeClient.calls == []


@pytest.mark.asyncio
async def test_user_token_in_forwarded_header_wins_over_gateway_token(
    monkeypatch: pytest.MonkeyPatch, verifier: _Verifier
) -> None:
    """A user token in X-Forwarded-Authorization stays on the user path."""
    _install_policy(monkeypatch)

    response = await _call(
        "POST",
        "/reference/sync",
        token=_user_token(),
        headers={"Authorization": f"Bearer {_workload_token()}"},
    )

    assert response.status_code == 200
    assert verifier.calls == []
    sent = _lower(_backend_calls()[0]["headers"])
    assert sent["x-pf-user-id"] == "42"
    assert "x-pf-principal-type" not in sent


@pytest.mark.asyncio
async def test_securetoken_issuer_follows_the_user_path(
    monkeypatch: pytest.MonkeyPatch, verifier: _Verifier, firebase: _Firebase
) -> None:
    """An Identity Platform token is introspected and gets user headers only."""
    _install_policy(monkeypatch)
    token = _user_token()

    with capture_logs() as logs:
        response = await _call("POST", "/reference/sync", token=token, headers=_SPOOFED)

    assert response.status_code == 200
    assert verifier.calls == []
    assert firebase.calls == [token]
    assert len(_introspections()) == 1
    sent = _lower(_backend_calls()[0]["headers"])
    assert sent["x-pf-user-id"] == "42"
    assert sent["x-pf-user-status"] == "ACTIVE"
    for name in ("x-pf-principal-type", "x-pf-principal", "x-pf-scope"):
        assert name not in sent
    assert "spoof" not in repr(sent)
    assert _decisions(logs) == []
    started = [e for e in logs if e["event"] == "proxy_request_started"]
    assert started
    assert all(e["principal_type"] == "user" for e in started)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "issuer",
    [
        "https://evil.example.com",
        "accounts.google.com.evil.example",
        "https://accounts.google.com/extra",
        "https://securetoken.google.com/other-project",
        _MISSING,
    ],
)
async def test_unknown_issuer_goes_to_the_user_path(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    firebase: _Firebase,
    issuer: object,
) -> None:
    """A token that is not from a Google or Identity issuer is a user-path 401."""
    _install_policy(monkeypatch)
    token = _workload_token(iss=issuer)

    with capture_logs() as logs:
        response = await _sync(token)

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid user authentication."}
    assert verifier.calls == []
    assert firebase.calls == [token]
    assert _decisions(logs) == []
    assert _FakeClient.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("token", ["a.b.c", "opaque-token", "x.y"])
async def test_non_jwt_bearer_goes_to_the_user_path(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    firebase: _Firebase,
    token: str,
) -> None:
    """Malformed bearer values are never classified as workloads."""
    _install_policy(monkeypatch)

    response = await _sync(token)

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid user authentication."}
    assert verifier.calls == []
    assert firebase.calls == [token]


@pytest.mark.asyncio
async def test_failed_workload_verification_is_never_retried_as_a_user(
    monkeypatch: pytest.MonkeyPatch, verifier: _Verifier, firebase: _Firebase
) -> None:
    """A workload-classified token that fails never reaches the user verifier."""
    _install_policy(monkeypatch)
    _forbid_user_path(monkeypatch)
    verifier.error = ValueError("bad signature")

    response = await _sync()

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert len(verifier.calls) == 1
    assert firebase.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path", ["/reference/sync", "/income/items", "/user/workspaces"]
)
async def test_no_token_stays_user_authentication_required(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    firebase: _Firebase,
    path: str,
) -> None:
    """Without any token the existing 401 is returned and nothing is verified."""
    _install_policy(monkeypatch)

    with capture_logs() as logs:
        response = await _call("POST", path)

    assert response.status_code == 401
    assert response.json() == {"detail": "User authentication required."}
    assert verifier.calls == []
    assert firebase.calls == []
    assert _decisions(logs) == []
    assert _FakeClient.calls == []


@pytest.mark.asyncio
async def test_workload_token_on_income_and_user_routes_is_403(
    granted: None,
) -> None:
    """A valid granted workload cannot reach income or user routes."""
    for method, path in (
        ("GET", "/income/payslips"),
        ("POST", "/income/payslips"),
        ("GET", "/user/workspaces"),
        ("POST", "/user/workspaces"),
    ):
        _assert_denied(await _call(method, path, token=_workload_token()), method)


# --- Header spoofing ---------------------------------------------------------


@pytest.mark.asyncio
async def test_spoofed_headers_are_dropped_on_the_user_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Caller-supplied PF headers never reach a backend on the user path."""
    _install_policy(monkeypatch)

    response = await _call(
        "GET", "/income/payslips", token=_user_token(), headers=_SPOOFED
    )

    assert response.status_code == 200
    sent = _lower(_backend_calls()[0]["headers"])
    assert "spoof" not in repr(sent)
    assert sent["x-pf-user-id"] == "42"
    for name in ("x-pf-principal-type", "x-pf-principal", "x-pf-scope"):
        assert name not in sent
    assert "x-pf-auth-time" not in sent


@pytest.mark.asyncio
async def test_user_sync_still_carries_user_headers_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A user on POST /reference/sync keeps user headers and gets no principal."""
    _install_policy(monkeypatch)

    response = await _call("POST", "/reference/sync", token=_user_token())

    assert response.status_code == 200
    call = _backend_calls()[0]
    assert call["url"] == "https://reference.test/sync"
    sent = _lower(call["headers"])
    assert sent["x-pf-user-id"] == "42"
    assert sent["x-pf-user-status"] == "ACTIVE"
    assert not [k for k in sent if k.startswith("x-pf-principal")]
    assert "x-pf-scope" not in sent
    assert len(_introspections()) == 1


# --- Logs --------------------------------------------------------------------

_LOG_CASES = [
    pytest.param({}, 200, "allowed", id="allowed"),
    pytest.param({"claims": {"exp": 1}}, 401, "invalid_token", id="expired"),
    pytest.param(
        {"claims": {"email": "intruder@example.com", "sub": _OTHER_SUB}},
        403,
        "denied",
        id="unknown-human",
    ),
    pytest.param(
        {
            "claims": {
                "email": "intruder@pf-test.iam.gserviceaccount.com",
                "sub": _OTHER_SUB,
            }
        },
        403,
        "denied",
        id="unknown-service-account",
    ),
    pytest.param({"scopes": ()}, 403, "denied", id="no-grant"),
    pytest.param({"path": "/reference/exchange-rates"}, 403, "denied", id="route"),
    pytest.param({"error": "transport"}, 502, "auth_unavailable", id="transport"),
    pytest.param({"mutate": _set_version(3)}, 403, "config_invalid", id="policy"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("case", "status", "outcome"), _LOG_CASES)
async def test_one_decision_event_with_documented_fields_only(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    case: dict[str, object],
    status: int,
    outcome: str,
) -> None:
    """Each workload request logs one decision and leaks nothing sensitive."""
    _install_policy(
        monkeypatch,
        scopes=case.get("scopes", ("reference.sync",)),
        mutate=case.get("mutate"),
    )
    if case.get("error") == "transport":
        verifier.error = google_auth_exceptions.TransportError("down")
    token = _workload_token(**case.get("claims", {}))
    marker = b'{"marker": "body-secret-xyz"}'
    path = case.get("path", "/reference/sync")
    content = marker if case.get("claims") is not None and status == 403 else b""

    with capture_logs() as logs:
        response = await _call(
            "POST",
            path,
            token=token,
            headers={"Content-Type": "application/json"},
            content=content,
        )

    assert response.status_code == status
    decisions = _decisions(logs)
    assert len(decisions) == 1
    decision = decisions[0]
    assert decision["principal_type"] == "workload"
    assert decision["outcome"] == outcome
    assert isinstance(decision["reason_code"], str) and decision["reason_code"]
    assert decision["service"] == "reference"
    assert decision["method"] == "POST"
    assert set(decision) <= _LOG_FIELDS
    rendered = repr(logs)
    payload_segment = token.split(".")[1]
    for secret in (token, payload_segment, "body-secret-xyz", "Bearer "):
        assert secret not in rendered
    if outcome == "allowed":
        assert decision["principal"] == "scheduler-runner"
        assert decision["scope"] == "reference.sync"
        assert decision["path"] == "/sync"
    if "claims" in case and "intruder" in str(case["claims"]):
        assert decision["principal"] == "unknown"
        assert decision["email_is_service_account"] is str(
            case["claims"]["email"]
        ).endswith(".gserviceaccount.com")
        assert "intruder" not in rendered
        assert _OTHER_SUB not in rendered
    if case.get("scopes") == ():
        assert decision["principal"] == "scheduler-runner"
        assert _RUNNER_EMAIL not in rendered


@pytest.mark.asyncio
async def test_proxy_request_events_carry_principal_type(
    granted: None,
) -> None:
    """The proxy_request_* events gain principal_type=workload."""
    with capture_logs() as logs:
        response = await _sync()

    assert response.status_code == 200
    events = [e for e in logs if e["event"].startswith("proxy_request_")]
    assert {e["event"] for e in events} >= {
        "proxy_request_started",
        "proxy_request_completed",
    }
    assert all(e["principal_type"] == "workload" for e in events)


@pytest.mark.asyncio
async def test_proxy_request_completed_logs_latency(granted: None) -> None:
    """proxy_request_completed carries a non-negative latency_ms."""
    with capture_logs() as logs:
        response = await _sync()

    assert response.status_code == 200
    (done,) = [e for e in logs if e["event"] == "proxy_request_completed"]
    assert isinstance(done["latency_ms"], int) and done["latency_ms"] >= 0


# --- Review findings: classifier robustness, hardening, denylist --------------


class _AlwaysInvalidFirebase:
    """User verifier that rejects every token without decoding it."""

    def __init__(self) -> None:
        """Start with no recorded calls."""
        self.calls: list[str] = []

    def __call__(self, token, request=None, audience=None, **kwargs):
        """Record the call and reject like a non-Identity-Platform token."""
        self.calls.append(token)
        raise ValueError("Not an Identity Platform token")


@pytest.fixture
def strict_firebase(monkeypatch: pytest.MonkeyPatch) -> _AlwaysInvalidFirebase:
    """Replace the user verifier with one that never decodes the payload."""
    fake = _AlwaysInvalidFirebase()
    monkeypatch.setattr(main.id_token, "verify_firebase_token", fake)
    return fake


async def _call_no_raise(
    path: str = "/reference/sync", *, token: str, method: str = "POST"
) -> httpx.Response:
    """Send one request and turn an unhandled app exception into a 500."""
    transport = httpx.ASGITransport(app=main.app, raise_app_exceptions=False)
    async with _REAL_ASYNC_CLIENT(transport=transport, base_url="http://proxy") as c:
        return await c.request(
            method,
            path,
            headers={"X-Request-ID": _VALID_ID, _FWD: f"Bearer {token}"},
        )


def _raw_b64(raw: bytes) -> str:
    """Encode raw bytes as one unpadded base64url JWT segment."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _segments(payload: str, head: str = "e30", sig: str = "sig") -> str:
    """Join three raw JWT segments."""
    return f"{head}.{payload}.{sig}"


_HOSTILE_TOKENS = [
    pytest.param(_segments(_raw_b64(b"[" * 5000)), id="deep-list"),
    pytest.param(_segments(_raw_b64(b'{"a":' * 5000)), id="deep-object"),
    pytest.param(_segments(_raw_b64(b"[" * 200_000)), id="deep-list-200kb"),
    pytest.param(_segments(_raw_b64(b'{"a":' * 50_000)), id="deep-object-250kb"),
    pytest.param(_segments("A" * 200_000), id="long-payload"),
    pytest.param(_segments("e30", head="A" * 200_000), id="long-header"),
    pytest.param(_segments("e30", sig="A" * 200_000), id="long-signature"),
    pytest.param(
        _segments(_b64({"iss": "x", "pad": "a" * 200_000})), id="long-valid-json"
    ),
    pytest.param(_segments("!!!!"), id="not-base64"),
    pytest.param(_segments("%%%%@@@@"), id="not-base64-symbols"),
    pytest.param(_segments(_raw_b64(b"\xff\xfe\x00\x80")), id="not-utf8"),
    pytest.param(_segments(_b64(None)), id="json-null"),
    pytest.param(_segments(_b64([{"iss": "accounts.google.com"}])), id="json-list"),
    pytest.param(_segments(_b64("accounts.google.com")), id="json-string"),
    pytest.param(_workload_token(iss=123), id="iss-int"),
    pytest.param(_workload_token(iss=["accounts.google.com"]), id="iss-list"),
    pytest.param(_workload_token(iss={"a": "accounts.google.com"}), id="iss-dict"),
    pytest.param(_workload_token(iss=None), id="iss-null"),
    pytest.param(_workload_token(iss=True), id="iss-bool"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("token", _HOSTILE_TOKENS)
async def test_hostile_token_goes_to_the_unchanged_user_path_never_500(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
    token: str,
) -> None:
    """The classifier never raises: hostile tokens get the old user-path 401."""
    _install_policy(monkeypatch)

    with capture_logs() as logs:
        response = await _call_no_raise(token=token)

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid user authentication."}
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert verifier.calls == []
    assert strict_firebase.calls == [token]
    assert _decisions(logs) == []
    assert _FakeClient.calls == []


# --- Workload path robustness ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "audience",
    [
        pytest.param("https://[x", id="urlsplit-raises"),
        pytest.param("https://[::1", id="unbalanced-ipv6"),
        pytest.param("foo.run.app", id="run-app-no-scheme"),
        pytest.param("FOO.RUN.APP", id="run-app-upper-no-scheme"),
        pytest.param("https://FOO.run.app", id="run-app-upper-host"),
        pytest.param("run.app", id="run-app-apex"),
        pytest.param("https://foo.run.app:443/x", id="run-app-port-path"),
    ],
)
async def test_hostile_workload_audience_is_401_never_500(
    monkeypatch: pytest.MonkeyPatch,
    granted: None,
    verifier: _Verifier,
    audience: str,
) -> None:
    """An audience that breaks parsing or names a run.app host is rejected."""
    monkeypatch.setenv("WORKLOAD_AUDIENCE", audience)

    with capture_logs() as logs:
        response = await _call_no_raise(token=_workload_token(aud=audience))

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert verifier.calls == []
    assert _FakeClient.calls == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] == "config_invalid"
    assert decisions[0]["reason_code"] == "audience_invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        pytest.param(RuntimeError("leak-runtime-text"), id="runtime-error"),
        pytest.param(KeyError("leak-key-text"), id="key-error"),
        pytest.param(OSError("leak-os-text"), id="os-error"),
        pytest.param(TypeError("leak-type-text"), id="type-error"),
        pytest.param(AttributeError("leak-attr-text"), id="attribute-error"),
    ],
)
async def test_unexpected_verifier_exception_fails_closed_without_leaking(
    granted: None,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
    error: Exception,
) -> None:
    """Any verifier failure is a 401, never a 500 or an allow, and is not logged."""
    verifier.error = error

    with capture_logs() as logs:
        response = await _call_no_raise(token=_workload_token())

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert len(verifier.calls) == 1
    assert strict_firebase.calls == []
    assert _FakeClient.calls == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] in {"invalid_token", "config_invalid"}
    assert "leak-" not in repr(logs)
    assert "leak-" not in response.text


# --- Denylist ---

_DENIED_ALLOWLIST_EMAILS = [
    pytest.param("user@gmail.com", id="human-gmail"),
    pytest.param("user@example.com", id="human-other-domain"),
    pytest.param(
        "123456789-compute@developer.gserviceaccount.com", id="default-compute"
    ),
    pytest.param(
        "service-123@gcp-sa-apigateway.iam.gserviceaccount.com", id="gcp-sa-agent"
    ),
    pytest.param(
        "service-123@serverless-robot-prod.iam.gserviceaccount.com",
        id="serverless-robot",
    ),
    pytest.param("123@cloudbuild.gserviceaccount.com", id="cloud-build-legacy"),
    pytest.param("123@cloudservices.gserviceaccount.com", id="cloud-services-legacy"),
    pytest.param("proj@appspot.gserviceaccount.com", id="appspot"),
    pytest.param("runner@proj.gserviceaccount.com", id="not-iam-form"),
    pytest.param("runner@iam.gserviceaccount.com", id="no-project"),
    pytest.param("runner@proj.iam.gserviceaccount.com.evil.com", id="suffix-spoof"),
    pytest.param("runner@proj.iam.gserviceaccount.org", id="wrong-tld"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("email", _DENIED_ALLOWLIST_EMAILS)
async def test_denied_identity_class_invalidates_the_whole_policy(
    monkeypatch: pytest.MonkeyPatch, email: str
) -> None:
    """An allowlisted non-user-managed identity denies workloads and users stay up."""
    monkeypatch.setenv(_EMAIL_ENV, email)
    _install_policy(monkeypatch)

    with capture_logs() as logs:
        response = await _sync(_workload_token(email=email))

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _FakeClient.calls == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] == "config_invalid"
    assert decisions[0]["reason_code"] == "principal_identity_denied"
    await _assert_user_still_works()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email",
    [
        "runner@proj.iam.gserviceaccount.com",
        "Runner@Proj-1.iam.gserviceaccount.com",
    ],
)
async def test_user_managed_service_account_is_accepted(
    monkeypatch: pytest.MonkeyPatch, granted: None, email: str
) -> None:
    """The denylist is not over-broad: user-managed accounts still work."""
    monkeypatch.setenv(_EMAIL_ENV, email)

    response = await _sync(_workload_token(email=email))

    assert response.status_code == 200
    assert _lower(_backend_calls()[0]["headers"])["x-pf-principal"] == (
        "scheduler-runner"
    )


# --- Request shape ---


async def _asgi_post(headers: list[tuple[bytes, bytes]], **scope_extra: object):
    """Call the ASGI app directly with a hand-built scope; return (status, body)."""
    scope: dict[str, object] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/reference/sync",
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "server": ("proxy", 80),
        "client": ("127.0.0.1", 1234),
        **scope_extra,
    }
    sent: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    await main.app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in sent if m["type"] == "http.response.body"
    )
    return status, body


@pytest.mark.asyncio
async def test_missing_raw_path_in_scope_is_denied(granted: None) -> None:
    """Without raw_path the canonical-path check cannot pass: 403, no backend."""
    headers = [
        (b"x-request-id", _VALID_ID.encode()),
        (b"x-forwarded-authorization", f"Bearer {_workload_token()}".encode()),
    ]

    with capture_logs() as logs:
        status, body = await _asgi_post(headers)

    assert status == 403
    assert body == _DENIED_BODY
    assert _FakeClient.calls == []
    assert [d["reason_code"] for d in _decisions(logs)] == ["path_not_canonical"]


@pytest.mark.asyncio
async def test_lowercase_bearer_scheme_is_accepted_like_the_user_path(
    granted: None, verifier: _Verifier
) -> None:
    """The scheme is case-insensitive (as on the user path): a valid token works."""
    token = _workload_token()

    response = await _call("POST", "/reference/sync", headers={_FWD: f"bearer {token}"})

    assert response.status_code == 200
    assert verifier.calls == [(token, _AUD)]


@pytest.mark.asyncio
@pytest.mark.parametrize("separator", ["  ", " \t", "\t"])
async def test_extra_whitespace_after_bearer_never_reaches_an_allow(
    monkeypatch: pytest.MonkeyPatch, verifier: _Verifier, separator: str
) -> None:
    """Whitespace-padded credentials are not a different valid token.

    The verifier fake only accepts the exact signed token string, mirroring a
    signature check over the unmodified signing input.
    """
    _install_policy(monkeypatch)
    token = _workload_token()
    exact = verifier.__call__

    def strict(candidate, request=None, audience=None, **kwargs):
        if candidate != token:
            raise ValueError("Could not verify token signature")
        return exact(candidate, request, audience, **kwargs)

    monkeypatch.setattr(main.id_token, "verify_oauth2_token", strict)

    response = await _call(
        "POST", "/reference/sync", headers={_FWD: f"Bearer{separator}{token}"}
    )

    assert response.status_code in {401, 403}
    assert response.status_code != 200
    assert _backend_calls() == []
    assert "x-pf-principal" not in repr(_FakeClient.calls).lower()


# --- Round 2 review findings ---------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "audience",
    [
        pytest.param("foo.run.app/x//y", id="double-slash-in-path"),
        pytest.param("foo.run.app?a=//", id="double-slash-in-query"),
        pytest.param("foo.run.app#//", id="double-slash-in-fragment"),
        pytest.param("https:/foo.run.app/x", id="single-slash-scheme"),
        pytest.param("FOO.RUN.APP/x//y", id="upper-double-slash-in-path"),
        pytest.param("foo.run.app//", id="trailing-double-slash"),
    ],
)
async def test_run_app_audience_bypass_forms_are_rejected(
    monkeypatch: pytest.MonkeyPatch,
    granted: None,
    verifier: _Verifier,
    audience: str,
) -> None:
    """A run.app host hidden behind '//' after the host is still an invalid audience."""
    monkeypatch.setenv("WORKLOAD_AUDIENCE", audience)

    with capture_logs() as logs:
        response = await _call_no_raise(token=_workload_token(aud=audience))

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert verifier.calls == []
    assert _FakeClient.calls == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] == "config_invalid"
    assert decisions[0]["reason_code"] == "audience_invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "audience",
    [
        pytest.param("https://api.example.com/workload", id="https-with-path"),
        pytest.param("https://gateway.example.org", id="https-host-only"),
    ],
)
async def test_non_run_app_https_audience_is_still_accepted(
    monkeypatch: pytest.MonkeyPatch,
    granted: None,
    verifier: _Verifier,
    audience: str,
) -> None:
    """The audience guard is not over-broad: a normal https audience works."""
    monkeypatch.setenv("WORKLOAD_AUDIENCE", audience)
    token = _workload_token(aud=audience)

    response = await _sync(token)

    assert response.status_code == 200
    assert verifier.calls == [(token, audience)]


@pytest.mark.asyncio
async def test_non_url_audience_is_rejected(
    monkeypatch: pytest.MonkeyPatch, granted: None, verifier: _Verifier
) -> None:
    """Documents the behavior: a non-URL audience such as a URN is invalid."""
    monkeypatch.setenv("WORKLOAD_AUDIENCE", "urn:pf:workload")

    with capture_logs() as logs:
        response = await _call_no_raise(token=_workload_token(aud="urn:pf:workload"))

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert verifier.calls == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] == "config_invalid"
    assert decisions[0]["reason_code"] == "audience_invalid"


def _nested_google_payload(depth: int) -> str:
    """Return a Google-issuer payload segment nested ``depth`` levels deep."""
    raw = b'{"iss":"accounts.google.com","a":' + b"[" * depth
    return _raw_b64(raw)


def _assert_user_path_401(
    response: httpx.Response,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
    token: str,
    logs: list[dict[str, object]],
) -> None:
    """Assert the unchanged user-path 401 with no workload decision."""
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid user authentication."}
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert verifier.calls == []
    assert strict_firebase.calls == [token]
    assert _decisions(logs) == []
    assert _FakeClient.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("depth", [1500, 2500, 2900])
async def test_under_cap_recursion_bomb_with_google_issuer_goes_to_user_path(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
    depth: int,
) -> None:
    """A deeply nested payload under the segment cap is a user-path 401.

    On CPython 3.12 json.loads does not raise RecursionError within the 4096-char
    cap (it fails with JSONDecodeError instead), so the RecursionError itself is
    proven by the monkeypatched variants below.
    """
    _install_policy(monkeypatch)
    payload = _nested_google_payload(depth)
    assert len(payload) < main._MAX_SEGMENT_LENGTH
    token = _segments(payload)

    with capture_logs() as logs:
        response = await _call_no_raise(token=token)

    _assert_user_path_401(response, verifier, strict_firebase, token, logs)


class _RaisingJson:
    """Stand-in for the ``json`` module whose ``loads`` always raises."""

    def __init__(self, error: Exception) -> None:
        """Remember the error to raise."""
        self._error = error

    def loads(self, *args, **kwargs):
        """Raise the configured error."""
        raise self._error

    def __getattr__(self, name: str):
        """Delegate everything else to the real module."""
        return getattr(json, name)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        pytest.param(RecursionError("deep"), id="recursion-error"),
        pytest.param(RuntimeError("boom"), id="runtime-error"),
    ],
)
async def test_classifier_catch_all_covers_any_json_failure(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
    error: Exception,
) -> None:
    """Whatever json.loads raises, a Google-issuer token takes the user path."""
    _install_policy(monkeypatch)
    monkeypatch.setattr(main, "json", _RaisingJson(error))
    token = _workload_token()

    with capture_logs() as logs:
        response = await _call_no_raise(token=token)

    _assert_user_path_401(response, verifier, strict_firebase, token, logs)


def _padded_payload(target_length: int, **claims: object) -> str:
    """Return a Google-issuer payload segment of exactly ``target_length`` chars."""
    assert target_length % 4 == 0 or target_length % 4 in {2, 3}
    base = {"iss": "accounts.google.com", **claims, "pad": ""}
    size = len(json.dumps(base).encode())
    # Unpadded base64: n bytes encode to n * 4 / 3 chars, rounded up.
    raw_length = next(
        n for n in range(size, size + 8000) if -(-n * 4 // 3) == target_length
    )
    base["pad"] = "a" * (raw_length - size)
    segment = _b64(base)
    assert len(segment) == target_length
    return segment


def _workload_claims() -> dict[str, object]:
    """Return claims the fake verifier accepts."""
    return {
        "aud": _AUD,
        "email": _RUNNER_EMAIL,
        "sub": _RUNNER_SUB,
        "email_verified": True,
        "exp": int(time.time()) + 3600,
    }


@pytest.mark.asyncio
async def test_payload_segment_over_cap_goes_to_user_path(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
) -> None:
    """A Google-issuer payload one quantum over 4096 chars is a user-path token."""
    _install_policy(monkeypatch)
    payload = _padded_payload(4098, **_workload_claims())
    assert len(payload) > main._MAX_SEGMENT_LENGTH
    token = _segments(payload)

    with capture_logs() as logs:
        response = await _call_no_raise(token=token)

    _assert_user_path_401(response, verifier, strict_firebase, token, logs)


@pytest.mark.asyncio
async def test_payload_segment_of_4097_chars_goes_to_user_path(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
) -> None:
    """A padded 4097-char payload (4096 + '=') is over the cap: user path."""
    _install_policy(monkeypatch)
    payload = _padded_payload(4096, **_workload_claims()) + "="
    assert len(payload) == main._MAX_SEGMENT_LENGTH + 1
    token = _segments(payload)

    with capture_logs() as logs:
        response = await _call_no_raise(token=token)

    _assert_user_path_401(response, verifier, strict_firebase, token, logs)


@pytest.mark.asyncio
async def test_total_length_of_8193_goes_to_user_path(
    monkeypatch: pytest.MonkeyPatch,
    verifier: _Verifier,
    strict_firebase: _AlwaysInvalidFirebase,
) -> None:
    """A Google-issuer token of 8193 chars (every segment in cap) is a user token."""
    _install_policy(monkeypatch)
    payload = _b64({"iss": "accounts.google.com", **_workload_claims()})
    head = "A" * main._MAX_SEGMENT_LENGTH
    sig = "A" * (8193 - len(head) - len(payload) - 2)
    assert len(sig) <= main._MAX_SEGMENT_LENGTH
    token = _segments(payload, head=head, sig=sig)
    assert len(token) == 8193

    with capture_logs() as logs:
        response = await _call_no_raise(token=token)

    _assert_user_path_401(response, verifier, strict_firebase, token, logs)


@pytest.mark.asyncio
async def test_payload_segment_exactly_at_cap_is_a_workload(
    monkeypatch: pytest.MonkeyPatch, verifier: _Verifier
) -> None:
    """A 4096-char payload segment still classifies as a workload."""
    _install_policy(monkeypatch)
    _forbid_user_path(monkeypatch)
    payload = _padded_payload(4096, **_workload_claims())
    token = _segments(payload)
    assert len(payload) == main._MAX_SEGMENT_LENGTH

    response = await _call_no_raise(token=token)

    assert response.status_code == 200
    assert verifier.calls == [(token, _AUD)]


@pytest.mark.asyncio
async def test_total_length_exactly_at_cap_is_a_workload(
    monkeypatch: pytest.MonkeyPatch, verifier: _Verifier
) -> None:
    """An 8192-char token still classifies as a workload."""
    _install_policy(monkeypatch)
    _forbid_user_path(monkeypatch)
    payload = _b64({"iss": "accounts.google.com", **_workload_claims()})
    head = "A" * main._MAX_SEGMENT_LENGTH
    sig = "A" * (8192 - len(head) - len(payload) - 2)
    token = _segments(payload, head=head, sig=sig)
    assert len(token) == main._MAX_TOKEN_LENGTH

    response = await _call_no_raise(token=token)

    assert response.status_code == 200
    assert verifier.calls == [(token, _AUD)]


# --- Identity range ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email",
    [
        pytest.param("runner@proj.iam.gserviceaccount.com", id="local-6"),
        pytest.param(f"{'a' * 30}@proj.iam.gserviceaccount.com", id="local-30"),
        pytest.param(
            "runner@proj.example.com.iam.gserviceaccount.com", id="domain-scoped"
        ),
        pytest.param("batch-compute@proj.iam.gserviceaccount.com", id="ends-compute"),
    ],
)
async def test_legitimate_user_managed_account_forms_are_accepted(
    monkeypatch: pytest.MonkeyPatch, granted: None, email: str
) -> None:
    """Valid user-managed accounts, including a '-compute' name, are accepted."""
    monkeypatch.setenv(_EMAIL_ENV, email)

    response = await _sync(_workload_token(email=email))

    assert response.status_code == 200
    assert _lower(_backend_calls()[0]["headers"])["x-pf-principal"] == (
        "scheduler-runner"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email",
    [
        pytest.param(f"{'a' * 31}@proj.iam.gserviceaccount.com", id="local-31"),
        pytest.param("abcd@proj.iam.gserviceaccount.com", id="local-4"),
    ],
)
async def test_out_of_range_account_name_length_is_denied(
    monkeypatch: pytest.MonkeyPatch, email: str
) -> None:
    """A local part outside the Google length range invalidates the policy."""
    monkeypatch.setenv(_EMAIL_ENV, email)
    _install_policy(monkeypatch)

    with capture_logs() as logs:
        response = await _sync(_workload_token(email=email))

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _FakeClient.calls == []
    assert [d["reason_code"] for d in _decisions(logs)] == ["principal_identity_denied"]


@pytest.mark.asyncio
async def test_trailing_hyphen_account_name_never_reaches_an_allow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The spec is silent on a trailing hyphen; Google forbids it, so never allow."""
    email = "runner-@proj.iam.gserviceaccount.com"
    monkeypatch.setenv(_EMAIL_ENV, email)
    _install_policy(monkeypatch)

    with capture_logs() as logs:
        response = await _sync(_workload_token(email=email))

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _backend_calls() == []
    assert [d["reason_code"] for d in _decisions(logs)] == ["principal_identity_denied"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email",
    [
        pytest.param(
            "service-123@compute-system.iam.gserviceaccount.com",
            id="service-local-part-only",
        ),
        pytest.param(
            "service-123@container-engine-robot.iam.gserviceaccount.com",
            id="container-engine-robot",
        ),
        pytest.param("runner@proj-robot.iam.gserviceaccount.com", id="bare-robot"),
        pytest.param("runner@gcp-sa-foo.iam.gserviceaccount.com", id="gcp-sa-prefix"),
    ],
)
async def test_service_agent_identity_rules_each_deny_in_isolation(
    monkeypatch: pytest.MonkeyPatch, email: str
) -> None:
    """Each service-agent rule (local part, -robot, gcp-sa-) denies on its own."""
    monkeypatch.setenv(_EMAIL_ENV, email)
    _install_policy(monkeypatch)

    with capture_logs() as logs:
        response = await _sync(_workload_token(email=email))

    assert response.status_code == 403
    assert response.content == _DENIED_BODY
    assert _backend_calls() == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] == "config_invalid"
    assert decisions[0]["reason_code"] == "principal_identity_denied"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "audience",
    [
        pytest.param("https://a@foo.run.app", id="userinfo-run-app"),
        pytest.param("https://foo.run.app.", id="trailing-dot"),
        pytest.param("https://foo.run.app.:443", id="trailing-dot-with-port"),
        pytest.param("http://foo.run.app", id="http-scheme"),
        pytest.param("https://a.b.run.app", id="nested-subdomain"),
    ],
)
async def test_run_app_host_normalization_forms_are_rejected(
    monkeypatch: pytest.MonkeyPatch,
    granted: None,
    verifier: _Verifier,
    audience: str,
) -> None:
    """Userinfo, trailing dot, port, scheme, and nesting cannot hide a run.app host."""
    monkeypatch.setenv("WORKLOAD_AUDIENCE", audience)

    with capture_logs() as logs:
        response = await _call_no_raise(token=_workload_token(aud=audience))

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert verifier.calls == []
    assert _FakeClient.calls == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] == "config_invalid"
    assert decisions[0]["reason_code"] == "audience_invalid"


def _audience_of_length(length: int) -> str:
    """Return an https audience of exactly ``length`` characters."""
    prefix = "https://gateway.example.org/"
    return prefix + "a" * (length - len(prefix))


@pytest.mark.asyncio
async def test_audience_of_exactly_256_characters_is_accepted(
    monkeypatch: pytest.MonkeyPatch, granted: None, verifier: _Verifier
) -> None:
    """The 256-character audience limit is inclusive."""
    audience = _audience_of_length(256)
    assert len(audience) == 256
    monkeypatch.setenv("WORKLOAD_AUDIENCE", audience)
    token = _workload_token(aud=audience)

    response = await _sync(token)

    assert response.status_code == 200
    assert verifier.calls == [(token, audience)]


@pytest.mark.asyncio
async def test_audience_of_257_characters_is_rejected(
    monkeypatch: pytest.MonkeyPatch, granted: None, verifier: _Verifier
) -> None:
    """One character over the audience limit is an invalid audience."""
    audience = _audience_of_length(257)
    assert len(audience) == 257
    monkeypatch.setenv("WORKLOAD_AUDIENCE", audience)

    with capture_logs() as logs:
        response = await _call_no_raise(token=_workload_token(aud=audience))

    assert response.status_code == 401
    assert response.json() == _INVALID
    assert verifier.calls == []
    decisions = _decisions(logs)
    assert len(decisions) == 1
    assert decisions[0]["outcome"] == "config_invalid"
    assert decisions[0]["reason_code"] == "audience_invalid"
