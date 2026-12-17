"""Edge-case contract tests for the proxy: configuration, policy, and failure paths.

Black-box tests through the ASGI app with fake backends and fake token verifiers
(no network, no real identity). They cover the failure and denial branches that the
main suites do not reach.
"""

from __future__ import annotations

import base64
import copy
import json
import time
from typing import ClassVar

import httpx
import pytest
from google.auth import exceptions as google_auth_exceptions

from pf_svc_gateway_proxy import main, workload_policy

_REAL_ASYNC_CLIENT = httpx.AsyncClient
_VALID_ID = "550e8400-e29b-41d4-a716-446655440000"
_AUD = "https://gateway.test/workload-auth"
_EMAIL = "scheduler-runner@pf-test.iam.gserviceaccount.com"
_SUBJECT = "123456789012345678901"
_DENIED = {"detail": "Operation not permitted."}


class _Client:
    """Fake httpx client; ``request_error`` makes the backend call fail."""

    calls: ClassVar[list[dict[str, object]]] = []
    request_error: ClassVar[Exception | None] = None

    def __init__(self, *args, **kwargs) -> None:
        """Accept the production constructor arguments."""

    async def __aenter__(self):
        """Return the fake client."""
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        """Close the fake client."""

    async def request(self, method, url, **kwargs):
        """Record the backend call, or fail with the configured transport error."""
        self.calls.append({"method": method, "url": url, **kwargs})
        if self.request_error is not None:
            raise self.request_error
        return httpx.Response(200, json={"ok": True})

    async def post(self, url, **kwargs):
        """Return an ACTIVE user introspection result."""
        self.calls.append({"method": "POST", "url": url, **kwargs})
        return httpx.Response(
            200,
            json={"identity_uid": "sub-1", "user_id": 42, "status": "ACTIVE"},
        )


def _jwt(claims: dict[str, object]) -> str:
    """Build an unsigned JWT-looking token readable by the issuer classifier."""

    def enc(value: object) -> str:
        raw = json.dumps(value).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{enc({'alg': 'none'})}.{enc(claims)}.sig"


_WORKLOAD_CLAIMS = {
    "iss": "https://accounts.google.com",
    "aud": _AUD,
    "email": _EMAIL,
    "sub": _SUBJECT,
    "email_verified": True,
    "exp": int(time.time()) + 3600,
}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure synthetic backends, identities, verifiers, and the fake client."""
    monkeypatch.setenv("REFERENCE_URL", "https://reference.test")
    monkeypatch.setenv("INCOME_URL", "https://income.test")
    monkeypatch.setenv("USER_URL", "https://user.test")
    monkeypatch.setenv("IDENTITY_PLATFORM_AUDIENCE", "project-test")
    monkeypatch.setenv("WORKLOAD_AUDIENCE", _AUD)
    monkeypatch.setenv("WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_EMAIL", _EMAIL)
    monkeypatch.setenv("WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_SUBJECT", _SUBJECT)
    monkeypatch.setenv(
        "PROXY_RUNTIME_SERVICE_ACCOUNT", "proxy@pf-test.iam.gserviceaccount.com"
    )
    monkeypatch.setenv(
        "GATEWAY_BACKEND_SERVICE_ACCOUNT", "gw@pf-test.iam.gserviceaccount.com"
    )
    _Client.calls = []
    _Client.request_error = None
    main._user_context_cache.clear()
    monkeypatch.setattr(main.httpx, "AsyncClient", _Client)
    monkeypatch.setattr(
        main.id_token,
        "verify_oauth2_token",
        lambda t, r=None, audience=None: dict(_WORKLOAD_CLAIMS),
    )

    async def backend_token(audience: str) -> str:
        return f"token-for:{audience}"

    monkeypatch.setattr(main, "_backend_token", backend_token)


def _firebase(monkeypatch: pytest.MonkeyPatch, **overrides: object) -> None:
    """Make the user token verifier return verified claims with overrides."""
    claims = {"sub": "sub-1", "email": "o@example.com", "email_verified": True}
    claims.update(overrides)
    monkeypatch.setattr(
        main.id_token, "verify_firebase_token", lambda t, r, audience: claims
    )


async def _send(
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
) -> httpx.Response:
    """Send one request through the ASGI app."""
    sent = {"X-Request-ID": _VALID_ID, **(headers or {})}
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        return await client.request(method, path, headers=sent, content=content)


def _user_headers() -> dict[str, str]:
    return {"Authorization": "Bearer user-token"}


def _workload_headers() -> dict[str, str]:
    return {"X-Forwarded-Authorization": f"Bearer {_jwt(_WORKLOAD_CLAIMS)}"}


# --- Configuration and request id --------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["REFERENCE_URL", "INCOME_URL"])
async def test_missing_required_backend_url_fails_loudly(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """A missing required backend URL is a configuration error, not a silent route."""
    monkeypatch.delenv(name)

    with pytest.raises(RuntimeError, match="Missing backend URL configuration"):
        await _send("GET", "/reference/x")


@pytest.mark.asyncio
async def test_non_v4_uuid_request_id_is_rejected() -> None:
    """A well-formed UUID that is not version 4 gets 400."""
    response = await _send(
        "GET",
        "/reference/x",
        {"X-Request-ID": "550e8400-e29b-11d4-a716-446655440000"},
    )

    assert response.status_code == 400
    assert response.json()["code"] == "request_id_malformed"


# --- User path ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_user_request_fetches_a_google_identity_token_per_backend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real token helper asks Google for a token for the user and target backend."""
    monkeypatch.undo()  # drop the stubbed helper; re-apply only what this test needs
    audiences: list[str] = []

    def fetch(request, audience):
        audiences.append(audience)
        return f"id-token-for:{audience}"

    monkeypatch.setenv("REFERENCE_URL", "https://reference.test")
    monkeypatch.setenv("INCOME_URL", "https://income.test")
    monkeypatch.setenv("USER_URL", "https://user.test")
    monkeypatch.setenv("IDENTITY_PLATFORM_AUDIENCE", "project-test")
    monkeypatch.setattr(main.httpx, "AsyncClient", _Client)
    monkeypatch.setattr(main.id_token, "fetch_id_token", fetch)
    _firebase(monkeypatch)

    response = await _send("GET", "/reference/x", _user_headers())

    assert response.status_code == 200
    assert audiences == ["https://user.test", "https://reference.test"]
    assert _Client.calls[-1]["headers"]["Authorization"] == (
        "Bearer id-token-for:https://reference.test"
    )


@pytest.mark.asyncio
async def test_unverified_email_user_is_401(monkeypatch: pytest.MonkeyPatch) -> None:
    """A user token without a verified email is rejected before introspection."""
    _firebase(monkeypatch, email_verified=False)

    response = await _send("GET", "/reference/x", _user_headers())

    assert response.status_code == 401
    assert response.json() == {"detail": "Verified user identity required."}
    assert _Client.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [google_auth_exceptions.DefaultCredentialsError("no creds"), ValueError("bad")],
)
async def test_service_token_failure_is_502(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """Failing to mint the introspection token returns 502 and calls no backend."""
    _firebase(monkeypatch)

    async def failing(audience: str) -> str:
        raise error

    monkeypatch.setattr(main, "_backend_token", failing)

    response = await _send("GET", "/reference/x", _user_headers())

    assert response.status_code == 502
    assert response.json() == {"detail": "User service authentication unavailable."}
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert _Client.calls == []


@pytest.mark.asyncio
async def test_backend_transport_error_is_502(monkeypatch: pytest.MonkeyPatch) -> None:
    """A transport failure reaching the backend returns 502 with the request id."""
    _firebase(monkeypatch)
    _Client.request_error = httpx.ConnectError("down")

    response = await _send("GET", "/reference/x", _user_headers())

    assert response.status_code == 502
    assert response.json() == {"detail": "Backend unavailable."}
    assert response.headers["X-Request-ID"] == _VALID_ID


# --- Workload path: audience and policy validation ---------------------------


@pytest.mark.asyncio
async def test_workload_works_without_identity_platform_audience(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unset user audience does not stop a valid workload from being allowed."""
    monkeypatch.delenv("IDENTITY_PLATFORM_AUDIENCE")

    response = await _send("POST", "/reference/sync", _workload_headers())

    assert response.status_code == 200


def _grant(monkeypatch: pytest.MonkeyPatch, mutate=None, scopes=("reference.sync",)):
    """Install a policy copy granting ``scopes`` to the runner, then mutate it."""
    policy = copy.deepcopy(workload_policy.WORKLOAD_POLICY)
    policy["principals"]["scheduler-runner"]["scopes"] = list(scopes)
    if mutate is not None:
        mutate(policy)
    monkeypatch.setattr(workload_policy, "WORKLOAD_POLICY", policy)
    return policy


def _non_dict_route(policy: dict) -> None:
    policy["scopes"]["reference.sync"] = ["not-a-route"]


def _unknown_placeholder(policy: dict) -> None:
    policy["scopes"]["reference.sync"][0]["path"] = "/items/{other}"


def _principals_not_dict(policy: dict) -> None:
    policy["principals"] = []


def _unknown_scope(policy: dict) -> None:
    policy["scopes"]["reference.unknown"] = []


def _principal_not_dict(policy: dict) -> None:
    policy["principals"]["scheduler-runner"] = "not-a-definition"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutate",
    [
        _non_dict_route,
        _unknown_placeholder,
        _principals_not_dict,
        _unknown_scope,
        _principal_not_dict,
    ],
)
async def test_invalid_policy_denies_workloads_with_the_fixed_403(
    monkeypatch: pytest.MonkeyPatch, mutate
) -> None:
    """Any malformed policy entry denies the workload with the identical 403."""
    _grant(monkeypatch, mutate)

    response = await _send("POST", "/reference/sync", _workload_headers())

    assert response.status_code == 403
    assert response.json() == _DENIED
    assert _Client.calls == []


@pytest.mark.asyncio
async def test_policy_that_raises_while_loading_denies_workloads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unexpected error while loading the policy fails closed, not with a 500."""

    class _Broken(dict):
        def get(self, *args, **kwargs):
            raise RuntimeError("broken policy")

    monkeypatch.setattr(workload_policy, "WORKLOAD_POLICY", _Broken())

    response = await _send("POST", "/reference/sync", _workload_headers())

    assert response.status_code == 403
    assert response.json() == _DENIED
    assert _Client.calls == []


# --- Workload path: route constraints (export scope enabled for the test) ----


@pytest.fixture
def export_granted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enable and grant reference.export to the runner for these tests only."""
    monkeypatch.setattr(
        workload_policy, "ENABLED_SCOPES", frozenset({"reference.export"})
    )
    _grant(monkeypatch, scopes=("reference.export",))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path", "body", "status"),
    [
        ("GET", "/exports/jobs/123", None, 200),
        ("GET", "/exports/jobs/abc", None, 403),
        ("GET", "/exports/jobs/0", None, 403),
        ("POST", "/exports/jobs/stop", None, 200),
        ("POST", "/exports/jobs/stop", b"x", 403),
        ("POST", "/exports/financial-data", b'{"any": "body"}', 200),
    ],
)
async def test_export_route_constraints(
    export_granted: None, method: str, path: str, body: bytes | None, status: int
) -> None:
    """The job id shape, empty-body, and any-body rules decide allow or deny."""
    response = await _send(method, f"/reference{path}", _workload_headers(), body)

    assert response.status_code == status
    if status == 403:
        assert response.json() == _DENIED
        assert _Client.calls == []


def test_segments_match_requires_leading_slash() -> None:
    """Call the helper directly: its only production caller always prefixes "/".

    The leading-slash guard is defense in depth against path confusion, so it is
    only reachable by exercising the helper's own contract.
    """
    template = ["reference", "sync"]
    assert main._segments_match(template, "/reference/sync") is True
    assert main._segments_match(template, "reference/sync") is False
    assert main._segments_match(template, "") is False
