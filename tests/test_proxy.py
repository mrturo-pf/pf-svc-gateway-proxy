"""Tests for the PF gateway proxy contract."""

from typing import ClassVar

import httpx
import pytest
from starlette.requests import Request

from pf_svc_gateway_proxy import main

_REAL_ASYNC_CLIENT = httpx.AsyncClient
_VALID_ID = "550e8400-e29b-41d4-a716-446655440000"


class _FakeClient:
    """Capture one backend request and return a synthetic response."""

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
        """Return an active local user for introspection tests."""
        self.calls.append({"method": "POST", "url": url, **kwargs})
        return httpx.Response(
            200,
            json={"user_id": 42, "status": "ACTIVE", "provisioned": True},
        )


@pytest.fixture(autouse=True)
def _configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure synthetic backends and identity tokens."""
    monkeypatch.setenv("REFERENCE_URL", "https://reference.test")
    monkeypatch.setenv("INCOME_URL", "https://income.test")
    monkeypatch.setenv("USER_URL", "https://user.test")
    monkeypatch.setattr(main, "_backend_token", lambda audience: _token(audience))
    _FakeClient.calls = []
    monkeypatch.setattr(main.httpx, "AsyncClient", _FakeClient)


async def _token(audience: str) -> str:
    """Return a deterministic synthetic identity token."""
    return f"token-for:{audience}"


@pytest.mark.asyncio
async def test_proxy_strips_prefix_and_preserves_request_contract() -> None:
    """The proxy strips the gateway consumer API key before forwarding."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get(
            "/reference/monetary-units?include=active",
            headers={
                "X-API-Key": "gateway-key",
                "X-Request-ID": _VALID_ID,
            },
        )

    call = _FakeClient.calls[0]
    assert response.status_code == 200
    assert call["method"] == "GET"
    assert call["url"] == "https://reference.test/monetary-units"
    assert call["params"] == [("include", "active")]
    assert "x-api-key" not in call["headers"]
    assert call["headers"]["X-Request-ID"] == _VALID_ID
    assert call["headers"]["Authorization"] == "Bearer token-for:https://reference.test"
    assert response.headers["X-Request-ID"] == _VALID_ID


@pytest.mark.asyncio
async def test_missing_id_is_generated_and_returned() -> None:
    """An omitted correlation ID is generated for the backend call."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get("/income/health")

    assert response.status_code == 200
    assert response.headers["X-Request-ID"]
    assert (
        _FakeClient.calls[0]["headers"]["X-Request-ID"]
        == response.headers["X-Request-ID"]
    )


@pytest.mark.asyncio
async def test_user_context_is_introspected_and_auth_time_is_propagated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verified JWT claims become trusted local context with auth time."""
    main._user_context_cache.clear()
    monkeypatch.setenv("IDENTITY_PLATFORM_AUDIENCE", "https://gateway.test")
    monkeypatch.setattr(
        main.id_token,
        "verify_firebase_token",
        lambda token, request, audience: {
            "sub": "identity-42",
            "email": "owner@example.com",
            "email_verified": True,
            "auth_time": 1_700_000_000,
        },
    )
    monkeypatch.setattr(main, "_backend_token", lambda audience: _token(audience))
    request = Request(
        {
            "type": "http",
            "headers": [(b"x-forwarded-authorization", b"Bearer user-token")],
        }
    )

    context, error = await main._user_context(
        request, _VALID_ID, "https://user.test"
    )

    assert error is None
    assert context == {
        "X-PF-User-ID": "42",
        "X-PF-User-Status": "ACTIVE",
        "X-PF-Auth-Time": "1700000000",
    }


@pytest.mark.asyncio
async def test_forward_headers_ignore_forged_user_context() -> None:
    """Client-supplied identity headers cannot override trusted context."""
    request = Request(
        {
            "type": "http",
            "headers": [
                (b"x-pf-user-id", b"999"),
                (b"x-pf-user-status", b"ACTIVE"),
                (b"x-pf-auth-time", b"1"),
                (b"x-api-key", b"secret"),
                (b"content-type", b"application/json"),
            ],
        }
    )

    headers = main._forward_headers(
        request,
        _VALID_ID,
        "backend-token",
        {
            "X-PF-User-ID": "42",
            "X-PF-User-Status": "ACTIVE",
            "X-PF-Auth-Time": "1700000000",
        },
    )

    assert headers["X-PF-User-ID"] == "42"
    assert headers["X-PF-User-Status"] == "ACTIVE"
    assert headers["X-PF-Auth-Time"] == "1700000000"
    assert "X-API-Key" not in headers


@pytest.mark.asyncio
async def test_user_business_route_forwards_without_publishing_introspection() -> None:
    """User business routes are public facade paths; introspection is not."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        business_response = await client.get("/user/workspaces")
        internal_response = await client.post("/user/internal/v1/identity/introspect")

    assert business_response.status_code == 200
    assert _FakeClient.calls[0]["url"] == "https://user.test/workspaces"
    assert internal_response.status_code == 404
    assert len(_FakeClient.calls) == 1


@pytest.mark.asyncio
async def test_invalid_id_is_rejected_without_backend_call() -> None:
    """Malformed IDs receive 400 and never reach a backend."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get(
            "/reference/health", headers={"X-Request-ID": "bad"}
        )

    assert response.status_code == 400
    assert response.json()["code"] == "request_id_malformed"
    assert _FakeClient.calls == []
