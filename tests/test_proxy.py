"""Tests for the PF gateway proxy contract."""

import json
from typing import ClassVar

import httpx
import pytest
from starlette.requests import Request
from structlog.testing import capture_logs

from pf_svc_gateway_proxy import main

_REAL_ASYNC_CLIENT = httpx.AsyncClient
_VALID_ID = "550e8400-e29b-41d4-a716-446655440000"


class _FakeClient:
    """Capture one backend request and return a synthetic response."""

    calls: ClassVar[list[dict[str, object]]] = []
    introspection_status: ClassVar[int] = 200
    introspection_payload: ClassVar[dict[str, object]] = {
        "user_id": 42,
        "status": "ACTIVE",
        "provisioned": True,
    }
    introspection_error: ClassVar[Exception | None] = None
    omit_identity_uid: ClassVar[bool] = False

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
        """Return the configured local-user introspection response."""
        self.calls.append({"method": "POST", "url": url, **kwargs})
        if self.introspection_error is not None:
            raise self.introspection_error
        body = {
            "identity_uid": kwargs["json"]["identity_uid"],
            **self.introspection_payload,
        }
        if self.omit_identity_uid:
            body.pop("identity_uid")
        return httpx.Response(self.introspection_status, json=body)


@pytest.fixture(autouse=True)
def _configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure synthetic backends and identity tokens."""
    monkeypatch.setenv("REFERENCE_URL", "https://reference.test")
    monkeypatch.setenv("INCOME_URL", "https://income.test")
    monkeypatch.setenv("USER_URL", "https://user.test")
    monkeypatch.setenv("IDENTITY_PLATFORM_AUDIENCE", "coreassistant-474022")
    monkeypatch.setattr(main, "_backend_token", lambda audience: _token(audience))
    _FakeClient.calls = []
    _FakeClient.introspection_status = 200
    _FakeClient.introspection_payload = {
        "user_id": 42,
        "status": "ACTIVE",
        "provisioned": True,
    }
    _FakeClient.introspection_error = None
    _FakeClient.omit_identity_uid = False
    main._user_context_cache.clear()
    monkeypatch.setattr(main.httpx, "AsyncClient", _FakeClient)


@pytest.fixture
def verified_user(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Verify any bearer token as an active user and return its headers."""
    monkeypatch.setattr(
        main.id_token,
        "verify_firebase_token",
        lambda token, request, audience: {
            "sub": "identity-42",
            "email": "owner@example.com",
            "email_verified": True,
        },
    )
    return {"X-Forwarded-Authorization": "Bearer user-token"}


async def _token(audience: str) -> str:
    """Return a deterministic synthetic identity token."""
    return f"token-for:{audience}"


@pytest.mark.asyncio
async def test_proxy_strips_prefix_and_preserves_request_contract(
    verified_user: dict[str, str],
) -> None:
    """The proxy strips the gateway consumer API key before forwarding."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get(
            "/reference/monetary-units?include=active",
            headers={
                **verified_user,
                "X-API-Key": "gateway-key",
                "X-Request-ID": _VALID_ID,
            },
        )

    call = _FakeClient.calls[-1]
    assert response.status_code == 200
    assert call["method"] == "GET"
    assert call["url"] == "https://reference.test/monetary-units"
    assert call["params"] == [("include", "active")]
    assert "x-api-key" not in call["headers"]
    assert call["headers"]["X-Request-ID"] == _VALID_ID
    assert call["headers"]["Authorization"] == "Bearer token-for:https://reference.test"
    assert response.headers["X-Request-ID"] == _VALID_ID


@pytest.mark.asyncio
async def test_missing_id_is_generated_and_returned(
    verified_user: dict[str, str],
) -> None:
    """An omitted correlation ID is generated for the backend call."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get("/income/health", headers=verified_user)

    assert response.status_code == 200
    assert response.headers["X-Request-ID"]
    assert (
        _FakeClient.calls[-1]["headers"]["X-Request-ID"]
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
    introspection = _FakeClient.calls[0]
    assert introspection["url"] == "https://user.test/internal/v1/identity/introspect"
    assert introspection["headers"]["Authorization"] == "Bearer token-for:https://user.test"
    assert introspection["json"] == {
        "identity_uid": "identity-42",
        "email": "owner@example.com",
        "email_verified": True,
    }


@pytest.mark.asyncio
async def test_missing_user_auth_is_rejected() -> None:
    """First-login routes fail closed when the gateway supplies no JWT."""
    request = Request({"type": "http", "path": "/user/workspaces", "headers": []})

    context, error = await main._user_context(request, _VALID_ID, "https://user.test")

    assert context is None
    assert error is not None
    assert error.status_code == 401
    assert _FakeClient.calls == []


@pytest.mark.asyncio
async def test_disabled_user_is_rejected_without_backend_forwarding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A locally disabled identity is denied before the target backend call."""
    monkeypatch.setattr(
        main.id_token,
        "verify_firebase_token",
        lambda token, request, audience: {
            "sub": "identity-disabled",
            "email": "disabled@example.com",
            "email_verified": True,
        },
    )
    _FakeClient.introspection_payload = {
        "user_id": 43,
        "status": "DISABLED",
        "provisioned": False,
    }
    request = Request(
        {
            "type": "http",
            "headers": [(b"x-forwarded-authorization", b"Bearer disabled-token")],
        }
    )

    context, error = await main._user_context(
        request, _VALID_ID, "https://user.test"
    )

    assert context is None
    assert error is not None
    assert error.status_code == 403
    assert len(_FakeClient.calls) == 1


@pytest.mark.asyncio
async def test_user_service_rejection_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown or unauthorized identities are never forwarded to a backend."""
    monkeypatch.setattr(
        main.id_token,
        "verify_firebase_token",
        lambda token, request, audience: {
            "sub": "identity-unknown",
            "email": "unknown@example.com",
            "email_verified": True,
        },
    )
    _FakeClient.introspection_status = 403
    request = Request(
        {
            "type": "http",
            "headers": [(b"x-forwarded-authorization", b"Bearer unknown-token")],
        }
    )

    context, error = await main._user_context(
        request, _VALID_ID, "https://user.test"
    )

    assert context is None
    assert error is not None
    assert error.status_code == 401
    assert len(_FakeClient.calls) == 1


@pytest.mark.asyncio
async def test_user_service_outage_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An introspection outage returns 502 and never reaches the backend."""
    monkeypatch.setattr(
        main.id_token,
        "verify_firebase_token",
        lambda token, request, audience: {
            "sub": "identity-owner",
            "email": "owner@example.com",
            "email_verified": True,
        },
    )
    _FakeClient.introspection_error = httpx.ConnectError("user service down")
    request = Request(
        {
            "type": "http",
            "headers": [(b"x-forwarded-authorization", b"Bearer owner-token")],
        }
    )

    context, error = await main._user_context(
        request, _VALID_ID, "https://user.test"
    )

    assert context is None
    assert error is not None
    assert error.status_code == 502
    assert len(_FakeClient.calls) == 1


@pytest.mark.asyncio
async def test_user_context_cache_hits_and_expires(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The status cache avoids calls within TTL and refreshes after expiry."""
    clock = iter([100.0, 100.0, 159.0, 161.0, 161.0])
    monkeypatch.setattr(main, "_monotonic", lambda: next(clock))
    monkeypatch.setattr(
        main.id_token,
        "verify_firebase_token",
        lambda token, request, audience: {
            "sub": "identity-cached",
            "email": "cached@example.com",
            "email_verified": True,
        },
    )
    request = Request(
        {
            "type": "http",
            "headers": [(b"x-forwarded-authorization", b"Bearer cached-token")],
        }
    )

    first, first_error = await main._user_context(request, _VALID_ID, "https://user.test")
    second, second_error = await main._user_context(request, _VALID_ID, "https://user.test")
    third, third_error = await main._user_context(request, _VALID_ID, "https://user.test")
    fourth, fourth_error = await main._user_context(request, _VALID_ID, "https://user.test")

    assert (
        first_error is None
        and second_error is None
        and third_error is None
        and fourth_error is None
    )
    assert first == second == third == fourth
    assert len(_FakeClient.calls) == 2


def _bearer_request(token: str) -> Request:
    """Build a request carrying one forwarded bearer token."""
    return Request(
        {
            "type": "http",
            "headers": [
                (b"x-forwarded-authorization", f"Bearer {token}".encode())
            ],
        }
    )


def _claims_by_token(
    monkeypatch: pytest.MonkeyPatch, claims: dict[str, dict[str, object]]
) -> None:
    """Verify each bearer token as the claims registered for it."""
    monkeypatch.setattr(
        main.id_token,
        "verify_firebase_token",
        lambda token, request, audience: {
            "email": "owner@example.com",
            "email_verified": True,
            **claims[token],
        },
    )


def _fixed_clock(monkeypatch: pytest.MonkeyPatch, now: float = 100.0) -> None:
    """Freeze the injected monotonic clock."""
    monkeypatch.setattr(main, "_monotonic", lambda: now)


@pytest.mark.asyncio
@pytest.mark.parametrize("user_id", [None, 0, -1, True, "42", 4.2])
async def test_cache_never_serves_invalid_user_id(
    monkeypatch: pytest.MonkeyPatch, user_id: object
) -> None:
    """An ACTIVE result with an invalid user id is rejected on every call."""
    _fixed_clock(monkeypatch)
    _claims_by_token(monkeypatch, {"t": {"sub": "identity-42"}})
    _FakeClient.introspection_payload = {"user_id": user_id, "status": "ACTIVE"}

    results = [
        await main._user_context(_bearer_request("t"), _VALID_ID, "https://user.test")
        for _ in range(2)
    ]

    for context, error in results:
        assert context is None
        assert error is not None
        assert error.status_code == 403
    assert len(_FakeClient.calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("first_time", "second_time"), [(2000, 1000), (1000, 2000)]
)
async def test_cache_hit_uses_current_token_auth_time(
    monkeypatch: pytest.MonkeyPatch, first_time: int, second_time: int
) -> None:
    """A cache hit keeps the user but takes auth time from the current token."""
    _fixed_clock(monkeypatch)
    _claims_by_token(
        monkeypatch,
        {
            "first": {"sub": "identity-42", "auth_time": first_time},
            "second": {"sub": "identity-42", "auth_time": second_time},
        },
    )

    first, first_error = await main._user_context(
        _bearer_request("first"), _VALID_ID, "https://user.test"
    )
    second, second_error = await main._user_context(
        _bearer_request("second"), _VALID_ID, "https://user.test"
    )

    assert first_error is None and second_error is None
    assert first is not None and second is not None
    assert first["X-PF-Auth-Time"] == str(first_time)
    assert second["X-PF-Auth-Time"] == str(second_time)
    assert second["X-PF-User-ID"] == first["X-PF-User-ID"] == "42"
    assert len(_FakeClient.calls) == 1


_MISMATCHED_UIDS = [
    pytest.param("identity-other", False, id="different"),
    pytest.param(None, True, id="missing"),
    pytest.param(None, False, id="null"),
    pytest.param("IDENTITY-42", False, id="case-variant"),
    pytest.param(" identity-42 ", False, id="whitespace-padded"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("identity_uid", "omit"), _MISMATCHED_UIDS)
async def test_introspection_subject_mismatch_is_rejected_and_not_cached(
    monkeypatch: pytest.MonkeyPatch, identity_uid: object, omit: bool
) -> None:
    """A response not bound to the verified subject is never trusted or cached."""
    _fixed_clock(monkeypatch)
    _claims_by_token(monkeypatch, {"t": {"sub": "identity-42"}})
    _FakeClient.omit_identity_uid = omit
    _FakeClient.introspection_payload = {
        "identity_uid": identity_uid,
        "user_id": 42,
        "status": "ACTIVE",
    }

    for expected_calls in (1, 2):
        context, error = await main._user_context(
            _bearer_request("t"), _VALID_ID, "https://user.test"
        )

        assert context is None
        assert error is not None
        assert error.status_code == 502
        assert json.loads(error.body) == {"detail": "User authentication rejected."}
        assert main._user_context_cache == {}
        assert len(_FakeClient.calls) == expected_calls


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"user_id": 42}, id="status-missing"),
        pytest.param({"user_id": 42, "status": None}, id="status-null"),
        pytest.param({"user_id": 42, "status": 1}, id="status-int"),
        pytest.param({"user_id": 42, "status": ["ACTIVE"]}, id="status-list"),
    ],
)
async def test_non_string_status_is_rejected_and_not_cached(
    monkeypatch: pytest.MonkeyPatch, payload: dict[str, object]
) -> None:
    """A missing or non-string status is a rejected response and is not cached."""
    _fixed_clock(monkeypatch)
    _claims_by_token(monkeypatch, {"t": {"sub": "identity-42"}})
    _FakeClient.introspection_payload = payload

    for expected_calls in (1, 2):
        context, error = await main._user_context(
            _bearer_request("t"), _VALID_ID, "https://user.test"
        )

        assert context is None
        assert error is not None
        assert error.status_code == 502
        assert json.loads(error.body) == {"detail": "User authentication rejected."}
        assert main._user_context_cache == {}
        assert len(_FakeClient.calls) == expected_calls


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "omit", "reason"),
    [
        pytest.param(
            {"identity_uid": "other-uid-value", "user_id": 7731, "status": "ACTIVE"},
            False,
            "identity_mismatch",
            id="mismatch",
        ),
        pytest.param(
            {"user_id": 7731, "status": "ACTIVE"},
            True,
            "identity_missing",
            id="missing",
        ),
        pytest.param(
            {"user_id": 0, "status": "ACTIVE"}, False, "invalid_user_id", id="user-id"
        ),
        pytest.param(
            {"user_id": 7731, "status": 5}, False, "invalid_status", id="status"
        ),
    ],
)
async def test_rejected_introspection_logs_reason_code_only(
    monkeypatch: pytest.MonkeyPatch,
    payload: dict[str, object],
    omit: bool,
    reason: str,
) -> None:
    """A rejected payload logs a fixed reason and never identifying values."""
    _fixed_clock(monkeypatch)
    _claims_by_token(monkeypatch, {"user-token": {"sub": "identity-secret-uid"}})
    _FakeClient.omit_identity_uid = omit
    _FakeClient.introspection_payload = payload

    with capture_logs() as logs:
        await main._user_context(
            _bearer_request("user-token"), _VALID_ID, "https://user.test"
        )

    invalid = [
        entry for entry in logs if entry["event"] == "user_introspection_invalid"
    ]
    assert len(invalid) == 1
    assert invalid[0]["reason"] == reason
    assert invalid[0]["request_id"] == _VALID_ID
    assert invalid[0]["backend_host"] == "user.test"
    assert set(invalid[0]) <= {
        "event",
        "log_level",
        "request_id",
        "backend_host",
        "reason",
    }
    rendered = repr(logs)
    for secret in (
        "identity-secret-uid",
        "other-uid-value",
        "7731",
        "owner@example.com",
        "user-token",
    ):
        assert secret not in rendered


@pytest.mark.asyncio
async def test_cache_entry_for_another_subject_is_not_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An entry bound to a different subject is a miss, even under our key."""
    _fixed_clock(monkeypatch)
    _claims_by_token(monkeypatch, {"t": {"sub": "identity-42"}})
    main._user_context_cache["identity-42"] = main._CachedUser(
        subject="identity-other",
        user_id=99,
        status="ACTIVE",
        expires_at=1000.0,
    )

    context, error = await main._user_context(
        _bearer_request("t"), _VALID_ID, "https://user.test"
    )

    assert error is None
    assert context is not None
    assert context["X-PF-User-ID"] == "42"
    assert len(_FakeClient.calls) == 1


@pytest.mark.asyncio
async def test_cache_is_isolated_by_subject(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each subject gets its own user id; a repeat hits its own entry."""
    _fixed_clock(monkeypatch)
    _claims_by_token(
        monkeypatch, {"a": {"sub": "identity-a"}, "b": {"sub": "identity-b"}}
    )
    ids = []
    for token, user_id in (("a", 42), ("b", 43), ("a", 42)):
        _FakeClient.introspection_payload = {"user_id": user_id, "status": "ACTIVE"}
        context, error = await main._user_context(
            _bearer_request(token), _VALID_ID, "https://user.test"
        )
        assert error is None and context is not None
        ids.append(context["X-PF-User-ID"])

    assert ids == ["42", "43", "42"]
    assert len(_FakeClient.calls) == 2


@pytest.mark.asyncio
async def test_disabled_user_cached_hit_still_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cached non-active user stays denied without another introspection."""
    _fixed_clock(monkeypatch)
    _claims_by_token(monkeypatch, {"t": {"sub": "identity-42"}})
    _FakeClient.introspection_payload = {"user_id": 43, "status": "DISABLED"}

    for _ in range(2):
        context, error = await main._user_context(
            _bearer_request("t"), _VALID_ID, "https://user.test"
        )
        assert context is None
        assert error is not None
        assert error.status_code == 403

    assert len(_FakeClient.calls) == 1


@pytest.mark.asyncio
async def test_outage_after_expiry_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An expired entry is not served when the user service is down."""
    now = {"value": 100.0}
    monkeypatch.setattr(main, "_monotonic", lambda: now["value"])
    _claims_by_token(monkeypatch, {"t": {"sub": "identity-42"}})

    first, first_error = await main._user_context(
        _bearer_request("t"), _VALID_ID, "https://user.test"
    )
    now["value"] = 161.0
    _FakeClient.introspection_error = httpx.ConnectError("user service down")
    context, error = await main._user_context(
        _bearer_request("t"), _VALID_ID, "https://user.test"
    )

    assert first_error is None and first is not None
    assert context is None
    assert error is not None
    assert error.status_code == 502
    assert len(_FakeClient.calls) == 2


@pytest.mark.asyncio
async def test_large_user_id_is_forwarded_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A large positive integer id is not truncated or rejected."""
    _fixed_clock(monkeypatch)
    _claims_by_token(monkeypatch, {"t": {"sub": "identity-42"}})
    _FakeClient.introspection_payload = {"user_id": 2**62, "status": "ACTIVE"}

    context, error = await main._user_context(
        _bearer_request("t"), _VALID_ID, "https://user.test"
    )

    assert error is None
    assert context is not None
    assert context["X-PF-User-ID"] == str(2**62)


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
async def test_user_business_route_forwards_without_publishing_introspection(
    verified_user: dict[str, str],
) -> None:
    """User business routes are public facade paths; introspection is not."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        business_response = await client.get(
            "/user/workspaces", headers=verified_user
        )
        internal_response = await client.post(
            "/user/internal/v1/identity/introspect", headers=verified_user
        )

    assert business_response.status_code == 200
    assert _FakeClient.calls[-1]["url"] == "https://user.test/workspaces"
    assert internal_response.status_code == 404
    assert len(_FakeClient.calls) == 2


@pytest.mark.asyncio
async def test_user_backend_receives_proxy_token(
    verified_user: dict[str, str],
) -> None:
    """Forwards to the user backend carry the same token as Authorization."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get("/user/workspaces", headers=verified_user)

    headers = _FakeClient.calls[-1]["headers"]
    assert response.status_code == 200
    assert headers["X-PF-Proxy-Token"] == "Bearer token-for:https://user.test"
    assert headers["X-PF-Proxy-Token"] == headers["Authorization"]
    assert "token-for" not in response.text


@pytest.mark.asyncio
async def test_introspection_carries_proxy_token(
    verified_user: dict[str, str],
) -> None:
    """The introspection call carries the proxy token."""
    request = Request(
        {
            "type": "http",
            "headers": [(b"x-forwarded-authorization", b"Bearer user-token")],
        }
    )
    _, error = await main._user_context(request, _VALID_ID, "https://user.test")

    headers = _FakeClient.calls[0]["headers"]
    assert error is None
    assert headers["X-PF-Proxy-Token"] == "Bearer token-for:https://user.test"
    assert headers["X-PF-Proxy-Token"] == headers["Authorization"]


@pytest.mark.asyncio
@pytest.mark.parametrize("service", ["income", "reference"])
async def test_other_backends_never_receive_proxy_token(
    verified_user: dict[str, str], service: str
) -> None:
    """Income and reference never get the proxy token (billing: unit default)."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        await client.get(f"/{service}/items", headers=verified_user)

    assert "X-PF-Proxy-Token" not in _FakeClient.calls[-1]["headers"]
    request = Request({"type": "http", "headers": []})
    assert "X-PF-Proxy-Token" not in main._forward_headers(request, _VALID_ID, "t")


@pytest.mark.asyncio
@pytest.mark.parametrize("service", ["user", "income"])
async def test_caller_supplied_proxy_token_is_not_forwarded(
    verified_user: dict[str, str], service: str
) -> None:
    """A caller-supplied proxy token, in any case, is dropped and not echoed."""
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get(
            f"/{service}/items",
            headers={**verified_user, "x-pf-proxy-token": "Bearer forged"},
        )

    sent = {k.lower(): v for k, v in _FakeClient.calls[-1]["headers"].items()}
    assert "Bearer forged" not in sent.values()
    assert sent.get("x-pf-proxy-token") != "Bearer forged"
    assert "x-pf-proxy-token" not in response.headers
    assert "forged" not in response.text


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


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", [None, "false", "true"])
@pytest.mark.parametrize("service", ["reference", "income", "user"])
async def test_proxied_request_without_token_is_always_rejected(
    monkeypatch: pytest.MonkeyPatch, switch: str | None, service: str
) -> None:
    """Missing user authentication is a 401 with no environment escape hatch."""
    if switch is None:
        monkeypatch.delenv("USER_CONTEXT_REQUIRED", raising=False)
    else:
        monkeypatch.setenv("USER_CONTEXT_REQUIRED", switch)

    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get(
            f"/{service}/items", headers={"X-Request-ID": _VALID_ID}
        )

    assert response.status_code == 401
    assert response.json() == {"detail": "User authentication required."}
    assert response.headers["X-Request-ID"] == _VALID_ID
    assert _FakeClient.calls == []


@pytest.mark.asyncio
async def test_health_is_public_without_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The health route needs no user token."""
    monkeypatch.delenv("USER_CONTEXT_REQUIRED", raising=False)
    async with _REAL_ASYNC_CLIENT(
        transport=httpx.ASGITransport(app=main.app), base_url="http://proxy"
    ) as client:
        response = await client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "pf-svc-gateway-proxy"}
    assert _FakeClient.calls == []
