"""Scale-to-zero routing facade for the PF backend services."""

from __future__ import annotations

import asyncio
import os
import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
import structlog
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from google.auth import exceptions as google_auth_exceptions
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2 import id_token

_REQUEST_ID = "X-Request-ID"
_API_KEY = "X-API-Key"
_FORWARDED_AUTH = "X-Forwarded-Authorization"
_USER_ID = "X-PF-User-ID"
_USER_STATUS = "X-PF-User-Status"
_AUTH_TIME = "X-PF-Auth-Time"
_MAX_REQUEST_ID_LENGTH = 64
_UUID4 = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_FORWARD_HEADERS = {_REQUEST_ID.lower(), "accept", "content-type"}
_USER_INTERNAL_PREFIX = "/internal/"
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}

structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        *structlog.get_config()["processors"],
    ]
)
logger = structlog.get_logger(__name__)
_monotonic = time.monotonic
app = FastAPI(title="pf-svc-gateway-proxy", version="0.1.0")


@dataclass(frozen=True)
class _CachedUser:
    """Introspection result bound to the verified subject it was resolved for."""

    subject: str
    user_id: int
    status: str
    expires_at: float


_user_context_cache: dict[str, _CachedUser] = {}


def _backend_urls() -> dict[str, str]:
    """Load and validate the backend base URLs."""
    values = {
        "reference": os.environ.get("REFERENCE_URL", "").rstrip("/"),
        "income": os.environ.get("INCOME_URL", "").rstrip("/"),
        "user": os.environ.get("USER_URL", "").rstrip("/"),
    }
    missing = [name for name, value in values.items() if not value and name != "user"]
    if missing:
        raise RuntimeError(f"Missing backend URL configuration: {', '.join(missing)}")
    return values


def _request_id(value: str | None) -> tuple[str | None, str | None]:
    """Validate a supplied UUIDv4 or generate one when it is absent."""
    if value is None:
        return str(uuid4()), None
    if len(value) > _MAX_REQUEST_ID_LENGTH or not _UUID4.fullmatch(value):
        return None, "request_id_malformed"
    parsed = UUID(value)
    if parsed.version != 4:
        return None, "request_id_malformed"
    return str(parsed), None


async def _backend_token(audience: str) -> str:
    """Fetch a Google identity token without storing credentials."""
    return await asyncio.to_thread(
        id_token.fetch_id_token, GoogleAuthRequest(), audience
    )


async def _user_context(
    request: Request, request_id: str, user_url: str
) -> tuple[dict[str, str] | None, Response | None]:
    """Verify forwarded JWT and resolve trusted local user status."""
    forwarded_header = request.headers.get(_FORWARDED_AUTH)
    authorization_header = request.headers.get("Authorization")
    forwarded = forwarded_header or authorization_header
    if not forwarded:
        logger.warning(
            "user_auth_headers_missing",
            forwarded_authorization_present=bool(forwarded_header),
            authorization_present=bool(authorization_header),
            path=request.url.path,
        )
        return None, JSONResponse(
            status_code=401,
            content={"detail": "User authentication required."},
            headers={_REQUEST_ID: request_id},
        )
    scheme, _, raw_token = forwarded.partition(" ")
    if scheme.lower() != "bearer" or not raw_token:
        return None, JSONResponse(
            status_code=401,
            content={"detail": "Invalid user authentication."},
            headers={_REQUEST_ID: request_id},
        )
    try:
        claims = await asyncio.to_thread(
            id_token.verify_firebase_token,
            raw_token,
            GoogleAuthRequest(),
            os.environ["IDENTITY_PLATFORM_AUDIENCE"],
        )
    except (KeyError, ValueError):
        return None, JSONResponse(
            status_code=401,
            content={"detail": "Invalid user authentication."},
            headers={_REQUEST_ID: request_id},
        )
    if (
        not claims.get("sub")
        or not claims.get("email")
        or not claims.get("email_verified")
    ):
        return None, JSONResponse(
            status_code=401,
            content={"detail": "Verified user identity required."},
            headers={_REQUEST_ID: request_id},
        )
    subject = claims["sub"]
    auth_time = str(claims.get("auth_time", ""))
    cached = _user_context_cache.get(subject)
    if (
        cached is not None
        and cached.expires_at > _monotonic()
        and cached.subject == subject
    ):
        if cached.user_id < 1 or cached.status != "ACTIVE":
            return None, _not_active(request_id)
        return {
            _USER_ID: str(cached.user_id),
            _USER_STATUS: cached.status,
            _AUTH_TIME: auth_time,
        }, None
    backend_host = urlsplit(user_url).netloc
    logger.info(
        "user_introspection_attempt",
        request_id=request_id,
        backend_host=backend_host,
    )
    try:
        service_token = await _backend_token(user_url)
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{user_url}/internal/v1/identity/introspect",
                headers={
                    "Authorization": f"Bearer {service_token}",
                    _REQUEST_ID: request_id,
                },
                json={
                    "identity_uid": claims["sub"],
                    "email": claims["email"],
                    "email_verified": True,
                },
            )
    except httpx.RequestError:
        logger.warning(
            "user_introspection_unavailable",
            request_id=request_id,
            backend_host=backend_host,
        )
        return None, JSONResponse(
            status_code=502,
            content={"detail": "User service unavailable."},
            headers={_REQUEST_ID: request_id},
        )
    except (google_auth_exceptions.GoogleAuthError, ValueError) as error:
        logger.error(
            "user_introspection_token_failed",
            request_id=request_id,
            backend_host=backend_host,
            error_type=type(error).__name__,
        )
        return None, JSONResponse(
            status_code=502,
            content={"detail": "User service authentication unavailable."},
            headers={_REQUEST_ID: request_id},
        )
    logger.info(
        "user_introspection_response",
        request_id=request_id,
        backend_host=backend_host,
        backend_status=response.status_code,
    )
    if response.status_code != 200:
        return None, JSONResponse(
            status_code=401 if response.status_code < 500 else 502,
            content={"detail": "User authentication rejected."},
            headers={_REQUEST_ID: request_id},
        )
    payload = response.json()
    identity_uid = payload.get("identity_uid")
    status = payload.get("status")
    user_id = payload.get("user_id")
    reason = None
    if identity_uid is None:
        reason = "identity_missing"
    elif not isinstance(identity_uid, str) or identity_uid != subject:
        reason = "identity_mismatch"
    elif not isinstance(status, str):
        reason = "invalid_status"
    elif isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        reason = "invalid_user_id"
    if reason is not None:
        logger.warning(
            "user_introspection_invalid",
            request_id=request_id,
            backend_host=backend_host,
            reason=reason,
        )
        if reason == "invalid_user_id":
            return None, _not_active(request_id)
        return None, JSONResponse(
            status_code=502,
            content={"detail": "User authentication rejected."},
            headers={_REQUEST_ID: request_id},
        )
    _user_context_cache[subject] = _CachedUser(
        subject=subject,
        user_id=user_id,
        status=status,
        expires_at=_monotonic()
        + min(60.0, max(0.0, float(os.getenv("USER_CONTEXT_CACHE_SECONDS", "60")))),
    )
    if status != "ACTIVE":
        return None, _not_active(request_id)
    return {
        _USER_ID: str(user_id),
        _USER_STATUS: status,
        _AUTH_TIME: auth_time,
    }, None


def _not_active(request_id: str) -> JSONResponse:
    """Build the inactive-user response."""
    return JSONResponse(
        status_code=403,
        content={"detail": "User is not active."},
        headers={_REQUEST_ID: request_id},
    )


def _forward_headers(
    request: Request,
    request_id: str,
    token: str,
    user_context: dict[str, str] | None = None,
) -> dict[str, str]:
    """Select safe inbound headers and add trusted backend identity context."""
    headers = {}
    for key, value in request.headers.items():
        normalized = key.lower()
        if normalized in _FORWARD_HEADERS and normalized != _REQUEST_ID.lower():
            headers[key] = value
    headers[_REQUEST_ID] = request_id
    headers["Authorization"] = f"Bearer {token}"
    if user_context is not None:
        headers[_USER_ID] = user_context[_USER_ID]
        headers[_USER_STATUS] = user_context[_USER_STATUS]
        if user_context.get(_AUTH_TIME):
            headers[_AUTH_TIME] = user_context[_AUTH_TIME]
    return headers


def _response_headers(response: httpx.Response) -> dict[str, str]:
    """Return safe response headers without forwarding hop-by-hop values."""
    return {
        key: value
        for key, value in response.headers.items()
        if key.lower() not in _HOP_BY_HOP
    }


@app.get("/health")
async def health() -> dict[str, str]:
    """Return proxy health without calling a backend."""
    return {"status": "ok", "service": "pf-svc-gateway-proxy"}


@app.api_route(
    "/{service}/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def forward(request: Request, service: str, path: str) -> Response:
    """Forward one prefixed request to its selected PF backend."""
    request_id, reason = _request_id(request.headers.get(_REQUEST_ID))
    if reason is not None or request_id is None:
        generated = str(uuid4())
        logger.warning("request_id_rejected", request_id=generated, reason_code=reason)
        return JSONResponse(
            status_code=400,
            content={"detail": "Invalid X-Request-ID.", "code": reason},
            headers={_REQUEST_ID: generated},
        )

    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(request_id=request_id)
    backends = _backend_urls()
    backend = backends.get(service)
    if backend is None:
        return JSONResponse(
            status_code=404,
            content={"detail": "Unknown backend service."},
            headers={_REQUEST_ID: request_id},
        )

    if service == "user" and f"/{path}".startswith(_USER_INTERNAL_PREFIX):
        return JSONResponse(
            status_code=404,
            content={"detail": "Unknown backend route."},
            headers={_REQUEST_ID: request_id},
        )

    target = f"{backend}/{path}" if path else backend
    user_context, context_error = await _user_context(
        request, request_id, backends.get("user", "")
    )
    if context_error is not None:
        return context_error
    token = await _backend_token(backend)
    headers = _forward_headers(request, request_id, token, user_context)
    body = await request.body()
    params = list(request.query_params.multi_items())
    logger.info("proxy_request_started", service=service, path=f"/{path}")
    try:
        async with httpx.AsyncClient(timeout=300.0, follow_redirects=False) as client:
            backend_response = await client.request(
                request.method,
                target,
                params=params,
                content=body,
                headers=headers,
            )
    except httpx.RequestError as exc:
        logger.exception(
            "proxy_backend_error",
            service=service,
            request_id=request_id,
            error_type=type(exc).__name__,
        )
        return JSONResponse(
            status_code=502,
            content={"detail": "Backend unavailable."},
            headers={_REQUEST_ID: request_id},
        )
    finally:
        structlog.contextvars.clear_contextvars()

    response_headers = {
        key: value
        for key, value in _response_headers(backend_response).items()
        if key.lower() != _REQUEST_ID.lower()
    }
    response_headers[_REQUEST_ID] = backend_response.headers.get(
        _REQUEST_ID, request_id
    )
    logger.info(
        "proxy_request_completed",
        service=service,
        request_id=request_id,
        status_code=backend_response.status_code,
    )
    return Response(
        content=backend_response.content,
        status_code=backend_response.status_code,
        headers=response_headers,
        media_type=backend_response.headers.get("content-type"),
    )
