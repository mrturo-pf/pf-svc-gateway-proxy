"""Scale-to-zero routing facade for the PF backend services."""

from __future__ import annotations

import asyncio
import base64
import json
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

from pf_svc_gateway_proxy import workload_policy

_REQUEST_ID = "X-Request-ID"
_API_KEY = "X-API-Key"
_FORWARDED_AUTH = "X-Forwarded-Authorization"
_USER_ID = "X-PF-User-ID"
_USER_STATUS = "X-PF-User-Status"
_AUTH_TIME = "X-PF-Auth-Time"
_PROXY_TOKEN = "X-PF-Proxy-Token"
_PRINCIPAL_TYPE = "X-PF-Principal-Type"
_PRINCIPAL = "X-PF-Principal"
_SCOPE = "X-PF-Scope"
_MAX_REQUEST_ID_LENGTH = 64
_GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})
_MAX_AUDIENCE_LENGTH = 256
# Routing-only caps applied before any decoding. A real Google ID token is about
# 1 KB to 2 KB (RS256 signature 342 chars, payload under 1 KB), so 4096 per
# segment and 8192 overall leave generous headroom; larger tokens go to the user path.
_MAX_TOKEN_LENGTH = 8192
_MAX_SEGMENT_LENGTH = 4096
_KNOWN_SCOPES = frozenset(
    {"reference.sync", "reference.export", "reference.write", "billing.report"}
)
ROUTABLE_SERVICES = frozenset({"reference", "income", "user", "billing"})
WORKLOAD_SERVICES = frozenset({"reference", "billing"})
# Per-service user access (G3): anything other than exactly "allowed" denies.
USER_ACCESS = {
    "reference": "allowed",
    "income": "allowed",
    "user": "allowed",
    "billing": "denied",
}
_ROUTE_METHODS = frozenset({"GET", "POST"})
_QUERY_RULES = frozenset({"empty", "any"})
_BODY_RULES = frozenset({"empty", "empty_or_empty_object", "any"})
_JOB_ID = re.compile(r"[1-9][0-9]{0,18}")
_EMAIL = re.compile(r"[^@\s,]+@[^@\s,]+")
_SUBJECT = re.compile(r"[0-9]{1,32}")
_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_USER_MANAGED_SA = re.compile(
    r"[a-z][a-z0-9-]{4,28}[a-z0-9]@(?P<project>[a-z0-9][a-z0-9.-]*[a-z0-9])"
    r"\.iam\.gserviceaccount\.com"
)
_DENIED_DETAIL = "Operation not permitted."
_UUID4 = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_FORWARD_HEADERS = {_REQUEST_ID.lower(), "accept", "content-type"}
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
        "billing": os.environ.get("BILLING_URL", "").rstrip("/"),
    }
    optional = {"user", "billing"}
    missing = [n for n, value in values.items() if not value and n not in optional]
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
                    _PROXY_TOKEN: f"Bearer {service_token}",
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


def _workload_candidate(request: Request) -> str | None:
    """Return the token to verify as a workload, or None for the user path.

    Only a Bearer three-segment JWT carried in ``X-Forwarded-Authorization``
    whose unverified issuer is a Google form is classified as a workload. The
    unverified issuer routes the token; it is always fully verified afterwards.
    """
    forwarded = request.headers.get(_FORWARDED_AUTH)
    if not forwarded:
        return None
    scheme, _, raw_token = forwarded.partition(" ")
    if scheme.lower() != "bearer" or not raw_token:
        return None
    if len(raw_token) > _MAX_TOKEN_LENGTH:
        return None
    parts = raw_token.split(".")
    if len(parts) != 3 or any(len(part) > _MAX_SEGMENT_LENGTH for part in parts):
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        issuer = claims.get("iss") if isinstance(claims, dict) else None
    except Exception:  # noqa: BLE001 - the classifier must be total; user path decides
        return None
    if isinstance(issuer, str) and issuer in _GOOGLE_ISSUERS:
        return raw_token
    return None


def _workload_audience(backends: dict[str, str]) -> str | None:
    """Return the configured workload audience when it satisfies the rules."""
    try:
        value = os.environ.get("WORKLOAD_AUDIENCE", "")
        if not value or len(value) > _MAX_AUDIENCE_LENGTH:
            return None
        if re.search(r"[\s,]", value):
            return None
        forbidden = {url for url in backends.values() if url}
        identity_audience = os.environ.get("IDENTITY_PLATFORM_AUDIENCE", "")
        if identity_audience:
            forbidden.add(identity_audience)
        if value.rstrip("/") in forbidden or value in forbidden:
            return None
        if _URL_SCHEME.match(value) is None:
            return None
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or host == "run.app" or host.endswith(".run.app"):
            return None
        _ = parsed.port  # raises ValueError on a malformed port
    except Exception:  # noqa: BLE001 - any parsing failure is an invalid audience
        return None
    return value


def _is_denied_identity(email: str) -> bool:
    """Return True unless the email is a user-managed service account."""
    match = _USER_MANAGED_SA.fullmatch(email.lower())
    if match is None:
        return True
    local = email.lower().partition("@")[0]
    project = match.group("project")
    return (
        project.startswith("gcp-sa-")
        or project.endswith(("-robot", "-robot-prod"))
        or re.fullmatch(r"service-[0-9]+", local) is not None
    )


def _validate_route(route: object) -> dict[str, object] | None:
    """Return a compiled route, or None when the route definition is invalid."""
    if not isinstance(route, dict):
        return None
    path = route.get("path")
    if (
        route.get("service") not in WORKLOAD_SERVICES
        or route.get("method") not in _ROUTE_METHODS
        or not isinstance(path, str)
        or not path.startswith("/")
        or route.get("query") not in _QUERY_RULES
        or route.get("body") not in _BODY_RULES
    ):
        return None
    segments = path[1:].split("/")
    for segment in segments:
        if not segment or ("{" in segment and segment != "{job_id}"):
            return None
    return {
        "service": route["service"],
        "method": route["method"],
        "segments": segments,
        "query": route["query"],
        "body": route["body"],
    }


def _load_workload_policy() -> tuple[dict[str, object] | None, str]:
    """Validate the policy and environment now; return (resolved, reason_code)."""
    policy = workload_policy.WORKLOAD_POLICY
    enabled = workload_policy.ENABLED_SCOPES
    if not isinstance(policy, dict) or type(policy.get("version")) is not int:
        return None, "policy_version_invalid"
    if policy["version"] != 2:
        return None, "policy_version_invalid"
    catalog = policy.get("scopes")
    principals = policy.get("principals")
    if not isinstance(catalog, dict) or not isinstance(principals, dict):
        return None, "policy_malformed"
    scopes: dict[str, list[dict[str, object]]] = {}
    for name, routes in catalog.items():
        if name not in _KNOWN_SCOPES or not isinstance(routes, list):
            return None, "policy_scope_invalid"
        compiled = [_validate_route(route) for route in routes]
        if any(
            route is None or route["service"] != name.partition(".")[0]
            for route in compiled
        ):
            return None, "policy_route_invalid"
        scopes[name] = [route for route in compiled if route is not None]
    denylist = {
        os.environ.get(name, "").strip().lower()
        for name in ("PROXY_RUNTIME_SERVICE_ACCOUNT", "GATEWAY_BACKEND_SERVICE_ACCOUNT")
    }
    if "" in denylist:
        return None, "denylist_missing"
    resolved: dict[str, dict[str, object]] = {}
    emails: set[str] = set()
    subjects: set[str] = set()
    for role, definition in principals.items():
        if not isinstance(role, str) or not isinstance(definition, dict):
            return None, "principal_malformed"
        email = os.environ.get(str(definition.get("email_env")), "")
        subject = os.environ.get(str(definition.get("subject_env")), "")
        if not _EMAIL.fullmatch(email) or not _SUBJECT.fullmatch(subject):
            return None, "principal_identity_invalid"
        if email.lower() in denylist or _is_denied_identity(email):
            return None, "principal_identity_denied"
        if email.lower() in emails or subject in subjects:
            return None, "principal_identity_duplicate"
        emails.add(email.lower())
        subjects.add(subject)
        granted = definition.get("scopes")
        if not isinstance(granted, list) or not all(
            isinstance(item, str) and item in scopes and item in enabled
            for item in granted
        ):
            return None, "principal_scope_invalid"
        resolved[role] = {"email": email, "subject": subject, "scopes": granted}
    return {"scopes": scopes, "principals": resolved, "denylist": denylist}, "ok"


def _segments_match(template: list[str], path: str) -> bool:
    """Match a policy path template against the exact forwarded path string."""
    if not path.startswith("/"):
        return False
    actual = path[1:].split("/")
    if len(actual) != len(template):
        return False
    for expected, value in zip(template, actual, strict=True):
        if expected == "{job_id}":
            if not _JOB_ID.fullmatch(value):
                return False
        elif expected != value:
            return False
    return True


def _constraints_hold(route: dict[str, object], query: bytes, body: bytes) -> bool:
    """Check the query and body constraints on the bytes the proxy forwards."""
    if route["query"] == "empty" and query:
        return False
    if route["body"] == "empty":
        return not body
    if route["body"] == "empty_or_empty_object":
        return body in (b"", b"{}")
    return True


def _log_decision(request_id: str, **fields: object) -> None:
    """Emit the one workload decision event with documented fields only."""
    level = "info" if fields.get("outcome") == "allowed" else "warning"
    getattr(logger, level)(
        "workload_auth_decision",
        request_id=request_id,
        principal_type="workload",
        **fields,
    )


def _workload_error(status: int, detail: str, request_id: str) -> JSONResponse:
    """Build a workload authentication error response."""
    return JSONResponse(
        status_code=status,
        content={"detail": detail},
        headers={_REQUEST_ID: request_id},
    )


async def _workload_context(
    request: Request,
    request_id: str,
    service: str,
    path: str,
    token: str,
    backends: dict[str, str],
) -> tuple[dict[str, str] | None, Response | None]:
    """Authenticate and authorize one workload request (deny by default)."""
    method = request.method
    target_path = f"/{path}"
    base = {
        "service": service,
        "method": method,
        "path": target_path[:256],
    }
    invalid = _workload_error(401, "Invalid workload authentication.", request_id)
    denied = _workload_error(403, _DENIED_DETAIL, request_id)
    audience = _workload_audience(backends)
    if audience is None:
        _log_decision(
            request_id,
            principal="unknown",
            outcome="config_invalid",
            reason_code="audience_invalid",
            **base,
        )
        return None, invalid
    try:
        claims = await asyncio.to_thread(
            id_token.verify_oauth2_token,
            token,
            GoogleAuthRequest(),
            audience=audience,
        )
    except google_auth_exceptions.TransportError:
        _log_decision(
            request_id,
            principal="unknown",
            outcome="auth_unavailable",
            reason_code="certificate_fetch_failed",
            **base,
        )
        return None, _workload_error(
            502, "Workload authentication unavailable.", request_id
        )
    except Exception:  # noqa: BLE001 - fail closed on any verifier failure
        _log_decision(
            request_id,
            principal="unknown",
            outcome="invalid_token",
            reason_code="verification_failed",
            **base,
        )
        return None, invalid
    email = claims.get("email") if isinstance(claims, dict) else None
    subject = claims.get("sub") if isinstance(claims, dict) else None
    if (
        not isinstance(claims, dict)
        or claims.get("email_verified") is not True
        or not isinstance(email, str)
        or not email
        or not isinstance(subject, str)
        or not subject
    ):
        _log_decision(
            request_id,
            principal="unknown",
            outcome="invalid_token",
            reason_code="claims_invalid",
            **base,
        )
        return None, invalid

    try:
        resolved, config_reason = _load_workload_policy()
    except Exception:  # noqa: BLE001 - a broken policy must only deny workloads
        resolved, config_reason = None, "policy_load_error"
    if resolved is None:
        _log_decision(
            request_id,
            principal="unknown",
            outcome="config_invalid",
            reason_code=config_reason,
            **base,
        )
        return None, denied

    role = None
    for name, identity in resolved["principals"].items():  # type: ignore[attr-defined]
        if identity["email"] == email and identity["subject"] == subject:
            role = name
            break
    if role is None or email.lower() in resolved["denylist"]:  # type: ignore[operator]
        _log_decision(
            request_id,
            principal="unknown",
            outcome="denied",
            reason_code="unknown_principal",
            email_is_service_account=email.lower().endswith(".gserviceaccount.com"),
            **base,
        )
        return None, denied

    granted = resolved["principals"][role]["scopes"]  # type: ignore[index]
    reason = "scope_not_granted"
    if granted:
        reason = "route_not_permitted"
        if service not in WORKLOAD_SERVICES:
            reason = "service_not_permitted"
        elif request.scope.get("raw_path") != f"/{service}/{path}".encode():
            reason = "path_not_canonical"
    if reason == "route_not_permitted":
        query = request.scope.get("query_string", b"")
        body = await request.body()
        for scope_name in granted:
            for route in resolved["scopes"][scope_name]:  # type: ignore[index]
                if (
                    route["service"] != service
                    or route["method"] != method
                    or not _segments_match(route["segments"], target_path)
                ):
                    continue
                if not _constraints_hold(route, query, body):
                    reason = "constraint_violated"
                    continue
                _log_decision(
                    request_id,
                    principal=role,
                    scope=scope_name,
                    outcome="allowed",
                    reason_code="granted",
                    **base,
                )
                return {
                    _PRINCIPAL_TYPE: "workload",
                    _PRINCIPAL: role,
                    _SCOPE: scope_name,
                }, None
    _log_decision(
        request_id,
        principal=role,
        outcome="denied",
        reason_code=reason,
        **base,
    )
    return None, denied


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
    principal_context: dict[str, str] | None = None,
    proxy_token: bool = False,
) -> dict[str, str]:
    """Select safe inbound headers and add trusted backend identity context."""
    headers = {}
    for key, value in request.headers.items():
        normalized = key.lower()
        if normalized in _FORWARD_HEADERS and normalized != _REQUEST_ID.lower():
            headers[key] = value
    headers[_REQUEST_ID] = request_id
    headers["Authorization"] = f"Bearer {token}"
    if proxy_token:  # only the user backend verifies the proxy identity
        headers[_PROXY_TOKEN] = f"Bearer {token}"
    if user_context is not None:
        headers[_USER_ID] = user_context[_USER_ID]
        headers[_USER_STATUS] = user_context[_USER_STATUS]
        if user_context.get(_AUTH_TIME):
            headers[_AUTH_TIME] = user_context[_AUTH_TIME]
    if principal_context is not None:
        headers[_PRINCIPAL_TYPE] = principal_context[_PRINCIPAL_TYPE]
        headers[_PRINCIPAL] = principal_context[_PRINCIPAL]
        headers[_SCOPE] = principal_context[_SCOPE]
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
    if backend is None or (service == "billing" and not backend):
        return JSONResponse(
            status_code=404,
            content={"detail": "Unknown backend service."},
            headers={_REQUEST_ID: request_id},
        )

    segments = path.split("/")
    if service == "user" and (
        segments[0] == "internal"
        or any(part in ("", ".", "..") for part in segments[:-1])
        or segments[-1] in (".", "..")
        or any(c in "%\\?#\x7f" or c < " " for c in path)
    ):
        return JSONResponse(
            status_code=404,
            content={"detail": "Unknown backend route."},
            headers={_REQUEST_ID: request_id},
        )

    target = f"{backend}/{path}" if path else backend
    user_context = None
    principal_context = None
    principal_type = "user"
    workload_token = _workload_candidate(request)
    if workload_token is not None:
        principal_type = "workload"
        principal_context, context_error = await _workload_context(
            request, request_id, service, path, workload_token, backends
        )
    else:
        access = USER_ACCESS.get(service) if isinstance(USER_ACCESS, dict) else None
        if not (isinstance(access, str) and access == "allowed"):
            logger.warning(
                "user_path_denied",
                service=service,
                method=request.method,
                reason_code=(
                    "workload_only" if access == "denied" else "user_access_invalid"
                ),
            )
            return _workload_error(403, _DENIED_DETAIL, request_id)
        user_context, context_error = await _user_context(
            request, request_id, backends.get("user", "")
        )
    if context_error is not None:
        return context_error
    token = await _backend_token(backend)
    headers = _forward_headers(
        request,
        request_id,
        token,
        user_context,
        principal_context,
        proxy_token=service == "user",
    )
    body = await request.body()
    params = list(request.query_params.multi_items())
    logger.info(
        "proxy_request_started",
        service=service,
        path=f"/{path}",
        principal_type=principal_type,
    )
    started = time.monotonic()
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
            principal_type=principal_type,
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
        principal_type=principal_type,
        status_code=backend_response.status_code,
        latency_ms=int((time.monotonic() - started) * 1000),
    )
    return Response(
        content=backend_response.content,
        status_code=backend_response.status_code,
        headers=response_headers,
        media_type=backend_response.headers.get("content-type"),
    )
