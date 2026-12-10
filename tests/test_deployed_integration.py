"""Opt-in deployed integration checks for user authentication boundaries."""

from __future__ import annotations

import os

import httpx
import pytest

_GATEWAY_URL = os.getenv("PF_GATEWAY_INTEGRATION_URL", "").rstrip("/")
_FIRST_LOGIN_TOKEN = os.getenv("PF_GATEWAY_FIRST_LOGIN_TOKEN", "")
_DISABLED_TOKEN = os.getenv("PF_GATEWAY_DISABLED_TOKEN", "")

_INTEGRATION_READY = bool(
    _GATEWAY_URL and _FIRST_LOGIN_TOKEN and _DISABLED_TOKEN
)


@pytest.mark.asyncio
@pytest.mark.skipif(
    not _INTEGRATION_READY,
    reason=(
        "Set PF_GATEWAY_INTEGRATION_URL, PF_GATEWAY_FIRST_LOGIN_TOKEN, and "
        "PF_GATEWAY_DISABLED_TOKEN for approved deployed identities."
    ),
)
async def test_approved_first_login_identity_reaches_user_workspaces() -> None:
    """An approved first-login identity is provisioned through the deployed proxy."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.get(
            f"{_GATEWAY_URL}/user/workspaces",
            headers={"Authorization": f"Bearer {_FIRST_LOGIN_TOKEN}"},
        )

    assert response.status_code == 200
    assert isinstance(response.json(), dict)


@pytest.mark.asyncio
@pytest.mark.skipif(
    not _INTEGRATION_READY,
    reason=(
        "Set PF_GATEWAY_INTEGRATION_URL, PF_GATEWAY_FIRST_LOGIN_TOKEN, and "
        "PF_GATEWAY_DISABLED_TOKEN for approved deployed identities."
    ),
)
async def test_disabled_identity_is_rejected_by_deployed_proxy() -> None:
    """A disabled identity is rejected before user business forwarding."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.get(
            f"{_GATEWAY_URL}/user/workspaces",
            headers={"Authorization": f"Bearer {_DISABLED_TOKEN}"},
        )

    assert response.status_code in {401, 403}
