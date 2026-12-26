"""Stage 2 default-deny security guard when multiuser_enabled() is active."""

import pytest
from httpx import AsyncClient

from api.config import get_settings
from modules.auth.config import get_auth_settings

pytestmark = [pytest.mark.integration, pytest.mark.image]


async def test_multiuser_mode_enforces_default_deny_except_public_health_and_auth_state(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In container multi-user mode, /health and /auth/state respond 200 while unauthenticated APIs fail closed."""
    monkeypatch.setattr(get_settings(), "runtime", "docker")
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")

    health = await client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert (await client.head("/health")).status_code == 200
    assert (await client.get("/auth/state")).status_code == 200

    assert (await client.get("/workspaces")).status_code == 401
    assert (await client.get("/egress")).status_code == 401
    assert (
        await client.post("/workspaces", headers={"Origin": "http://test"})
    ).status_code == 401
    assert (await client.post("/workspaces")).status_code == 403
    assert (await client.post("/internal/events")).status_code == 401


async def test_single_user_and_desktop_modes_remain_unblocked(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Desktop mode and single-password container mode serve API routes normally."""
    monkeypatch.setattr(get_settings(), "runtime", None)
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")
    desktop_res = await client.get("/workspaces")
    assert desktop_res.status_code == 200

    monkeypatch.setattr(get_settings(), "runtime", "docker")
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "off")
    single_container_res = await client.get("/workspaces")
    assert single_container_res.status_code == 200
