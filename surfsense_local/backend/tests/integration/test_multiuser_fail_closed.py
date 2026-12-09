"""Phase 1 fail-closed guard when multiuser_enabled() is active before Phase 2 auth routes land."""

import pytest
from httpx import AsyncClient

from api.config import get_settings
from modules.auth.config import get_auth_settings

pytestmark = [pytest.mark.integration, pytest.mark.image]


async def test_multiuser_mode_fails_closed_with_503_except_health(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In container multi-user mode, only /health responds 200; every other route fails closed 503."""
    monkeypatch.setattr(get_settings(), "runtime", "docker")
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")

    health = await client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    for method, path in (
        ("GET", "/workspaces"),
        ("POST", "/workspaces"),
        ("GET", "/egress"),
        ("POST", "/internal/events"),
    ):
        response = await client.request(method, path)
        assert response.status_code == 503
        assert response.json()["detail"]["code"] == "multiuser_unavailable"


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
