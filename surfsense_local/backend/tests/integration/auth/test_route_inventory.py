import re

import pytest
from fastapi import routing
from sqlalchemy import Engine
from starlette.routing import BaseRoute

from api.config import get_settings
from api.main import create_app
from modules.auth.access_policy import (
    AccessCategory,
    classify_request,
    is_ambiguous_path,
    matching_explicit_rules,
)
from modules.auth.config import get_auth_settings
from shared.config import get_agent_settings
from shared.db import create_session_factory

pytestmark = pytest.mark.integration

_PARAM_RE = re.compile(r"\{([^}:]+)(?::([^}]+))?\}")


def _sample_path(template: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name == "model_type":
            return "text_gen"
        if name == "role":
            return "primary"
        if name == "provider":
            return "llamacpp"
        if "id" in name or name in ("index",):
            return "1"
        return "sample"

    return _PARAM_RE.sub(replace, template)


def _iter_routes(routes: list[BaseRoute]) -> list[tuple[set[str], str]]:
    collected: list[tuple[set[str], str]] = []
    for ctx in routing.iter_route_contexts(routes):
        methods = set(ctx.methods or set())
        path = ctx.path_format or ctx.path
        if path:
            collected.append((methods, path))
    return collected


def test_every_registered_and_auto_mounted_route_maps_to_unique_access_category(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every FastAPI route (including conditional /agent/*, usage stats, /docs, /openapi.json) matches without overlap."""
    monkeypatch.setattr(get_agent_settings(), "opencode_url", "http://127.0.0.1:4321")
    monkeypatch.setattr(get_agent_settings(), "opencode_password", "pw")
    monkeypatch.setattr(get_settings(), "runtime", None)
    app_with_all_routes = create_app()

    seen_routes = _iter_routes(list(app_with_all_routes.routes))
    paths_only = {path for _, path in seen_routes}
    assert "/openapi.json" in paths_only
    assert "/docs" in paths_only
    assert "/redoc" in paths_only
    assert "/auth/login" in paths_only
    assert "/agent/model/v1/chat/completions" in paths_only

    for methods, path_template in seen_routes:
        sample = _sample_path(path_template)
        assert is_ambiguous_path(sample.encode("ascii"), sample) is False, sample
        for method in methods | {"HEAD", "OPTIONS", "FOO"}:
            matches = matching_explicit_rules(method, sample)
            assert len(matches) <= 1, (
                f"Overlapping explicit rules for {method} {sample} ({path_template}): {matches}"
            )
            category = classify_request(method, sample)
            assert isinstance(category, AccessCategory)

    # FastAPI auto-mounted docs/schema routes must be disabled (503) in Stage 2 multiuser mode.
    for doc_path in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"):
        assert classify_request("GET", doc_path) == AccessCategory.STAGE2_DISABLED_503
        assert classify_request("HEAD", doc_path) == AccessCategory.STAGE2_DISABLED_503

    assert classify_request("GET", "/health") == AccessCategory.PUBLIC
    assert classify_request("HEAD", "/health") == AccessCategory.PUBLIC
    assert classify_request("OPTIONS", "/health") == AccessCategory.STAGE2_DISABLED_503
    assert classify_request("FOO", "/health") == AccessCategory.STAGE2_DISABLED_503


@pytest.mark.parametrize(
    "raw_target",
    [
        b"//health",
        b"/health/..",
        b"/./health",
        b"/%68ealth",
        b"/auth/../workspaces",
        b"/internal%2fevents",
        b"/internal%2Fevents",
        b"/internal%5cevents",
        b"/api//internal/events",
        b"/auth/%2e%2e/workspaces",
        b"/workspaces%00",
    ],
)
async def test_ambiguous_and_encoded_paths_fail_closed_in_guard(
    unlocked_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    raw_target: bytes,
) -> None:
    """Double slashes, dot segments, and percent-encoded slashes/ASCII fail closed before routing."""
    monkeypatch.setattr(get_settings(), "runtime", "docker")
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")

    assert is_ambiguous_path(raw_target, raw_target.decode("latin1")) is True

    app = create_app()
    app.state.session_factory = create_session_factory(unlocked_engine)
    captured_status: list[int] = []

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, object]) -> None:
        if message["type"] == "http.response.start":
            captured_status.append(int(message["status"]))  # type: ignore[arg-type]

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/health",
        "raw_path": raw_target,
        "query_string": b"",
        "headers": [(b"host", b"test")],
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    await app(scope, receive, send)
    assert captured_status == [400]
