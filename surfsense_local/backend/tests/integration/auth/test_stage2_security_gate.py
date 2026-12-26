import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import Engine

from api.config import get_settings
from api.dependencies import transact_fresh
from api.main import create_app
from modules.auth.config import SESSION_COOKIE_NAME, get_auth_settings
from modules.auth.internal_auth import INTERNAL_AUTH_HEADER, derive_internal_api_key
from modules.auth.models import User, UserRole
from modules.auth.passwords import hash_password_sync
from modules.chat.models import AgentEngineKind, ChatThread
from modules.llm.model_type import ModelType
from modules.llm.models import ProviderConnection, SelectedModel
from modules.llm.subscriptions.chatgpt.account import CHATGPT
from shared.db import create_session_factory
from shared.secrets import encrypt

pytestmark = pytest.mark.integration

ORIGIN = {"Origin": "http://test"}


def _make_client(
    engine: Engine, *, client_addr: tuple[str, int] = ("127.0.0.1", 50000)
) -> AsyncClient:
    app = create_app()
    app.state.session_factory = create_session_factory(engine)
    return AsyncClient(
        transport=ASGITransport(app=app, client=client_addr),
        base_url="http://test",
    )


async def test_stage2_http_auth_flow_origin_csrf_rate_limit_and_breakglass_gate(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full HTTP seam: setup, login, 429 rate limit without XFF bypass, Origin 403, break-glass 403/503, and secret masking."""
    monkeypatch.setattr(get_settings(), "runtime", "docker")
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")
    monkeypatch.setenv("SURFSENSE_LOCAL_SECRET", "stage2-integration-secret")

    sessions = create_session_factory(engine)

    # Seed a stored remote connection with encrypted API key and OAuth tokens to verify masking (#2).
    def seed_connections(s: object) -> int:
        from sqlalchemy.orm import Session

        assert isinstance(s, Session)
        api_conn = ProviderConnection(
            label="Corp OpenAI",
            provider="openai_compatible",
            base_url="https://api.openai.com/v1",
            catalog_provider="openai",
            api_key_ciphertext=encrypt("sk-super-secret-api-key-9999"),
        )
        oauth_conn = ProviderConnection(
            label="My ChatGPT",
            provider="openai_compatible",
            base_url="https://api.openai.com/v1",
            catalog_provider="openai",
            auth_kind=CHATGPT,
            api_key_ciphertext=encrypt(
                '{"access_token":"at-secret-111","refresh_token":"rt-secret-222","email":"u@example.com"}'
            ),
        )
        s.add_all([api_conn, oauth_conn])
        s.flush()
        return api_conn.id

    conn_id = await transact_fresh(sessions, seed_connections)

    async with _make_client(engine) as client:
        # 1. GET & HEAD /health and GET /auth/state are public.
        assert (await client.get("/health")).status_code == 200
        assert (await client.head("/health")).status_code == 200
        state_res = await client.get("/auth/state")
        assert state_res.status_code == 200
        assert state_res.json()["initialized"] is False

        # 2. Unauthenticated business APIs return 401.
        for path in ("/workspaces", "/llm/providers", "/artifacts/1"):
            assert (await client.get(path)).status_code == 401

        # 3. Missing, null, or cross-site Origin on state-changing routes returns 403.
        assert (
            await client.post(
                "/auth/setup",
                json={"username": "admin", "password": "admin-password-1"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/auth/setup",
                headers={"Origin": "null"},
                json={"username": "admin", "password": "admin-password-1"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/auth/setup",
                headers={"Origin": "https://evil.example"},
                json={"username": "admin", "password": "admin-password-1"},
            )
        ).status_code == 403

        # 4. Valid same-origin POST /auth/setup creates break-glass admin & sets HttpOnly SameSite=lax cookie.
        setup_res = await client.post(
            "/auth/setup",
            headers=ORIGIN,
            json={
                "username": "admin",
                "password": "admin-password-1",
                "display_name": "Root Admin",
            },
        )
        assert setup_res.status_code == 201
        set_cookie_hdr = setup_res.headers.get("set-cookie", "")
        assert SESSION_COOKIE_NAME in set_cookie_hdr
        assert "HttpOnly" in set_cookie_hdr
        assert "SameSite=lax" in set_cookie_hdr

        me_res = await client.get("/auth/me")
        assert me_res.status_code == 200
        assert me_res.json()["is_breakglass_admin"] is True

        # 5. Break-glass admin can read allowlisted endpoints, and GET /llm/connections* masks all secrets (#2).
        ws_list = await client.get("/workspaces")
        assert ws_list.status_code == 200
        ws_id = ws_list.json()[0]["id"]

        for conn_path in (
            "/llm/connections",
            "/llm/connections/claude",
            "/llm/connections/chatgpt",
            "/llm/connections/elevenlabs",
        ):
            conn_res = await client.get(conn_path)
            assert conn_res.status_code == 200
            raw_text = conn_res.text
            assert "sk-super-secret-api-key-9999" not in raw_text
            assert "at-secret-111" not in raw_text
            assert "rt-secret-222" not in raw_text
            assert "Bearer " not in raw_text

        # 6. High-risk / SSRF / destructive / remote-provider endpoints return 503 even for break-glass admin.
        for method, blocked_path, body in (
            ("POST", f"/workspaces/{ws_id}/studio/jobs", {"format": "report"}),
            ("POST", "/migration/import", None),
            ("POST", "/plugins/custom", {"name": "x", "url": "https://example.com"}),
            ("GET", "/plugins/registry", None),
            ("GET", f"/llm/connections/{conn_id}/models", None),
            ("GET", "/llm/connections/claude/status", None),
            ("GET", "/llm/selection/audio_gen/voices", None),
            ("PUT", "/egress", {"destinations": ["huggingface"], "enabled": True}),
            ("DELETE", f"/workspaces/{ws_id}", None),
            ("DELETE", "/artifacts/1", None),
            ("DELETE", f"/workspaces/{ws_id}/folders/1", None),
            ("DELETE", f"/workspaces/{ws_id}/documents/1", None),
            (
                "PUT",
                "/llm/selection/text_gen",
                {
                    "provider": "openai_compatible",
                    "name": "gpt-4o",
                    "connection_id": conn_id,
                },
            ),
        ):
            res = await client.request(
                method,
                blocked_path,
                headers=ORIGIN if method != "GET" else None,
                json=body,
            )
            assert res.status_code == 503, (
                f"{method} {blocked_path} -> {res.status_code}"
            )

        # 7. Chat mode & resolved provider guards (#1):
        # (a) Explicit mode="agentic" on thread creation returns 503.
        assert (
            await client.post(
                f"/workspaces/{ws_id}/chat/threads",
                headers=ORIGIN,
                json={"title": "Agentic attempt", "mode": "agentic"},
            )
        ).status_code == 503

        # (b) Basic thread creation works; sending a message when SelectedModel resolves to remote provider returns 503!
        basic_thread_res = await client.post(
            f"/workspaces/{ws_id}/chat/threads",
            headers=ORIGIN,
            json={"title": "Basic chat", "mode": "basic"},
        )
        assert basic_thread_res.status_code == 201
        basic_tid = basic_thread_res.json()["id"]

        def select_remote_and_seed_agent_thread(s: object) -> int:
            from sqlalchemy.orm import Session

            assert isinstance(s, Session)
            s.add(
                SelectedModel(
                    model_type=ModelType.TEXT_GEN,
                    provider="openai_compatible",
                    name="gpt-4o",
                    connection_id=conn_id,
                )
            )
            agent_thread = ChatThread(
                workspace_id=ws_id,
                title="Legacy Agent",
                agent_engine=AgentEngineKind.OPENCODE,
            )
            s.add(agent_thread)
            s.flush()
            return agent_thread.id

        agent_tid = await transact_fresh(sessions, select_remote_and_seed_agent_thread)

        assert (
            await client.post(
                f"/chat/threads/{basic_tid}/messages",
                headers=ORIGIN,
                json={"text": "Hello"},
            )
        ).status_code == 503
        assert (
            await client.get(f"/chat/threads/{agent_tid}/messages")
        ).status_code == 503
        assert (
            await client.post(
                f"/chat/threads/{agent_tid}/messages",
                headers=ORIGIN,
                json={"text": "Hello"},
            )
        ).status_code == 503
        assert (
            await client.delete(f"/chat/threads/{agent_tid}", headers=ORIGIN)
        ).status_code == 503

        # 8. Password change rotates current cookie atomically; old cookie becomes 401.
        old_cookie = client.cookies.get(SESSION_COOKIE_NAME)
        pw_res = await client.post(
            "/auth/password",
            headers=ORIGIN,
            json={
                "current_password": "admin-password-1",
                "new_password": "admin-password-2",
            },
        )
        assert pw_res.status_code == 204
        new_cookie = client.cookies.get(SESSION_COOKIE_NAME)
        assert new_cookie and new_cookie != old_cookie
        assert (await client.get("/auth/me")).status_code == 200

        # Logout clears cookie; expired/revoked cookie logout still returns 204 + Max-Age=0.
        logout_res = await client.post("/auth/logout", headers=ORIGIN)
        assert logout_res.status_code == 204
        assert "Max-Age=0" in logout_res.headers.get("set-cookie", "")

    # 9. Non-breakglass admin & member receive 403 on business APIs, while /auth/me works!
    non_bg_hash = hash_password_sync("other-admin-pass")
    await transact_fresh(
        sessions,
        lambda s: s.add(
            User(
                username="second.admin",
                password_hash=non_bg_hash,
                role=UserRole.ADMIN,
                is_active=True,
                is_breakglass_admin=False,
            )
        ),
    )
    async with _make_client(engine) as second_client:
        login_res = await second_client.post(
            "/auth/login",
            headers=ORIGIN,
            json={"username": "second.admin", "password": "other-admin-pass"},
        )
        assert login_res.status_code == 200
        assert (await second_client.get("/auth/me")).status_code == 200
        assert (await second_client.get("/workspaces")).status_code == 403

    # 10. Non-loopback client forging X-Forwarded-For cannot bypass 5/min login rate limit!
    async with _make_client(engine, client_addr=("198.51.100.88", 51000)) as ext_client:
        for i in range(5):
            r = await ext_client.post(
                "/auth/login",
                headers={**ORIGIN, "X-Forwarded-For": f"10.0.0.{i}"},
                json={"username": "admin", "password": "wrong-password"},
            )
            assert r.status_code == 401
        r6 = await ext_client.post(
            "/auth/login",
            headers={**ORIGIN, "X-Forwarded-For": "10.0.0.99"},
            json={"username": "admin", "password": "wrong-password"},
        )
        assert r6.status_code == 429
        assert int(r6.headers["retry-after"]) >= 1

    # 11. Internal endpoints enforce Loopback + HKDF X-SurfSense-Internal-Key.
    valid_key = derive_internal_api_key("stage2-integration-secret")
    async with _make_client(
        engine, client_addr=("198.51.100.88", 51001)
    ) as ext_internal:
        assert (
            await ext_internal.post(
                "/internal/events",
                headers={INTERNAL_AUTH_HEADER: valid_key},
                json={
                    "workspace_id": 1,
                    "kind": "documents",
                    "ids": [1],
                    "status": "ready",
                },
            )
        ).status_code == 403

    async with _make_client(engine, client_addr=("127.0.0.1", 51002)) as loop_internal:
        # Missing key or raw SURFSENSE_LOCAL_SECRET is rejected (401).
        assert (
            await loop_internal.post(
                "/internal/events",
                json={
                    "workspace_id": 1,
                    "kind": "documents",
                    "ids": [1],
                    "status": "ready",
                },
            )
        ).status_code == 401
        assert (
            await loop_internal.post(
                "/internal/events",
                headers={INTERNAL_AUTH_HEADER: "stage2-integration-secret"},
                json={
                    "workspace_id": 1,
                    "kind": "documents",
                    "ids": [1],
                    "status": "ready",
                },
            )
        ).status_code == 401
        # Valid HKDF key succeeds across internal endpoints + dual /llm/transcription/status + /llm/image/local/runtime!
        assert (
            await loop_internal.post(
                "/internal/events",
                headers={INTERNAL_AUTH_HEADER: valid_key},
                json={
                    "workspace_id": 1,
                    "kind": "documents",
                    "ids": [1],
                    "status": "ready",
                },
            )
        ).status_code == 202
        assert (
            await loop_internal.get(
                "/llm/image/local/runtime",
                headers={INTERNAL_AUTH_HEADER: valid_key},
            )
        ).status_code == 200
        assert (
            await loop_internal.get(
                "/llm/transcription/status",
                headers={INTERNAL_AUTH_HEADER: valid_key},
            )
        ).status_code == 200
