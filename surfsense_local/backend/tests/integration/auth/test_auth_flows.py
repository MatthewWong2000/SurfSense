import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import Engine, func, select, text, update

from api.dependencies import transact_fresh
from modules.auth.config import SESSION_COOKIE_NAME
from modules.auth.models import (
    User,
    UserIdentity,
    UserRole,
    UserSession,
    WorkspaceMember,
    WorkspaceRole,
)
from modules.auth.passwords import hash_password_sync
from modules.auth.rate_limit import AuthRateLimiter
from modules.auth.scrypt_limiter import ScryptLimiter
from modules.auth.service import (
    AuthConflictError,
    AuthCredentialsError,
    AuthService,
)
from modules.auth.sessions import (
    authenticate_session,
    generate_session_token,
)
from modules.workspaces.models import Workspace
from shared.db import create_session_factory

pytestmark = pytest.mark.integration


def _make_service(
    engine: Engine,
    *,
    ttl_seconds: int = 28800,
    local_enabled: bool = True,
    providers_file: Path | None = None,
) -> AuthService:
    return AuthService(
        session_factory=create_session_factory(engine),
        scrypt_limiter=ScryptLimiter(
            max_concurrent=2, max_waiting=8, acquire_timeout=5.0
        ),
        rate_limiter=AuthRateLimiter(),
        session_ttl_seconds=ttl_seconds,
        local_enabled_override=local_enabled,
        providers_file=providers_file,
    )


async def test_concurrent_setup_creates_single_breakglass_admin_identity_and_claims_workspaces(
    unlocked_engine: Engine,
) -> None:
    """Two concurrent setup requests yield one 201 winner and one 409, creating local UserIdentity and claiming workspaces."""
    sessions = create_session_factory(unlocked_engine)
    await transact_fresh(
        sessions,
        lambda s: s.add_all([Workspace(name="Legacy A"), Workspace(name="Legacy B")]),
    )
    service = _make_service(unlocked_engine)

    results = await asyncio.gather(
        service.setup_first_admin(
            username="Admin.One",
            password="strong-password-1",
            email="Admin@Example.com",
            display_name="First Admin",
            client_ip="203.0.113.5" + ("x" * 80),
            user_agent="Mozilla/5.0 " + ("U" * 600),
        ),
        service.setup_first_admin(
            username="Admin.Two",
            password="strong-password-2",
            email="Second@Example.com",
            display_name="Second Admin",
            client_ip="203.0.113.6",
            user_agent="Browser-2",
        ),
        return_exceptions=True,
    )

    successes = [r for r in results if not isinstance(r, BaseException)]
    conflicts = [r for r in results if isinstance(r, AuthConflictError)]
    assert len(successes) == 1
    assert len(conflicts) == 1

    winner_user, raw_token = successes[0]
    assert winner_user.is_breakglass_admin is True
    assert winner_user.role == UserRole.ADMIN
    assert winner_user.has_local_password is True

    def verify_db(s: object) -> None:
        from sqlalchemy.orm import Session

        assert isinstance(s, Session)
        assert s.scalar(select(func.count()).select_from(User)) == 1
        identity = s.scalar(select(UserIdentity))
        assert identity is not None
        assert identity.provider == "local"
        assert identity.provider_subject == winner_user.id

        memberships = list(s.scalars(select(WorkspaceMember)).all())
        assert len(memberships) == 2
        assert all(
            m.user_id == winner_user.id and m.role == WorkspaceRole.OWNER
            for m in memberships
        )

        stored_session = s.scalar(select(UserSession))
        assert stored_session is not None
        assert stored_session.token_hash != raw_token
        assert stored_session.user_agent is not None
        assert len(stored_session.user_agent) <= 512
        assert stored_session.ip_address is not None
        assert len(stored_session.ip_address) <= 64

    await transact_fresh(sessions, verify_db)


async def test_login_uniform_errors_dummy_scrypt_and_breakglass_when_local_disabled(
    unlocked_engine: Engine, tmp_path: Path
) -> None:
    """Unknown or passwordless accounts run scrypt with uniform error; local_enabled=False permits only break-glass admin."""
    sessions = create_session_factory(unlocked_engine)
    service = _make_service(unlocked_engine)
    admin, _ = await service.setup_first_admin(
        username="breakglass",
        password="breakglass-password",
        email=None,
        display_name=None,
        client_ip="198.51.100.10",
        user_agent="TestAgent",
    )

    member_hash = hash_password_sync("member-password-123")

    def seed_extra_users(s: object) -> None:
        from sqlalchemy.orm import Session

        assert isinstance(s, Session)
        s.add(
            User(
                username="regular",
                password_hash=member_hash,
                role=UserRole.MEMBER,
                is_active=True,
                is_breakglass_admin=False,
            )
        )
        s.add(
            User(
                username="oidc.only",
                password_hash=None,
                role=UserRole.MEMBER,
                is_active=True,
                is_breakglass_admin=False,
            )
        )

    await transact_fresh(sessions, seed_extra_users)

    with patch(
        "modules.auth.service.verify_password_async",
        wraps=__import__(
            "modules.auth.passwords", fromlist=["verify_password_async"]
        ).verify_password_async,
    ) as spy_verify:
        with pytest.raises(AuthCredentialsError) as unknown_err:
            await service.login(
                username="nobody",
                password="any-password-123",
                client_ip="198.51.100.11",
                user_agent=None,
            )
        with pytest.raises(AuthCredentialsError) as oidc_err:
            await service.login(
                username="oidc.only",
                password="any-password-123",
                client_ip="198.51.100.12",
                user_agent=None,
            )
        with pytest.raises(AuthCredentialsError) as wrong_pw_err:
            await service.login(
                username="regular",
                password="wrong-password-123",
                client_ip="198.51.100.13",
                user_agent=None,
            )

    assert spy_verify.call_count == 3
    assert str(unknown_err.value) == str(oidc_err.value) == str(wrong_pw_err.value)

    # Disable local login via auth-providers.json: regular user is rejected, break-glass admin succeeds.
    providers_path = tmp_path / "auth-providers.json"
    providers_path.write_text(
        json.dumps({"local_enabled": False, "oidc_providers": []}), encoding="utf-8"
    )
    locked_service = _make_service(unlocked_engine, providers_file=providers_path)

    with pytest.raises(AuthCredentialsError):
        await locked_service.login(
            username="regular",
            password="member-password-123",
            client_ip="198.51.100.14",
            user_agent=None,
        )

    logged_in_admin, _ = await locked_service.login(
        username="breakglass",
        password="breakglass-password",
        client_ip="198.51.100.15",
        user_agent=None,
    )
    assert logged_in_admin.id == admin.id


async def test_login_and_password_change_race_conditions_and_session_rotation(
    unlocked_engine: Engine,
) -> None:
    """Concurrent password changes or deactivation during scrypt abort login/change, and password change rotates current token."""
    sessions = create_session_factory(unlocked_engine)
    service = _make_service(unlocked_engine)
    admin, token_device_a = await service.setup_first_admin(
        username="admin",
        password="initial-password-1",
        email=None,
        display_name=None,
        client_ip="192.0.2.1",
        user_agent="Device-A",
    )
    _, token_device_b = await service.login(
        username="admin",
        password="initial-password-1",
        client_ip="192.0.2.2",
        user_agent="Device-B",
    )

    # D4 Login race: password changes mid-flight after scrypt verifies old hash.
    async def mutate_hash_during_login() -> None:
        rotated_hash = hash_password_sync("concurrent-new-password")
        await transact_fresh(
            sessions,
            lambda s: s.execute(
                update(User)
                .where(User.id == admin.id)
                .values(password_hash=rotated_hash)
            ),
        )

    with pytest.raises(AuthCredentialsError):
        await service.login(
            username="admin",
            password="initial-password-1",
            client_ip="192.0.2.3",
            user_agent="Racing-Login",
            _before_commit_hook=mutate_hash_during_login,
        )

    # Restore known password so we can test password change rotation + race.
    known_hash = hash_password_sync("known-password-1")
    await transact_fresh(
        sessions,
        lambda s: s.execute(
            update(User).where(User.id == admin.id).values(password_hash=known_hash)
        ),
    )

    principal_a = await authenticate_session(sessions, token_device_a)
    assert principal_a is not None

    # D4 Password-change race: another request changes password_hash while scrypt is running -> 409 Conflict!
    async def mutate_hash_during_pw_change() -> None:
        sneaky_hash = hash_password_sync("sneaky-password-2")
        await transact_fresh(
            sessions,
            lambda s: s.execute(
                update(User)
                .where(User.id == admin.id)
                .values(password_hash=sneaky_hash)
            ),
        )

    with pytest.raises(AuthConflictError):
        await service.change_password(
            principal=principal_a,
            current_password="known-password-1",
            new_password="attempted-password-3",
            client_ip="192.0.2.1",
            user_agent="Device-A",
            _before_commit_hook=mutate_hash_during_pw_change,
        )

    # Normal password change revokes Device B AND old Device A token, issuing a rotated token for Device A.
    rotated_token_a = await service.change_password(
        principal=principal_a,
        current_password="sneaky-password-2",
        new_password="final-password-4",
        client_ip="192.0.2.1",
        user_agent="Device-A",
    )
    assert rotated_token_a != token_device_a
    assert await authenticate_session(sessions, token_device_a) is None
    assert await authenticate_session(sessions, token_device_b) is None
    assert await authenticate_session(sessions, rotated_token_a) is not None

    # Logout is idempotent even for already-revoked or unknown tokens.
    await service.logout(token_device_a)
    await service.logout("non-existent-cookie-token")
    assert SESSION_COOKIE_NAME == "surfsense_user_session"


async def test_absolute_expiry_revocation_races_and_20_concurrent_pure_reads(
    unlocked_engine: Engine,
) -> None:
    """Sessions enforce absolute expiry, reject all 4 revocation/deactivation races during last_seen_at touch, and support 20 concurrent pure reads."""
    sessions = create_session_factory(unlocked_engine)
    service = _make_service(unlocked_engine, ttl_seconds=600)
    base_now = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)

    admin, raw_token = await service.setup_first_admin(
        username="admin",
        password="valid-password-123",
        email=None,
        display_name=None,
        client_ip="127.0.0.1",
        user_agent="Pytest",
        _now=base_now,
    )

    # 1. Final Acceptance Condition #5: 20 concurrent pure-read authenticate_session() calls
    # while a separate connection holds an active BEGIN IMMEDIATE write lock!
    writer = unlocked_engine.connect()
    try:
        writer.execute(text("INSERT INTO workspaces (name) VALUES ('LockedWrite')"))
        principals = await asyncio.wait_for(
            asyncio.gather(
                *[
                    authenticate_session(
                        sessions,
                        raw_token,
                        now_fn=lambda: base_now + timedelta(minutes=1),
                    )
                    for _ in range(20)
                ]
            ),
            timeout=2.0,
        )
        assert all(p is not None and p.id == admin.id for p in principals)
    finally:
        writer.rollback()
        writer.close()

    # 2. Touching at +6 minutes updates last_seen_at but NEVER extends absolute expires_at (+10m).
    touched = await authenticate_session(
        sessions, raw_token, now_fn=lambda: base_now + timedelta(minutes=6)
    )
    assert touched is not None
    assert (
        await authenticate_session(
            sessions,
            raw_token,
            now_fn=lambda: base_now + timedelta(minutes=10, seconds=1),
        )
        is None
    )

    # 3. Item 17: Test all 4 revocation/expiry/deactivation races between Stage 1 read_fresh and Stage 2 UPDATE!
    async def mint_aged_token() -> tuple[str, str]:
        tok, digest = generate_session_token()

        def insert(s: object) -> str:
            from sqlalchemy.orm import Session

            assert isinstance(s, Session)
            row = UserSession(
                user_id=admin.id,
                token_hash=digest,
                auth_method="local",
                created_at=base_now,
                last_seen_at=base_now,
                expires_at=base_now + timedelta(minutes=10),
            )
            s.add(row)
            s.flush()
            return row.id

        sid = await transact_fresh(sessions, insert)
        return tok, sid

    # Race (a): concurrent logout sets revoked_at before Stage 2 UPDATE
    tok_a, sid_a = await mint_aged_token()

    async def revoke_a() -> None:
        await service.logout(tok_a)

    assert (
        await authenticate_session(
            sessions,
            tok_a,
            now_fn=lambda: base_now + timedelta(minutes=6),
            _before_touch_hook=revoke_a,
        )
        is None
    )
    last_seen_a = await transact_fresh(
        sessions, lambda s: s.get_one(UserSession, sid_a).last_seen_at
    )
    assert last_seen_a == base_now

    # Race (b): concurrent password change revokes all sessions before Stage 2 UPDATE
    tok_b, sid_b = await mint_aged_token()

    async def revoke_all_b() -> None:
        await transact_fresh(
            sessions,
            lambda s: s.execute(
                update(UserSession)
                .where(UserSession.user_id == admin.id)
                .values(revoked_at=base_now + timedelta(minutes=6))
            ),
        )

    assert (
        await authenticate_session(
            sessions,
            tok_b,
            now_fn=lambda: base_now + timedelta(minutes=6),
            _before_touch_hook=revoke_all_b,
        )
        is None
    )
    assert (
        await transact_fresh(
            sessions, lambda s: s.get_one(UserSession, sid_b).last_seen_at
        )
        == base_now
    )

    # Race (c): concurrent user deactivation (is_active = False) before Stage 2 UPDATE
    tok_c, sid_c = await mint_aged_token()

    async def deactivate_user() -> None:
        await transact_fresh(
            sessions,
            lambda s: s.execute(
                update(User).where(User.id == admin.id).values(is_active=False)
            ),
        )

    assert (
        await authenticate_session(
            sessions,
            tok_c,
            now_fn=lambda: base_now + timedelta(minutes=6),
            _before_touch_hook=deactivate_user,
        )
        is None
    )
    assert (
        await transact_fresh(
            sessions, lambda s: s.get_one(UserSession, sid_c).last_seen_at
        )
        == base_now
    )
    await transact_fresh(
        sessions,
        lambda s: s.execute(
            update(User).where(User.id == admin.id).values(is_active=True)
        ),
    )

    # Race (d): clock passes expires_at before Stage 2 UPDATE executes
    tok_d, sid_d = await mint_aged_token()
    current_clock = base_now + timedelta(minutes=9, seconds=59)

    async def advance_clock_past_expiry() -> None:
        nonlocal current_clock
        current_clock = base_now + timedelta(minutes=10, seconds=1)

    assert (
        await authenticate_session(
            sessions,
            tok_d,
            now_fn=lambda: current_clock,
            _before_touch_hook=advance_clock_past_expiry,
        )
        is None
    )
    assert (
        await transact_fresh(
            sessions, lambda s: s.get_one(UserSession, sid_d).last_seen_at
        )
        == base_now
    )
