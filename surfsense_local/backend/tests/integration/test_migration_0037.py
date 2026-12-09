"""Migration 0037, multi-user auth schema constraints, workspace handover, and SQLite concurrency."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from alembic import command
from api.dependencies import transact_fresh
from modules.auth.handover import assign_unowned_workspaces_to_owner
from modules.auth.models import (
    User,
    UserIdentity,
    UserRole,
    UserSession,
    WorkspaceMember,
    WorkspaceRole,
)
from modules.workspaces.models import Workspace
from shared.config import get_storage_settings
from shared.db import (
    create_db_engine,
    create_session_factory,
    serving_request,
)
from shared.migrations import upgrade_to_head

pytestmark = [pytest.mark.integration, pytest.mark.image]

AUTH_TABLES = {"users", "user_identities", "sessions", "workspace_members"}


def _alembic_config(engine: Engine) -> Config:
    config = Config()
    config.set_main_option(
        "script_location", str(Path(__file__).parents[2] / "alembic")
    )
    config.attributes["engine"] = engine
    return config


def test_migration_0037_upgrades_and_downgrades_preserving_workspaces(
    tmp_path: Path,
) -> None:
    """Upgrading 0036 -> 0037 adds the four auth tables without touching existing workspaces."""
    db_engine = create_db_engine(tmp_path / "legacy.db")
    config = _alembic_config(db_engine)
    command.upgrade(config, "0036")

    with db_engine.begin() as conn:
        conn.execute(text("INSERT INTO workspaces (name) VALUES ('Existing Team')"))

    command.upgrade(config, "0037")
    with db_engine.connect() as conn:
        tables_at_0037 = set(inspect(conn).get_table_names())
        workspaces_at_0037 = (
            conn.execute(text("SELECT name FROM workspaces")).scalars().all()
        )
    assert AUTH_TABLES.issubset(tables_at_0037)
    assert workspaces_at_0037 == ["Existing Team"]

    command.downgrade(config, "0036")
    with db_engine.connect() as conn:
        tables_back_at_0036 = set(inspect(conn).get_table_names())
        workspaces_back_at_0036 = (
            conn.execute(text("SELECT name FROM workspaces")).scalars().all()
        )
    assert AUTH_TABLES.isdisjoint(tables_back_at_0036)
    assert workspaces_back_at_0036 == ["Existing Team"]
    db_engine.dispose()


def test_users_constraints_and_partial_unique_email(unlocked_engine: Engine) -> None:
    """Users enforce ASCII check constraints, partial unique email, breakglass role, and onupdate."""
    sessions = create_session_factory(unlocked_engine)

    with sessions() as session:
        u1 = User(username="alice", email=None, display_name="Alice \u9673")
        u2 = User(username="bob", email=None, password_hash=None)
        session.add_all([u1, u2])
        session.commit()
        original_updated = u1.updated_at

    assert u1.display_name == "Alice \u9673"
    assert len(u1.id) == 36

    with sessions() as session:
        loaded = session.get_one(User, u1.id)
        loaded.updated_at = original_updated - timedelta(seconds=10)
        session.commit()

    with sessions() as session:
        loaded = session.get_one(User, u1.id)
        stale_ts = loaded.updated_at
        loaded.display_name = "Alice Updated"
        session.commit()
        assert loaded.updated_at > stale_ts

    for bad_user in (
        User(id="short-id", username="charlie"),
        User(username="NotLowercase"),
        User(username="dave", email="Upper@Example.com"),
        User(username="alice"),
        User(
            username="bad-breakglass",
            role=UserRole.MEMBER,
            is_breakglass_admin=True,
        ),
    ):
        with pytest.raises(IntegrityError), sessions() as session:
            session.add(bad_user)
            session.commit()

    with sessions() as session:
        session.add(User(username="email1", email="same@example.com"))
        session.commit()

    with pytest.raises(IntegrityError), sessions() as session:
        session.add(User(username="email2", email="same@example.com"))
        session.commit()


def test_identities_preserve_subject_case_and_cascade_with_workspaces(
    unlocked_engine: Engine,
) -> None:
    """Provider subjects keep exact case; deleting a user or workspace cascades cleanly."""
    sessions = create_session_factory(unlocked_engine)
    mixed_case_sub = "Tenant-AbC:Object-XyZ-99"

    with sessions() as session:
        user = User(username="sso_user", role=UserRole.ADMIN, is_breakglass_admin=True)
        ws = Workspace(name="Shared Workspace")
        session.add_all([user, ws])
        session.flush()

        session.add_all(
            [
                UserIdentity(
                    user_id=user.id,
                    provider="local",
                    provider_subject=user.id,
                ),
                UserIdentity(
                    user_id=user.id,
                    provider="oidc:entra-prod",
                    provider_subject=mixed_case_sub,
                ),
                UserSession(
                    user_id=user.id,
                    token_hash="a" * 64,
                    auth_method="oidc:entra-prod",
                    expires_at=datetime.now(UTC) + timedelta(hours=8),
                ),
                WorkspaceMember(
                    workspace_id=ws.id,
                    user_id=user.id,
                    role=WorkspaceRole.OWNER,
                ),
            ]
        )
        session.commit()
        user_id = user.id
        ws_id = ws.id

    with sessions() as session:
        stored_sub = session.scalar(
            select(UserIdentity.provider_subject).where(
                UserIdentity.provider == "oidc:entra-prod"
            )
        )
        assert stored_sub == mixed_case_sub

    with pytest.raises(IntegrityError), sessions() as session:
        other = User(username="other_user")
        session.add(other)
        session.flush()
        session.add(
            UserIdentity(
                user_id=other.id,
                provider="oidc:entra-prod",
                provider_subject=mixed_case_sub,
            )
        )
        session.commit()

    with sessions() as session:
        ws_row = session.get_one(Workspace, ws_id)
        session.delete(ws_row)
        session.commit()

    with sessions() as session:
        assert (
            session.scalar(
                select(WorkspaceMember).where(WorkspaceMember.workspace_id == ws_id)
            )
            is None
        )
        ws2 = Workspace(name="Second Workspace")
        session.add(ws2)
        session.flush()
        session.add(
            WorkspaceMember(
                workspace_id=ws2.id,
                user_id=user_id,
                role=WorkspaceRole.EDITOR,
            )
        )
        session.commit()

    with sessions() as session:
        user_row = session.get_one(User, user_id)
        session.delete(user_row)
        session.commit()

    with sessions() as session:
        assert session.scalars(select(UserIdentity)).all() == []
        assert session.scalars(select(UserSession)).all() == []
        assert session.scalars(select(WorkspaceMember)).all() == []


def test_assign_unowned_workspaces_to_owner_is_idempotent(
    unlocked_engine: Engine,
) -> None:
    """Unowned legacy workspaces transfer once to the initial admin without touching owned ones."""
    sessions = create_session_factory(unlocked_engine)

    with sessions() as session:
        admin = User(username="admin1", role=UserRole.ADMIN, is_breakglass_admin=True)
        member = User(username="member1", role=UserRole.MEMBER)
        legacy_a = Workspace(name="Legacy A")
        legacy_b = Workspace(name="Legacy B")
        already_owned = Workspace(name="Already Owned")
        session.add_all([admin, member, legacy_a, legacy_b, already_owned])
        session.flush()
        session.add(
            WorkspaceMember(
                workspace_id=already_owned.id,
                user_id=member.id,
                role=WorkspaceRole.OWNER,
            )
        )

        claimed_first = assign_unowned_workspaces_to_owner(session, admin.id)
        claimed_second = assign_unowned_workspaces_to_owner(session, admin.id)
        session.commit()

        assert claimed_first == [legacy_a.id, legacy_b.id]
        assert claimed_second == []
        already_owner = session.get_one(
            WorkspaceMember, (already_owned.id, member.id)
        )
        assert already_owner.role == WorkspaceRole.OWNER


async def test_busy_timeout_event_loop_guard_and_concurrent_handover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PRAGMA busy_timeout honours env overrides, event-loop transactions fail fast, and
    concurrent transact_fresh writes + workspace handovers serialize cleanly."""
    default_engine = create_db_engine(tmp_path / "default_timeout.db")
    with default_engine.connect() as conn:
        assert conn.execute(text("PRAGMA busy_timeout")).scalar_one() == 5000
    default_engine.dispose()

    monkeypatch.setenv("SURFSENSE_LOCAL_SQLITE_BUSY_TIMEOUT_MS", "15000")
    assert get_storage_settings().data_dir is not None

    multi_engine = create_db_engine(tmp_path / "multiuser_concurrency.db")
    try:
        with multi_engine.connect() as conn:
            assert conn.execute(text("PRAGMA busy_timeout")).scalar_one() == 15000

        upgrade_to_head(multi_engine)
        sessions = create_session_factory(multi_engine)

        token = serving_request.set(True)
        try:
            with pytest.raises(RuntimeError, match="event loop"), sessions() as session:
                session.scalars(select(User)).all()

            def _seed_legacy(session: Session) -> list[int]:
                ws_rows = [Workspace(name=f"Legacy {i}") for i in range(4)]
                session.add_all(ws_rows)
                session.flush()
                return [ws.id for ws in ws_rows]

            workspace_ids = await transact_fresh(sessions, _seed_legacy)

            def _concurrent_writer(idx: int) -> tuple[str, list[int]]:
                def _work(session: Session) -> tuple[str, list[int]]:
                    user = User(
                        username=f"worker_{idx}",
                        email=f"worker_{idx}@example.com",
                        role=UserRole.ADMIN,
                    )
                    session.add(user)
                    session.flush()
                    session.add(
                        UserSession(
                            user_id=user.id,
                            token_hash=uuid.uuid4().hex + uuid.uuid4().hex,
                            auth_method="local",
                            expires_at=datetime.now(UTC) + timedelta(hours=1),
                        )
                    )
                    claimed = assign_unowned_workspaces_to_owner(session, user.id)
                    for ws_id in workspace_ids:
                        if ws_id not in claimed:
                            existing = session.get(WorkspaceMember, (ws_id, user.id))
                            if existing is None:
                                session.add(
                                    WorkspaceMember(
                                        workspace_id=ws_id,
                                        user_id=user.id,
                                        role=WorkspaceRole.VIEWER,
                                    )
                                )
                    return user.id, claimed

                return _work

            results = await asyncio.gather(
                *(
                    transact_fresh(sessions, _concurrent_writer(idx))
                    for idx in range(6)
                )
            )
        finally:
            serving_request.reset(token)

        non_empty_claims = [claimed for _uid, claimed in results if claimed]
        assert len(non_empty_claims) == 1
        assert non_empty_claims[0] == workspace_ids

        with sessions() as session:
            assert len(session.scalars(select(User)).all()) == 6
            assert len(session.scalars(select(UserSession)).all()) == 6
            owners = session.scalars(
                select(WorkspaceMember).where(
                    WorkspaceMember.role == WorkspaceRole.OWNER
                )
            ).all()
            assert len(owners) == len(workspace_ids)
    finally:
        multi_engine.dispose()
