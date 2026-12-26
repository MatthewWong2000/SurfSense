import asyncio

import pytest
from pydantic import ValidationError
from sqlalchemy import Engine, select, text

from modules.auth.config import AuthSettings
from modules.workspaces.models import Workspace
from shared.db import create_session_factory, read_only_transaction


@pytest.mark.unit
def test_auth_settings_validates_session_ttl_and_blank_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AuthSettings enforces 5m..7d absolute session TTL bounds and treats blank strings as defaults."""
    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_SESSION_TTL_SECONDS", "")
    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_SCRYPT_MAX_CONCURRENT", "   ")
    defaults = AuthSettings()
    assert defaults.auth_session_ttl_seconds == 28800
    assert defaults.auth_scrypt_max_concurrent == 2

    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_SESSION_TTL_SECONDS", "299")
    with pytest.raises(ValidationError):
        AuthSettings()

    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_SESSION_TTL_SECONDS", "604801")
    with pytest.raises(ValidationError):
        AuthSettings()


@pytest.mark.integration
async def test_read_fresh_does_not_block_behind_active_write_lock_and_resets_contextvar(
    unlocked_engine: Engine,
) -> None:
    """read_fresh uses BEGIN DEFERRED without taking the SQLite write lock and always resets read_only_transaction."""
    from api.dependencies import read_fresh, transact_fresh

    sessions = create_session_factory(unlocked_engine)
    await transact_fresh(sessions, lambda s: s.add(Workspace(name="Initial")))

    # Hold an active BEGIN IMMEDIATE write lock on a separate connection.
    writer_conn = unlocked_engine.connect()
    try:
        writer_conn.execute(
            text("INSERT INTO workspaces (name) VALUES ('Uncommitted')")
        )
        # If read_fresh took BEGIN IMMEDIATE, this would stall on busy_timeout.
        names = await asyncio.wait_for(
            read_fresh(
                sessions,
                lambda s: list(s.scalars(select(Workspace.name)).all()),
            ),
            timeout=1.0,
        )
        assert names == ["Initial"]
    finally:
        writer_conn.rollback()
        writer_conn.close()

    def failing_read(_session: object) -> None:
        assert read_only_transaction.get() is True
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await read_fresh(sessions, failing_read)

    # Subsequent write transaction on the threadpool must not inherit read_only_transaction=True.
    def check_write_mode(session: object) -> bool:
        assert read_only_transaction.get() is False
        return True

    assert await transact_fresh(sessions, check_write_mode) is True
