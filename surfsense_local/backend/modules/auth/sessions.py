"""Server-side browser sessions: token hashing, absolute expiry, pure-read auth, and cookies."""

import hashlib
import secrets
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

from fastapi import Response
from sqlalchemy import delete, exists, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from api.dependencies import read_fresh, transact_fresh
from modules.auth.config import SESSION_COOKIE_NAME
from modules.auth.models import User, UserSession
from modules.auth.principal import Principal

LAST_SEEN_THROTTLE = timedelta(minutes=5)
MAX_USER_AGENT_CHARS = 512
MAX_IP_ADDRESS_CHARS = 64
SESSION_CLEANUP_BATCH = 100


def generate_session_token() -> tuple[str, str]:
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
    return raw_token, token_hash


def hash_session_token(raw_token: str | None) -> str | None:
    if not raw_token or len(raw_token) > 512:
        return None
    try:
        encoded = raw_token.encode("ascii")
    except UnicodeEncodeError:
        return None
    return hashlib.sha256(encoded).hexdigest()


def truncate_user_agent(user_agent: str | None) -> str | None:
    if not user_agent:
        return None
    stripped = user_agent.strip()
    return stripped[:MAX_USER_AGENT_CHARS] if stripped else None


def truncate_ip_address(ip_address: str | None) -> str | None:
    if not ip_address:
        return None
    stripped = ip_address.strip()
    return stripped[:MAX_IP_ADDRESS_CHARS] if stripped else None


def purge_expired_or_revoked_sessions(
    session: Session, now: datetime, limit: int = SESSION_CLEANUP_BATCH
) -> int:
    """Delete at most `limit` expired or revoked rows so login never holds an unbounded write lock."""
    stale_ids = list(
        session.scalars(
            select(UserSession.id)
            .where(
                or_(
                    UserSession.expires_at <= now,
                    UserSession.revoked_at.is_not(None),
                )
            )
            .limit(limit)
        ).all()
    )
    if not stale_ids:
        return 0
    result = session.execute(delete(UserSession).where(UserSession.id.in_(stale_ids)))
    return int(result.rowcount or 0)


async def authenticate_session(
    sessions: sessionmaker[Session],
    raw_token: str | None,
    *,
    now_fn: Callable[[], datetime] = lambda: datetime.now(UTC),
    _before_touch_hook: Callable[[], Awaitable[None]] | None = None,
) -> Principal | None:
    """Validate a session cookie on a lock-free WAL snapshot, conditionally touching last_seen_at."""
    token_hash = hash_session_token(raw_token)
    if token_hash is None:
        return None

    read_now = now_fn()

    def read_snapshot(s: Session) -> tuple[Principal, bool] | None:
        row = s.execute(
            select(UserSession, User)
            .join(User, User.id == UserSession.user_id)
            .where(UserSession.token_hash == token_hash)
        ).first()
        if row is None:
            return None
        user_session, user = row
        if (
            user_session.revoked_at is not None
            or user_session.expires_at <= read_now
            or not user.is_active
        ):
            return None
        principal = Principal(
            id=user.id,
            username=user.username,
            email=user.email,
            display_name=user.display_name,
            role=user.role,
            is_breakglass_admin=user.is_breakglass_admin,
            has_local_password=user.password_hash is not None,
            session_id=user_session.id,
            auth_method=user_session.auth_method,
        )
        needs_touch = (read_now - user_session.last_seen_at) >= LAST_SEEN_THROTTLE
        return principal, needs_touch

    outcome = await read_fresh(sessions, read_snapshot)
    if outcome is None:
        return None
    principal, needs_touch = outcome
    if not needs_touch:
        return principal

    if _before_touch_hook is not None:
        await _before_touch_hook()

    touch_now = now_fn()

    def conditional_touch(s: Session) -> bool:
        result = s.execute(
            update(UserSession)
            .where(
                UserSession.id == principal.session_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > touch_now,
                exists(
                    select(1).where(
                        User.id == UserSession.user_id,
                        User.is_active.is_(True),
                    )
                ),
            )
            .values(last_seen_at=touch_now)
        )
        return result.rowcount == 1

    if not await transact_fresh(sessions, conditional_touch):
        return None
    return principal


def set_session_cookie(
    response: Response,
    raw_token: str,
    *,
    max_age: int,
    secure: bool,
) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=max_age,
        httponly=True,
        path="/",
        samesite="lax",
        secure=secure,
    )


def clear_session_cookie(response: Response, *, secure: bool) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=secure,
    )
