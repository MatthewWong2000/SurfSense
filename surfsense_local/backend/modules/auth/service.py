"""Multi-phase lock-free scrypt and BEGIN IMMEDIATE transaction coordinator for local auth."""

import hmac
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import exists, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from api.dependencies import read_fresh, transact_fresh
from modules.auth.config import AuthProvidersConfig, load_auth_providers
from modules.auth.handover import assign_unowned_workspaces_to_owner
from modules.auth.models import User, UserIdentity, UserRole, UserSession
from modules.auth.normalize import normalize_email, normalize_username
from modules.auth.passwords import (
    PasswordPolicyError,
    hash_password_async,
    validate_password_bounds,
    verify_password_async,
)
from modules.auth.principal import Principal
from modules.auth.rate_limit import AuthRateLimiter
from modules.auth.schemas import AuthStateRead, AuthUserRead, PublicOidcProviderRead
from modules.auth.scrypt_limiter import ScryptLimiter
from modules.auth.sessions import (
    generate_session_token,
    hash_session_token,
    purge_expired_or_revoked_sessions,
    truncate_ip_address,
    truncate_user_agent,
)
from modules.workspaces.seed import ensure_default_workspace

UNIFORM_LOGIN_ERROR = "Invalid username or password."


class AuthConflictError(Exception):
    """Raised when one-time setup or password optimistic concurrency check conflicts."""


class AuthCredentialsError(Exception):
    """Raised on failed authentication or wrong current password."""


class AuthForbiddenError(Exception):
    """Raised when an account has no local password to change."""


class AuthValidationError(Exception):
    """Raised on malformed username, email, or password policy violation."""


@dataclass(frozen=True)
class _UserSnapshot:
    id: str
    username: str
    password_hash: str | None
    is_active: bool
    is_breakglass_admin: bool


class AuthService:
    """Coordinates rate limits, off-lock scrypt, and serialized SQLite session mutations."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        scrypt_limiter: ScryptLimiter,
        rate_limiter: AuthRateLimiter,
        session_ttl_seconds: int = 28800,
        local_enabled_override: bool | None = None,
        providers_file: Path | None = None,
    ) -> None:
        self._sessions = session_factory
        self._scrypt_limiter = scrypt_limiter
        self._rate_limiter = rate_limiter
        self._ttl_seconds = session_ttl_seconds
        self._local_enabled_override = local_enabled_override
        self._providers_file = providers_file

    @property
    def session_ttl_seconds(self) -> int:
        return self._ttl_seconds

    def _providers_config(self) -> AuthProvidersConfig:
        config = load_auth_providers(self._providers_file)
        if self._providers_file is None and self._local_enabled_override is not None:
            return config.model_copy(
                update={"local_enabled": self._local_enabled_override}
            )
        return config

    async def read_state(self) -> AuthStateRead:
        initialized = await read_fresh(
            self._sessions,
            lambda s: bool(s.scalar(select(exists(select(1).select_from(User))))),
        )
        config = self._providers_config()
        public_providers = [
            PublicOidcProviderRead(
                id=provider.id,
                kind=provider.kind,
                display_name=provider.display_name,
            )
            for provider in config.oidc_providers
            if provider.enabled
        ]
        return AuthStateRead(
            initialized=initialized,
            local_enabled=config.local_enabled,
            oidc_providers=public_providers,
        )

    async def setup_first_admin(
        self,
        *,
        username: str,
        password: str,
        email: str | None,
        display_name: str | None,
        client_ip: str,
        user_agent: str | None,
        _now: datetime | None = None,
    ) -> tuple[AuthUserRead, str]:
        # Layer 1 IP admission runs before touching SQLite or scrypt.
        self._rate_limiter.admit_ip_only(client_ip)

        try:
            norm_username = normalize_username(username)
            norm_email = (
                normalize_email(email) if email is not None and email.strip() else None
            )
            clean_display = (
                display_name.strip()
                if display_name is not None and display_name.strip()
                else None
            )
            if clean_display is not None and len(clean_display) > 255:
                raise ValueError("Display name must not exceed 255 characters.")
            validate_password_bounds(password)
        except (ValueError, PasswordPolicyError) as error:
            raise AuthValidationError(str(error)) from error

        already_initialized = await read_fresh(
            self._sessions,
            lambda s: bool(s.scalar(select(exists(select(1).select_from(User))))),
        )
        if already_initialized:
            raise AuthConflictError("SurfSense has already been initialized.")

        password_hash = await hash_password_async(password, self._scrypt_limiter)
        raw_token, token_hash = generate_session_token()
        now = _now or datetime.now(UTC)
        expires_at = now + timedelta(seconds=self._ttl_seconds)
        safe_ip = truncate_ip_address(client_ip)
        safe_ua = truncate_user_agent(user_agent)

        def create_initial_admin(s: Session) -> AuthUserRead:
            if s.scalar(select(User.id).limit(1)) is not None:
                raise AuthConflictError("SurfSense has already been initialized.")
            user = User(
                username=norm_username,
                email=norm_email,
                display_name=clean_display,
                password_hash=password_hash,
                role=UserRole.ADMIN,
                is_active=True,
                is_breakglass_admin=True,
            )
            s.add(user)
            s.flush()
            s.add(
                UserIdentity(
                    user_id=user.id,
                    provider="local",
                    provider_subject=user.id,
                )
            )
            ensure_default_workspace(s)
            assign_unowned_workspaces_to_owner(s, user.id)
            purge_expired_or_revoked_sessions(s, now)
            s.add(
                UserSession(
                    user_id=user.id,
                    token_hash=token_hash,
                    auth_method="local",
                    created_at=now,
                    last_seen_at=now,
                    expires_at=expires_at,
                    ip_address=safe_ip,
                    user_agent=safe_ua,
                )
            )
            s.flush()
            return AuthUserRead(
                id=user.id,
                username=user.username,
                email=user.email,
                display_name=user.display_name,
                role=user.role,
                auth_method="local",
                is_breakglass_admin=user.is_breakglass_admin,
                has_local_password=True,
            )

        try:
            created = await transact_fresh(self._sessions, create_initial_admin)
        except IntegrityError as error:
            raise AuthConflictError(
                "SurfSense has already been initialized."
            ) from error
        return created, raw_token

    async def login(
        self,
        *,
        username: str,
        password: str,
        client_ip: str,
        user_agent: str | None,
        _now: datetime | None = None,
        _before_commit_hook: Callable[[], Awaitable[None]] | None = None,
    ) -> tuple[AuthUserRead, str]:
        try:
            norm_username: str | None = normalize_username(username)
        except ValueError:
            norm_username = None

        bucket_user = norm_username if norm_username is not None else "<invalid>"
        with self._rate_limiter.reserve_credential_check(
            client_ip, bucket_user
        ) as ticket:
            snapshot: _UserSnapshot | None = None
            if norm_username is not None:
                snapshot = await read_fresh(
                    self._sessions, self._load_user_snapshot, norm_username
                )

            verified_hash = snapshot.password_hash if snapshot is not None else None
            matched = await verify_password_async(
                password, verified_hash, self._scrypt_limiter
            )
            providers_cfg = self._providers_config()
            if (
                not matched
                or snapshot is None
                or verified_hash is None
                or not snapshot.is_active
                or (
                    not providers_cfg.local_enabled and not snapshot.is_breakglass_admin
                )
            ):
                ticket.fail()
                raise AuthCredentialsError(UNIFORM_LOGIN_ERROR)

            if _before_commit_hook is not None:
                await _before_commit_hook()

            raw_token, token_hash = generate_session_token()
            now = _now or datetime.now(UTC)
            expires_at = now + timedelta(seconds=self._ttl_seconds)
            safe_ip = truncate_ip_address(client_ip)
            safe_ua = truncate_user_agent(user_agent)
            latest_cfg = self._providers_config()

            def commit_login(s: Session) -> AuthUserRead | None:
                current = s.get(User, snapshot.id)
                if (
                    current is None
                    or not current.is_active
                    or current.password_hash is None
                    or not hmac.compare_digest(current.password_hash, verified_hash)
                    or (
                        not latest_cfg.local_enabled and not current.is_breakglass_admin
                    )
                ):
                    return None
                purge_expired_or_revoked_sessions(s, now)
                s.add(
                    UserSession(
                        user_id=current.id,
                        token_hash=token_hash,
                        auth_method="local",
                        created_at=now,
                        last_seen_at=now,
                        expires_at=expires_at,
                        ip_address=safe_ip,
                        user_agent=safe_ua,
                    )
                )
                s.flush()
                return AuthUserRead(
                    id=current.id,
                    username=current.username,
                    email=current.email,
                    display_name=current.display_name,
                    role=current.role,
                    auth_method="local",
                    is_breakglass_admin=current.is_breakglass_admin,
                    has_local_password=True,
                )

            user_read = await transact_fresh(self._sessions, commit_login)
            if user_read is None:
                ticket.fail()
                raise AuthCredentialsError(UNIFORM_LOGIN_ERROR)
            ticket.succeed()
            return user_read, raw_token

    async def logout(
        self, raw_token: str | None, *, _now: datetime | None = None
    ) -> None:
        token_hash = hash_session_token(raw_token)
        if token_hash is None:
            return
        now = _now or datetime.now(UTC)

        def revoke(s: Session) -> None:
            s.execute(
                update(UserSession)
                .where(
                    UserSession.token_hash == token_hash,
                    UserSession.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )

        await transact_fresh(self._sessions, revoke)

    async def change_password(
        self,
        *,
        principal: Principal,
        current_password: str,
        new_password: str,
        client_ip: str,
        user_agent: str | None,
        _now: datetime | None = None,
        _before_commit_hook: Callable[[], Awaitable[None]] | None = None,
    ) -> str:
        try:
            validate_password_bounds(new_password)
        except PasswordPolicyError as error:
            raise AuthValidationError(str(error)) from error

        with self._rate_limiter.reserve_credential_check(
            client_ip, principal.username
        ) as ticket:
            snapshot = await read_fresh(
                self._sessions, self._load_user_snapshot_by_id, principal.id
            )
            if snapshot is None or not snapshot.is_active:
                ticket.fail()
                raise AuthCredentialsError("Session is no longer active.")
            if snapshot.password_hash is None:
                ticket.abort()
                raise AuthForbiddenError("This account does not have a local password.")

            expected_old_hash = snapshot.password_hash
            old_matched = await verify_password_async(
                current_password, expected_old_hash, self._scrypt_limiter
            )
            if not old_matched:
                ticket.fail()
                raise AuthCredentialsError("Current password is incorrect.")

            new_hash = await hash_password_async(new_password, self._scrypt_limiter)
            if _before_commit_hook is not None:
                await _before_commit_hook()

            new_raw_token, new_token_hash = generate_session_token()
            now = _now or datetime.now(UTC)
            expires_at = now + timedelta(seconds=self._ttl_seconds)
            safe_ip = truncate_ip_address(client_ip)
            safe_ua = truncate_user_agent(user_agent)

            def commit_rotation(s: Session) -> str:
                current_user = s.get(User, principal.id)
                current_session = s.get(UserSession, principal.session_id)
                if (
                    current_user is None
                    or not current_user.is_active
                    or current_session is None
                    or current_session.revoked_at is not None
                    or current_session.expires_at <= now
                ):
                    return "inactive"
                if current_user.password_hash is None or not hmac.compare_digest(
                    current_user.password_hash, expected_old_hash
                ):
                    return "conflict"

                current_user.password_hash = new_hash
                s.execute(
                    update(UserSession)
                    .where(
                        UserSession.user_id == principal.id,
                        UserSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )
                s.add(
                    UserSession(
                        user_id=principal.id,
                        token_hash=new_token_hash,
                        auth_method=principal.auth_method,
                        created_at=now,
                        last_seen_at=now,
                        expires_at=expires_at,
                        ip_address=safe_ip,
                        user_agent=safe_ua,
                    )
                )
                s.flush()
                return "ok"

            outcome = await transact_fresh(self._sessions, commit_rotation)
            if outcome == "inactive":
                ticket.fail()
                raise AuthCredentialsError("Session is no longer active.")
            if outcome == "conflict":
                ticket.abort()
                raise AuthConflictError(
                    "Password was changed concurrently; please try again."
                )
            ticket.succeed()
            return new_raw_token

    @staticmethod
    def _load_user_snapshot(s: Session, norm_username: str) -> _UserSnapshot | None:
        user = s.scalar(select(User).where(User.username == norm_username))
        if user is None:
            return None
        return _UserSnapshot(
            id=user.id,
            username=user.username,
            password_hash=user.password_hash,
            is_active=user.is_active,
            is_breakglass_admin=user.is_breakglass_admin,
        )

    @staticmethod
    def _load_user_snapshot_by_id(s: Session, user_id: str) -> _UserSnapshot | None:
        user = s.get(User, user_id)
        if user is None:
            return None
        return _UserSnapshot(
            id=user.id,
            username=user.username,
            password_hash=user.password_hash,
            is_active=user.is_active,
            is_breakglass_admin=user.is_breakglass_admin,
        )
