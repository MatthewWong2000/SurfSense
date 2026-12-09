import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    false,
    func,
    text,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from shared.db import Base, text_enum


def _new_uuid() -> str:
    return str(uuid.uuid4())


class UserRole(enum.StrEnum):
    ADMIN = "admin"
    MEMBER = "member"


class WorkspaceRole(enum.StrEnum):
    OWNER = "owner"
    EDITOR = "editor"
    VIEWER = "viewer"


class User(Base):
    """One local or OIDC-provisioned account in multi-user container mode."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("length(id) = 36", name="id_uuid_len"),
        # SQLite lower() folds ASCII only as defense-in-depth; Python NFKC + casefold() owns Unicode.
        CheckConstraint(
            "username = lower(trim(username)) AND length(username) > 0",
            name="username_normalized",
        ),
        CheckConstraint(
            "email IS NULL OR (email = lower(trim(email)) AND length(email) > 0)",
            name="email_normalized",
        ),
        CheckConstraint(
            "is_breakglass_admin = 0 OR role = 'admin'",
            name="breakglass_is_admin",
        ),
        Index(
            "users_email_unique",
            "email",
            unique=True,
            sqlite_where=text("email IS NOT NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=_new_uuid
    )
    username: Mapped[str] = mapped_column(String(255), unique=True)
    email: Mapped[str | None] = mapped_column(String(320), default=None)
    display_name: Mapped[str | None] = mapped_column(String(255), default=None)
    password_hash: Mapped[str | None] = mapped_column(String(512), default=None)
    role: Mapped[UserRole] = mapped_column(
        text_enum(UserRole),
        default=UserRole.MEMBER,
        server_default=UserRole.MEMBER.value,
    )
    is_active: Mapped[bool] = mapped_column(default=True, server_default=true())
    is_breakglass_admin: Mapped[bool] = mapped_column(
        default=False, server_default=false()
    )
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now()
    )


class UserIdentity(Base):
    """External or local identity linked to a User; provider_subject keeps exact case."""

    __tablename__ = "user_identities"
    __table_args__ = (
        CheckConstraint("length(id) = 36", name="id_uuid_len"),
        CheckConstraint(
            "length(trim(provider)) > 0 AND length(trim(provider_subject)) > 0",
            name="nonempty",
        ),
        Index(
            "user_identities_provider_subject",
            "provider",
            "provider_subject",
            unique=True,
        ),
        Index("user_identities_user", "user_id"),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=_new_uuid
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE")
    )
    provider: Mapped[str] = mapped_column(String(100))
    # Never case-fold OIDC sub / AD objectGUID / Entra tid:oid identifiers.
    provider_subject: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class UserSession(Base):
    """Server-side browser session keyed by the SHA-256 hex digest of its cookie token."""

    __tablename__ = "sessions"
    __table_args__ = (
        CheckConstraint("length(id) = 36", name="id_uuid_len"),
        CheckConstraint("length(token_hash) = 64", name="token_hash_len"),
        Index("sessions_user", "user_id"),
        Index("sessions_expires_at", "expires_at"),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=_new_uuid
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE")
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    auth_method: Mapped[str] = mapped_column(
        String(100), default="local", server_default="local"
    )
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(default=None)
    user_agent: Mapped[str | None] = mapped_column(String(512), default=None)
    ip_address: Mapped[str | None] = mapped_column(String(64), default=None)


class WorkspaceMember(Base):
    """Per-workspace RBAC grant aligning integer workspaces.id with UUID users.id."""

    __tablename__ = "workspace_members"
    __table_args__ = (Index("workspace_members_user", "user_id"),)

    workspace_id: Mapped[int] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[WorkspaceRole] = mapped_column(text_enum(WorkspaceRole))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now()
    )
