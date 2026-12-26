"""Public Pydantic schemas for /auth/* endpoints (zero secret or runtime leakage, ADR 0075)."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from modules.auth.models import UserRole
from modules.auth.principal import Principal


class PublicOidcProviderRead(BaseModel):
    id: str
    kind: Literal["adfs", "entra_id"]
    display_name: str


class AuthStateRead(BaseModel):
    initialized: bool
    local_enabled: bool
    oidc_providers: list[PublicOidcProviderRead]


class SetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=1024)
    email: str | None = Field(default=None, max_length=320)
    display_name: str | None = Field(default=None, max_length=255)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=512)
    password: str = Field(min_length=1, max_length=2048)


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=2048)
    new_password: str = Field(min_length=1, max_length=1024)


class AuthUserRead(BaseModel):
    id: str
    username: str
    email: str | None
    display_name: str | None
    role: UserRole
    auth_method: str
    is_breakglass_admin: bool
    has_local_password: bool

    @classmethod
    def from_principal(cls, principal: Principal) -> "AuthUserRead":
        return cls(
            id=principal.id,
            username=principal.username,
            email=principal.email,
            display_name=principal.display_name,
            role=principal.role,
            auth_method=principal.auth_method,
            is_breakglass_admin=principal.is_breakglass_admin,
            has_local_password=principal.has_local_password,
        )
