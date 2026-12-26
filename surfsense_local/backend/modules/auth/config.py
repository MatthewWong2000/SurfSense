"""Multi-user mode gate (ADR 0075) and multi-provider OIDC configuration."""

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from api.config import get_settings
from shared.config import get_storage_settings

# Isolated from headless/access single-password `surfsense_session` so mode switches do not collide.
SESSION_COOKIE_NAME = "surfsense_user_session"

_PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")


class AuthSettings(BaseSettings):
    """Container-only multi-user authentication settings."""

    model_config = SettingsConfigDict(env_prefix="SURFSENSE_LOCAL_")

    auth_mode: Literal["off", "multiuser"] = "off"
    auth_local_enabled: bool = True
    auth_providers_file: Path | None = None
    auth_ca_bundle_dir: Path | None = None
    auth_session_ttl_seconds: int = Field(default=28800, ge=300, le=604800)
    auth_scrypt_max_concurrent: int = Field(default=2, ge=1, le=8)

    @field_validator("auth_mode", mode="before")
    @classmethod
    def _empty_mode_is_default(cls, value: object) -> object:
        return "off" if isinstance(value, str) and not value.strip() else value

    @field_validator("auth_local_enabled", mode="before")
    @classmethod
    def _empty_bool_is_default(cls, value: object) -> object:
        return True if isinstance(value, str) and not value.strip() else value

    @field_validator("auth_providers_file", "auth_ca_bundle_dir", mode="before")
    @classmethod
    def _empty_path_is_none(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("auth_session_ttl_seconds", mode="before")
    @classmethod
    def _empty_ttl_is_default(cls, value: object) -> object:
        return 28800 if isinstance(value, str) and not value.strip() else value

    @field_validator("auth_scrypt_max_concurrent", mode="before")
    @classmethod
    def _empty_scrypt_limit_is_default(cls, value: object) -> object:
        return 2 if isinstance(value, str) and not value.strip() else value


@lru_cache
def get_auth_settings() -> AuthSettings:
    return AuthSettings()


def multiuser_enabled() -> bool:
    """True only inside the Docker container when multi-user auth is requested (ADR 0075)."""
    return (
        get_settings().in_container() and get_auth_settings().auth_mode == "multiuser"
    )


class OidcProviderConfig(BaseModel):
    """One OIDC identity provider entry (on-prem AD FS 2016/2019+ or Microsoft Entra ID)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    kind: Literal["adfs", "entra_id"]
    display_name: str = Field(min_length=1, max_length=120)
    enabled: bool = True
    issuer: str
    client_id: str = Field(min_length=1, max_length=255)
    client_secret_env: str | None = None
    use_pkce: bool = True
    # Top-level GET callback preserves the SameSite=Lax OIDC transaction cookie.
    response_mode: Literal["query"] = "query"
    scopes: list[str] = Field(default_factory=lambda: ["openid", "profile", "email"])
    username_claim: str = Field(default="preferred_username", min_length=1)
    subject_claim: str = Field(default="sub", min_length=1)
    group_claim: str = Field(default="groups", min_length=1)
    admin_groups: list[str] = Field(default_factory=list)
    allowed_groups: list[str] = Field(default_factory=list)
    ca_bundle_path: Path | None = None
    allowed_tenants: list[str] = Field(default_factory=list)
    block_external_guests: bool = True
    role_claim: str = Field(default="roles", min_length=1)
    admin_roles: list[str] = Field(default_factory=list)
    group_overage_policy: Literal["deny", "ignore"] = "deny"
    auto_provision: bool = True
    default_role: Literal["admin", "member"] = "member"

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _PROVIDER_ID_RE.fullmatch(value):
            raise ValueError("Provider id must be a lowercase URL slug")
        return value

    @field_validator("issuer")
    @classmethod
    def _validate_https_issuer(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (
            any(ch.isspace() for ch in value)
            or parsed.scheme != "https"
            or not parsed.netloc
        ):
            raise ValueError("OIDC issuer must be an https:// URL")
        return value

    @field_validator("client_secret_env")
    @classmethod
    def _validate_secret_env_name(cls, value: str | None) -> str | None:
        if value is not None and not _ENV_NAME_RE.fullmatch(value):
            raise ValueError("client_secret_env must name an environment variable")
        return value

    @model_validator(mode="after")
    def _validate_provider_invariants(self) -> "OidcProviderConfig":
        if "openid" not in self.scopes:
            raise ValueError("OIDC scopes must include 'openid'")
        if self.kind == "entra_id":
            if not self.use_pkce:
                raise ValueError("Microsoft Entra ID requires use_pkce=True")
            if not [
                tenant.strip() for tenant in self.allowed_tenants if tenant.strip()
            ]:
                raise ValueError(
                    "Microsoft Entra ID requires non-empty allowed_tenants"
                )
        if self.kind == "adfs" and not self.use_pkce and not self.client_secret_env:
            # AD FS 2016 lacks PKCE and must authenticate as a confidential client.
            raise ValueError("AD FS with use_pkce=False requires client_secret_env")
        return self


class AuthProvidersConfig(BaseModel):
    """Multi-provider sign-in configuration loaded from auth-providers.json."""

    model_config = ConfigDict(extra="forbid")

    local_enabled: bool = True
    oidc_providers: list[OidcProviderConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_provider_ids(self) -> "AuthProvidersConfig":
        seen: set[str] = set()
        for provider in self.oidc_providers:
            if provider.id in seen:
                raise ValueError(f"Duplicate OIDC provider id: {provider.id}")
            seen.add(provider.id)
        return self


def load_auth_providers(
    providers_file: Path | None = None,
    *,
    ca_bundle_dir: Path | None = None,
) -> AuthProvidersConfig:
    """Load and validate multi-provider config, confining custom CA bundles to ca_bundle_dir."""
    auth = get_auth_settings()
    storage = get_storage_settings()
    path = (
        providers_file
        or auth.auth_providers_file
        or (storage.data_dir / "auth-providers.json")
    )
    if not path.exists():
        if providers_file is None and auth.auth_providers_file is not None:
            raise FileNotFoundError(path)
        return AuthProvidersConfig(local_enabled=auth.auth_local_enabled)

    config = AuthProvidersConfig.model_validate_json(path.read_text(encoding="utf-8"))
    allowed_ca_root = (
        ca_bundle_dir or auth.auth_ca_bundle_dir or (storage.data_dir / "certs")
    ).resolve()
    for provider in config.oidc_providers:
        if provider.ca_bundle_path is not None:
            resolved_ca = provider.ca_bundle_path.resolve()
            if (
                not resolved_ca.is_relative_to(allowed_ca_root)
                or not resolved_ca.is_file()
            ):
                raise ValueError(
                    f"CA bundle for provider '{provider.id}' must reside inside {allowed_ca_root}"
                )
    return config
