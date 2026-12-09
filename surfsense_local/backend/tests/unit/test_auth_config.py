import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from api.config import get_settings
from modules.auth.config import (
    SESSION_COOKIE_NAME,
    AuthSettings,
    get_auth_settings,
    load_auth_providers,
    multiuser_enabled,
)
from modules.auth.normalize import normalize_email, normalize_username

pytestmark = pytest.mark.unit


def test_session_cookie_is_isolated_from_single_password_cookie() -> None:
    """Multi-user sessions use their own cookie name so mode switches never collide."""
    assert SESSION_COOKIE_NAME == "surfsense_user_session"


def test_multiuser_stays_off_outside_container(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Desktop builds never enter multi-user mode even if the env var is set (ADR 0075)."""
    monkeypatch.setattr(get_settings(), "runtime", None)
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")

    assert multiuser_enabled() is False


def test_multiuser_requires_container_and_multiuser_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Container mode enables multi-user auth only when auth_mode is multiuser."""
    monkeypatch.setattr(get_settings(), "runtime", "docker")
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "off")
    assert multiuser_enabled() is False

    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")
    assert multiuser_enabled() is True


def test_normalize_username_folds_unicode_collisions() -> None:
    """NFKC + casefold collapses visually or canonically equivalent usernames."""
    assert normalize_username("  Alice.Admin  ") == "alice.admin"
    assert normalize_username("\uff21\uff4c\uff49\uff43\uff45") == normalize_username(
        "alice"
    )
    assert normalize_username("caf\u00e9") == normalize_username("cafe\u0301")
    assert normalize_username("wei\u00df") == "weiss"


@pytest.mark.parametrize("raw", ["", "   ", "alice smith", "alice\nbob", "a" * 256])
def test_normalize_username_rejects_blank_whitespace_or_oversized(raw: str) -> None:
    """Usernames cannot be empty, contain internal whitespace, or exceed 255 chars."""
    with pytest.raises(ValueError):
        normalize_username(raw)


def test_normalize_email_folds_unicode_and_validates_shape() -> None:
    """NFKC + casefold normalizes emails and rejects malformed addresses."""
    assert (
        normalize_email("  \uff35\uff53\uff45\uff52\uff20Example.COM ")
        == "user@example.com"
    )
    assert normalize_email("Ren\u00e9@Example.org") == normalize_email(
        "Rene\u0301@example.org"
    )

    for invalid in ("", "   ", "no-at-sign", "@domain.com", "user@", "a@b@c.com"):
        with pytest.raises(ValueError):
            normalize_email(invalid)


def test_load_auth_providers_defaults_when_unconfigured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without an auth-providers.json file, built-in local sign-in is enabled alone."""
    config = load_auth_providers(
        tmp_path / "auth-providers.json",
        ca_bundle_dir=tmp_path / "certs",
    )

    assert config.local_enabled is True
    assert config.oidc_providers == []

    monkeypatch.setattr(
        get_auth_settings(), "auth_providers_file", tmp_path / "missing.json"
    )
    with pytest.raises(FileNotFoundError):
        load_auth_providers(ca_bundle_dir=tmp_path / "certs")


def test_auth_settings_treats_blank_compose_env_strings_as_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Empty strings expanded by docker-compose `${VAR:-}` fall back to defaults."""
    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_MODE", "")
    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_LOCAL_ENABLED", "")
    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_PROVIDERS_FILE", "")
    monkeypatch.setenv("SURFSENSE_LOCAL_AUTH_CA_BUNDLE_DIR", "")

    parsed = AuthSettings()
    assert parsed.auth_mode == "off"
    assert parsed.auth_local_enabled is True
    assert parsed.auth_providers_file is None
    assert parsed.auth_ca_bundle_dir is None


def test_load_auth_providers_accepts_dual_adfs_and_entra_id(tmp_path: Path) -> None:
    """ADFS (2016/2019+) and Entra ID providers coexist in one configuration."""
    certs_dir = tmp_path / "certs"
    certs_dir.mkdir()
    ca_file = certs_dir / "corp-root-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")

    providers_file = tmp_path / "auth-providers.json"
    providers_file.write_text(
        json.dumps(
            {
                "local_enabled": True,
                "oidc_providers": [
                    {
                        "id": "adfs-2019",
                        "kind": "adfs",
                        "display_name": "Corporate ADFS 2019",
                        "issuer": "https://adfs.corp.example/adfs",
                        "client_id": "surfsense-adfs-public",
                        "group_claim": "groups",
                        "admin_groups": ["SurfSense-Admins"],
                        "ca_bundle_path": str(ca_file),
                    },
                    {
                        "id": "adfs-2016",
                        "kind": "adfs",
                        "display_name": "Legacy ADFS 2016",
                        "issuer": "https://adfs2016.corp.example/adfs",
                        "client_id": "surfsense-adfs-confidential",
                        "client_secret_env": "SURFSENSE_OIDC_ADFS2016_SECRET",
                        "use_pkce": False,
                    },
                    {
                        "id": "entra-prod",
                        "kind": "entra_id",
                        "display_name": "Microsoft Entra ID",
                        "issuer": "https://login.microsoftonline.com/tenant-1/v2.0",
                        "client_id": "surfsense-entra-client",
                        "allowed_tenants": ["tenant-1"],
                        "admin_roles": ["SurfSense.Admin"],
                    },
                ],
            }
        )
    )

    config = load_auth_providers(providers_file, ca_bundle_dir=certs_dir)

    assert len(config.oidc_providers) == 3
    adfs_2019, adfs_2016, entra = config.oidc_providers
    assert adfs_2019.use_pkce is True
    assert adfs_2019.client_secret_env is None
    assert adfs_2019.response_mode == "query"
    assert adfs_2016.use_pkce is False
    assert adfs_2016.client_secret_env == "SURFSENSE_OIDC_ADFS2016_SECRET"
    assert entra.use_pkce is True
    assert entra.block_external_guests is True
    assert entra.group_overage_policy == "deny"
    assert entra.response_mode == "query"


@pytest.mark.parametrize(
    "bad_provider",
    [
        {
            "id": "http-issuer",
            "kind": "adfs",
            "display_name": "Insecure ADFS",
            "issuer": "http://adfs.corp.example/adfs",
            "client_id": "client-1",
        },
        {
            "id": "adfs-no-pkce-no-secret",
            "kind": "adfs",
            "display_name": "ADFS 2016 Missing Secret",
            "issuer": "https://adfs.corp.example/adfs",
            "client_id": "client-1",
            "use_pkce": False,
        },
        {
            "id": "entra-no-pkce",
            "kind": "entra_id",
            "display_name": "Entra Without PKCE",
            "issuer": "https://login.microsoftonline.com/tenant-1/v2.0",
            "client_id": "client-1",
            "client_secret_env": "SURFSENSE_OIDC_ENTRA_SECRET",
            "use_pkce": False,
            "allowed_tenants": ["tenant-1"],
        },
        {
            "id": "entra-open-tenants",
            "kind": "entra_id",
            "display_name": "Entra Missing Tenant Allowlist",
            "issuer": "https://login.microsoftonline.com/common/v2.0",
            "client_id": "client-1",
            "allowed_tenants": [],
        },
        {
            "id": "form-post-provider",
            "kind": "adfs",
            "display_name": "ADFS Form Post",
            "issuer": "https://adfs.corp.example/adfs",
            "client_id": "client-1",
            "response_mode": "form_post",
        },
    ],
)
def test_oidc_provider_enforces_https_pkce_tenant_and_response_mode(
    tmp_path: Path, bad_provider: dict[str, object]
) -> None:
    """Invalid HTTPS, PKCE, Entra tenant allowlist, or response_mode fails closed."""
    providers_file = tmp_path / "auth-providers.json"
    providers_file.write_text(json.dumps({"oidc_providers": [bad_provider]}))

    with pytest.raises((ValidationError, ValueError)):
        load_auth_providers(providers_file, ca_bundle_dir=tmp_path / "certs")


def test_load_auth_providers_rejects_duplicate_ids_and_ca_path_traversal(
    tmp_path: Path,
) -> None:
    """Duplicate provider IDs and CA paths escaping ca_bundle_dir fail closed."""
    certs_dir = tmp_path / "certs"
    certs_dir.mkdir()
    outside_ca = tmp_path / "outside.pem"
    outside_ca.write_text("not inside certs_dir")

    dup_file = tmp_path / "dup.json"
    entry = {
        "id": "corp-sso",
        "kind": "adfs",
        "display_name": "Corp SSO",
        "issuer": "https://adfs.corp.example/adfs",
        "client_id": "client-1",
    }
    dup_file.write_text(json.dumps({"oidc_providers": [entry, entry]}))
    with pytest.raises((ValidationError, ValueError)):
        load_auth_providers(dup_file, ca_bundle_dir=certs_dir)

    escape_file = tmp_path / "escape.json"
    escape_file.write_text(
        json.dumps(
            {
                "oidc_providers": [
                    {
                        **entry,
                        "ca_bundle_path": str(certs_dir / ".." / "outside.pem"),
                    }
                ]
            }
        )
    )
    with pytest.raises((ValidationError, ValueError)):
        load_auth_providers(escape_file, ca_bundle_dir=certs_dir)
