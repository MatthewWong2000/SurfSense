from pathlib import Path
from unittest.mock import patch

import pytest

from api.config import get_settings
from modules.auth.config import get_auth_settings
from modules.auth.internal_auth import (
    INTERNAL_AUTH_HEADER,
    MissingInternalSecretError,
    derive_internal_api_key,
    internal_auth_headers,
    verify_internal_request,
)
from modules.auth.trusted_proxy import (
    is_loopback_peer,
    resolve_trusted_request,
    verify_same_origin,
)
from modules.plugins.bundles.runner.plugin_environment import plugin_environment
from modules.runtime_packs.office.soffice.environment import office_environment
from worker.document_script.child_environment import child_environment

pytestmark = pytest.mark.unit

GOLDEN_SECRET = "test-secret-0123456789abcdef"
GOLDEN_INTERNAL_KEY = "BilTD8LMkO-xG5QDL9pOKCO_xfu7hACsTh8ANI_ADnY"


def test_trusted_proxy_ignores_forged_headers_from_non_loopback_peers() -> None:
    """Only loopback TCP peers (container Caddy) may supply X-Forwarded-For or X-Forwarded-Proto."""
    assert is_loopback_peer("127.0.0.1") is True
    assert is_loopback_peer("::1") is True
    assert is_loopback_peer("198.51.100.77") is False
    assert is_loopback_peer(None) is False

    forged = resolve_trusted_request(
        raw_peer="198.51.100.77",
        url_scheme="http",
        headers={
            "host": "surfsense.example.com",
            "x-forwarded-for": "1.2.3.4, 10.0.0.1",
            "x-forwarded-proto": "https",
        },
    )
    assert forged.client_ip == "198.51.100.77"
    assert forged.scheme == "http"
    assert forged.is_https is False

    from_caddy = resolve_trusted_request(
        raw_peer="127.0.0.1",
        url_scheme="http",
        headers={
            "host": "surfsense.example.com:4943",
            "x-forwarded-for": "1.1.1.1, 192.168.1.42",
            "x-forwarded-proto": "https",
        },
    )
    assert from_caddy.client_ip == "192.168.1.42"
    assert from_caddy.scheme == "https"
    assert from_caddy.is_https is True


@pytest.mark.parametrize(
    ("origin", "host", "raw_peer", "xfp", "expected"),
    [
        ("http://localhost:4929", "localhost:4929", "127.0.0.1", "http", True),
        ("http://localhost", "localhost:80", "127.0.0.1", "http", True),
        ("https://surfsense.lan", "surfsense.lan:443", "127.0.0.1", "https", True),
        ("https://[::1]:4943", "[::1]:4943", "::1", "https", True),
        # Missing, null, malformed, userinfo, path, cross-scheme, cross-port, cross-host
        (None, "localhost:4929", "127.0.0.1", "http", False),
        ("", "localhost:4929", "127.0.0.1", "http", False),
        ("null", "localhost:4929", "127.0.0.1", "http", False),
        ("NULL", "localhost:4929", "127.0.0.1", "http", False),
        ("http://user@localhost:4929", "localhost:4929", "127.0.0.1", "http", False),
        ("http://localhost:4929/extra", "localhost:4929", "127.0.0.1", "http", False),
        ("http://localhost:4929?x=1", "localhost:4929", "127.0.0.1", "http", False),
        ("http://surfsense.lan", "surfsense.lan", "127.0.0.1", "https", False),
        ("http://localhost:3000", "localhost:4929", "127.0.0.1", "http", False),
        ("https://evil.example", "surfsense.lan", "127.0.0.1", "https", False),
        # Forged X-Forwarded-Proto from non-loopback peer cannot make https Origin pass on plain http
        ("https://surfsense.lan", "surfsense.lan", "198.51.100.5", "https", False),
    ],
)
def test_verify_same_origin_enforces_full_scheme_hostname_and_normalized_port(
    origin: str | None,
    host: str,
    raw_peer: str,
    xfp: str,
    expected: bool,
) -> None:
    """State-changing requests must carry a valid Origin matching trusted scheme, hostname, and normalized port."""
    headers: dict[str, str] = {"host": host, "x-forwarded-proto": xfp}
    if origin is not None:
        headers["origin"] = origin
    assert (
        verify_same_origin(raw_peer=raw_peer, url_scheme="http", headers=headers)
        is expected
    )


def test_hkdf_cross_language_golden_vector_ascii_trim_and_fail_closed_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HKDF-SHA256 matches the Node golden vector, strips ASCII whitespace only, and fails closed without auto-creating secrets."""
    assert derive_internal_api_key(GOLDEN_SECRET) == GOLDEN_INTERNAL_KEY
    assert derive_internal_api_key(f" \t{GOLDEN_SECRET}\r\n ") == GOLDEN_INTERNAL_KEY
    # Non-ASCII NBSP (\u00a0) is NOT stripped so Python and Node stay byte-identical.
    assert derive_internal_api_key(f"\u00a0{GOLDEN_SECRET}") != GOLDEN_INTERNAL_KEY

    # Single-user mode with unset SURFSENSE_LOCAL_SECRET returns {} without touching data_dir/secret.
    monkeypatch.setattr(get_settings(), "runtime", None)
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "off")
    monkeypatch.delenv("SURFSENSE_LOCAL_SECRET", raising=False)
    secret_file = tmp_path / "secret"
    assert not secret_file.exists()
    assert internal_auth_headers() == {}
    assert not secret_file.exists()

    # Multi-user mode with missing env AND missing file fails closed without creating data_dir/secret!
    monkeypatch.setattr(get_settings(), "runtime", "docker")
    monkeypatch.setattr(get_auth_settings(), "auth_mode", "multiuser")
    with pytest.raises(MissingInternalSecretError):
        internal_auth_headers()
    assert not secret_file.exists()
    assert (
        verify_internal_request(raw_peer="127.0.0.1", header_value=GOLDEN_INTERNAL_KEY)
        is False
    )
    assert not secret_file.exists()

    # Once SURFSENSE_LOCAL_SECRET is set, only loopback + derived key passes; raw secret is rejected.
    monkeypatch.setenv("SURFSENSE_LOCAL_SECRET", GOLDEN_SECRET)
    assert internal_auth_headers() == {INTERNAL_AUTH_HEADER: GOLDEN_INTERNAL_KEY}
    assert (
        verify_internal_request(raw_peer="127.0.0.1", header_value=GOLDEN_INTERNAL_KEY)
        is True
    )
    assert (
        verify_internal_request(raw_peer="127.0.0.1", header_value=GOLDEN_SECRET)
        is False
    )
    assert (
        verify_internal_request(
            raw_peer="198.51.100.9", header_value=GOLDEN_INTERNAL_KEY
        )
        is False
    )


def test_uvicorn_serve_disables_proxy_headers_and_subprocesses_strip_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """api.server.serve passes proxy_headers=False and untrusted child environments exclude secrets."""
    import api.server as api_server

    with (
        patch.object(api_server, "create_app", return_value="fake-app"),
        patch.object(api_server.uvicorn, "run") as spy_uvicorn,
    ):
        api_server.serve()
        assert spy_uvicorn.call_count == 1
        assert spy_uvicorn.call_args.kwargs.get("proxy_headers") is False

    from types import SimpleNamespace

    monkeypatch.setenv("SURFSENSE_LOCAL_SECRET", GOLDEN_SECRET)
    monkeypatch.setenv(INTERNAL_AUTH_HEADER, GOLDEN_INTERNAL_KEY)
    fake_run = SimpleNamespace(id=1, workspace_id=1, plugin_id="sample")
    for env_map in (
        child_environment(tmp_path, {}),
        plugin_environment(fake_run),  # type: ignore[arg-type]
        office_environment(tmp_path),
    ):
        assert "SURFSENSE_LOCAL_SECRET" not in env_map
        assert INTERNAL_AUTH_HEADER not in env_map
