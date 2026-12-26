"""Domain-separated HKDF-SHA256 internal service key shared by Python workers and Node sidecars."""

import base64
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from modules.auth.config import multiuser_enabled
from modules.auth.trusted_proxy import is_loopback_peer
from shared.config import get_storage_settings

INTERNAL_AUTH_HEADER = "X-SurfSense-Internal-Key"
_HKDF_SALT = b"surfsense-local-hkdf-v1"
_HKDF_INFO = b"surfsense-internal-api-key-v1"
_HKDF_LEN = 32
_ASCII_WHITESPACE = " \t\r\n"


class MissingInternalSecretError(RuntimeError):
    """Raised in multi-user mode when the install secret is absent or blank."""


def _trim_ascii_secret(raw: str) -> str:
    return raw.strip(_ASCII_WHITESPACE)


def derive_internal_api_key(secret: str) -> str:
    cleaned = _trim_ascii_secret(secret)
    if not cleaned:
        raise MissingInternalSecretError("Install secret must not be empty.")
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=_HKDF_LEN,
        salt=_HKDF_SALT,
        info=_HKDF_INFO,
    ).derive(cleaned.encode("utf-8"))
    return base64.urlsafe_b64encode(derived).rstrip(b"=").decode("ascii")


def _read_existing_secret_readonly() -> str | None:
    """Read install secret without ever creating or writing data_dir/secret."""
    env_secret = _trim_ascii_secret(os.environ.get("SURFSENSE_LOCAL_SECRET", ""))
    if env_secret:
        return env_secret
    if not multiuser_enabled():
        return None
    secret_path = get_storage_settings().data_dir / "secret"
    if not secret_path.is_file():
        return None
    try:
        file_secret = _trim_ascii_secret(secret_path.read_text(encoding="utf-8"))
    except OSError:
        return None
    return file_secret or None


def internal_auth_headers() -> dict[str, str]:
    """Headers for worker-to-API loopback calls in multi-user mode; empty in single-user mode."""
    if not multiuser_enabled():
        return {}
    secret = _read_existing_secret_readonly()
    if secret is None:
        raise MissingInternalSecretError(
            "SURFSENSE_LOCAL_SECRET is required in multi-user mode."
        )
    return {INTERNAL_AUTH_HEADER: derive_internal_api_key(secret)}


def verify_internal_request(*, raw_peer: str | None, header_value: str | None) -> bool:
    """Verify loopback TCP peer and constant-time match of X-SurfSense-Internal-Key."""
    if not is_loopback_peer(raw_peer) or not header_value or len(header_value) > 256:
        return False
    try:
        provided_bytes = header_value.encode("ascii")
    except UnicodeEncodeError:
        return False
    secret = _read_existing_secret_readonly()
    if secret is None:
        return False
    expected_bytes = derive_internal_api_key(secret).encode("ascii")
    return hmac.compare_digest(provided_bytes, expected_bytes)
