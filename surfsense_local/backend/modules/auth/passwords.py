"""Self-describing scrypt$v1 password hashing with constant-cost dummy verification."""

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import threading
from dataclasses import dataclass

import anyio

from modules.auth.scrypt_limiter import ScryptLimiter

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 1024

DEFAULT_N = 1 << 17
DEFAULT_R = 8
DEFAULT_P = 1
DEFAULT_DKLEN = 32
DEFAULT_SALT_BYTES = 16
MAXMEM_BYTES = 256 * 1024 * 1024

_MIN_N = 1 << 14
_MAX_N = 1 << 18
_MIN_R = 1
_MAX_R = 16
_MIN_P = 1
_MAX_P = 4
_MIN_SALT_BYTES = 16
_MAX_SALT_BYTES = 64
_MIN_DK_BYTES = 32
_MAX_DK_BYTES = 64

_PARAMS_RE = re.compile(r"^n=([0-9]+),r=([0-9]+),p=([0-9]+)$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

_dummy_lock = threading.Lock()
_dummy_hash_cache: str | None = None


class PasswordPolicyError(ValueError):
    """Raised when a password violates length requirements."""


@dataclass(frozen=True)
class _ParsedScryptHash:
    n: int
    r: int
    p: int
    salt: bytes
    dk: bytes


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes | None:
    if not encoded or not _B64URL_RE.fullmatch(encoded) or len(encoded) % 4 == 1:
        return None
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(encoded + padding)
    except (binascii.Error, ValueError):
        return None
    return decoded if _b64url_encode(decoded) == encoded else None


def _parse_hash(stored_hash: str) -> _ParsedScryptHash | None:
    parts = stored_hash.split("$")
    if len(parts) != 5 or parts[0] != "scrypt" or parts[1] != "v1":
        return None
    match = _PARAMS_RE.fullmatch(parts[2])
    if match is None:
        return None
    n, r, p = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if (
        n < _MIN_N
        or n > _MAX_N
        or (n & (n - 1)) != 0
        or not (_MIN_R <= r <= _MAX_R)
        or not (_MIN_P <= p <= _MAX_P)
        or 128 * n * r * p > MAXMEM_BYTES
    ):
        return None
    salt = _b64url_decode(parts[3])
    dk = _b64url_decode(parts[4])
    if (
        salt is None
        or dk is None
        or not (_MIN_SALT_BYTES <= len(salt) <= _MAX_SALT_BYTES)
        or not (_MIN_DK_BYTES <= len(dk) <= _MAX_DK_BYTES)
    ):
        return None
    return _ParsedScryptHash(n=n, r=r, p=p, salt=salt, dk=dk)


def is_valid_password_hash(stored_hash: str | None) -> bool:
    return stored_hash is not None and _parse_hash(stored_hash) is not None


def validate_password_bounds(password: str) -> None:
    if not (MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH):
        raise PasswordPolicyError(
            f"Password must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH} characters."
        )


def hash_password_sync(password: str) -> str:
    validate_password_bounds(password)
    salt = secrets.token_bytes(DEFAULT_SALT_BYTES)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=DEFAULT_N,
        r=DEFAULT_R,
        p=DEFAULT_P,
        maxmem=MAXMEM_BYTES,
        dklen=DEFAULT_DKLEN,
    )
    return (
        f"scrypt$v1$n={DEFAULT_N},r={DEFAULT_R},p={DEFAULT_P}"
        f"${_b64url_encode(salt)}${_b64url_encode(dk)}"
    )


def _dummy_parsed_hash() -> _ParsedScryptHash:
    global _dummy_hash_cache
    with _dummy_lock:
        if _dummy_hash_cache is None:
            _dummy_hash_cache = hash_password_sync(secrets.token_urlsafe(24))
        parsed = _parse_hash(_dummy_hash_cache)
        if parsed is None:  # pragma: no cover - invariant
            raise RuntimeError("Invalid dummy password hash")
        return parsed


def verify_password_sync(password: str, stored_hash: str | None) -> bool:
    # Clamp oversized inputs before UTF-8 allocation while still burning dummy scrypt cost.
    bounded = password[:MAX_PASSWORD_LENGTH]
    within_bounds = len(password) <= MAX_PASSWORD_LENGTH
    parsed = _parse_hash(stored_hash) if stored_hash is not None else None
    using_dummy = parsed is None
    target = _dummy_parsed_hash() if parsed is None else parsed

    derived = hashlib.scrypt(
        bounded.encode("utf-8"),
        salt=target.salt,
        n=target.n,
        r=target.r,
        p=target.p,
        maxmem=MAXMEM_BYTES,
        dklen=len(target.dk),
    )
    matched = hmac.compare_digest(derived, target.dk)
    return bool(matched and within_bounds and not using_dummy)


async def hash_password_async(password: str, limiter: ScryptLimiter) -> str:
    validate_password_bounds(password)
    async with limiter.slot():
        # Wait for the worker thread to free its scrypt buffer before releasing the slot.
        return await anyio.to_thread.run_sync(
            hash_password_sync, password, abandon_on_cancel=False
        )


async def verify_password_async(
    password: str, stored_hash: str | None, limiter: ScryptLimiter
) -> bool:
    async with limiter.slot():
        return await anyio.to_thread.run_sync(
            verify_password_sync, password, stored_hash, abandon_on_cancel=False
        )
