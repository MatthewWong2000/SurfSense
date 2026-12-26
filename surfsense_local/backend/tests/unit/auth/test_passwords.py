import asyncio
import base64
import hashlib
from unittest.mock import patch

import pytest

from modules.auth.passwords import (
    MAXMEM_BYTES,
    PasswordPolicyError,
    hash_password_async,
    hash_password_sync,
    is_valid_password_hash,
    verify_password_async,
    verify_password_sync,
)
from modules.auth.scrypt_limiter import ScryptLimiter, ScryptOverloadedError

pytestmark = pytest.mark.unit


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_scrypt_v1_round_trip_and_password_length_bounds() -> None:
    """scrypt$v1 hashes verify matching passwords, reject wrong ones, and enforce 8..1024 length."""
    encoded = hash_password_sync("correct-horse-battery")
    assert encoded.startswith("scrypt$v1$n=131072,r=8,p=1$")
    assert is_valid_password_hash(encoded) is True
    assert verify_password_sync("correct-horse-battery", encoded) is True
    assert verify_password_sync("wrong-horse-battery", encoded) is False

    with pytest.raises(PasswordPolicyError):
        hash_password_sync("short7!")
    with pytest.raises(PasswordPolicyError):
        hash_password_sync("x" * 1025)
    assert verify_password_sync("x" * 1025, encoded) is False


@pytest.mark.parametrize(
    "tampered",
    [
        "scrypt$v2$n=131072,r=8,p=1$" + _b64(b"s" * 16) + "$" + _b64(b"d" * 32),
        # Non-power-of-two N
        "scrypt$v1$n=100000,r=8,p=1$" + _b64(b"s" * 16) + "$" + _b64(b"d" * 32),
        # Exceeds MAXMEM_BYTES (128 * 262144 * 16 * 1 = 512 MiB > 256 MiB)
        "scrypt$v1$n=262144,r=16,p=1$" + _b64(b"s" * 16) + "$" + _b64(b"d" * 32),
        # N below floor 2**14
        "scrypt$v1$n=4096,r=8,p=1$" + _b64(b"s" * 16) + "$" + _b64(b"d" * 32),
        # Invalid r / p
        "scrypt$v1$n=131072,r=0,p=1$" + _b64(b"s" * 16) + "$" + _b64(b"d" * 32),
        "scrypt$v1$n=131072,r=8,p=9$" + _b64(b"s" * 16) + "$" + _b64(b"d" * 32),
        # Short salt (<16 bytes) and short dk (<32 bytes)
        "scrypt$v1$n=131072,r=8,p=1$" + _b64(b"s" * 8) + "$" + _b64(b"d" * 32),
        "scrypt$v1$n=131072,r=8,p=1$" + _b64(b"s" * 16) + "$" + _b64(b"d" * 16),
    ],
)
def test_tampered_hash_parameters_are_rejected_before_running_tampered_scrypt(
    tampered: str,
) -> None:
    """Out-of-range or malformed DB hashes never pass tampered N/r/p into hashlib.scrypt."""
    assert is_valid_password_hash(tampered) is False

    calls: list[tuple[int, int, int, int]] = []
    real_scrypt = hashlib.scrypt

    def spy_scrypt(*args: object, **kwargs: object) -> bytes:
        n = int(kwargs["n"])  # type: ignore[arg-type]
        r = int(kwargs["r"])  # type: ignore[arg-type]
        p = int(kwargs["p"])  # type: ignore[arg-type]
        maxmem = int(kwargs["maxmem"])  # type: ignore[arg-type]
        calls.append((n, r, p, maxmem))
        return real_scrypt(*args, **kwargs)  # type: ignore[arg-type]

    # Warm dummy hash once before spying so we observe only the verification call.
    verify_password_sync("candidate-password", None)
    calls.clear()

    with patch("modules.auth.passwords.hashlib.scrypt", side_effect=spy_scrypt):
        assert verify_password_sync("candidate-password", tampered) is False
        assert verify_password_sync("candidate-password", None) is False

    # Both calls ran dummy scrypt with safe default parameters and explicit maxmem.
    assert calls == [
        (131072, 8, 1, MAXMEM_BYTES),
        (131072, 8, 1, MAXMEM_BYTES),
    ]


async def test_scrypt_limiter_bounds_concurrency_queue_and_cancellation() -> None:
    """ScryptLimiter caps active slots, rejects overflow/timeouts, and holds slots until threads finish."""
    limiter = ScryptLimiter(max_concurrent=1, max_waiting=1, acquire_timeout=0.08)
    release_first = asyncio.Event()
    first_entered = asyncio.Event()

    async def hold_first() -> None:
        async with limiter.slot():
            first_entered.set()
            await release_first.wait()

    task1 = asyncio.create_task(hold_first())
    await first_entered.wait()

    # Second caller occupies the single waiting slot and times out cleanly.
    with pytest.raises(ScryptOverloadedError) as timeout_exc:
        async with limiter.slot():
            pass
    assert timeout_exc.value.retry_after >= 1

    # Occupy the 1 waiting slot again so a 3rd concurrent caller hits max_waiting immediately.
    waiter_started = asyncio.Event()

    async def waiting_caller() -> None:
        waiter_started.set()
        async with limiter.slot():
            pass

    task2 = asyncio.create_task(waiting_caller())
    await waiter_started.wait()
    await asyncio.sleep(0.01)

    with pytest.raises(ScryptOverloadedError):
        async with limiter.slot():
            pass

    release_first.set()
    await asyncio.gather(task1, task2)

    # Async password hashing/verification works through limiter with abandon_on_cancel=False.
    fresh_limiter = ScryptLimiter(max_concurrent=2, max_waiting=4, acquire_timeout=2.0)
    with patch(
        "modules.auth.passwords.anyio.to_thread.run_sync",
        wraps=__import__("anyio").to_thread.run_sync,
    ) as spy_run_sync:
        hashed = await hash_password_async("another-valid-password", fresh_limiter)
        assert await verify_password_async(
            "another-valid-password", hashed, fresh_limiter
        )
        for call in spy_run_sync.call_args_list:
            assert call.kwargs.get("abandon_on_cancel") is False
