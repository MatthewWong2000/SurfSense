"""Process-local dual-layer atomic sliding-window rate limiter for Uvicorn's single API process.

Layer 1 caps total scrypt-triggering admissions per trusted IP (NAT-friendly); Layer 2 caps
failures + in-flight reservations per (IP, normalized_username). Neither map ever evicts active
unexpired buckets; full maps fail closed after sweeping expired entries.
"""

import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field


class AuthRateLimitError(Exception):
    """Raised when an authentication bucket or its bounded table is saturated."""

    def __init__(self, retry_after: int) -> None:
        super().__init__("Too many authentication attempts; try again shortly.")
        self.retry_after = max(1, retry_after)


@dataclass
class _AccountBucket:
    failures: deque[float] = field(default_factory=deque)
    in_flight: int = 0


class AttemptTicket:
    """Pre-scrypt reservation that settles to success, failure, or aborted overload."""

    def __init__(self, limiter: "AuthRateLimiter", key: tuple[str, str]) -> None:
        self._limiter = limiter
        self._key = key
        self._settled = False

    def succeed(self) -> None:
        if not self._settled:
            self._settled = True
            self._limiter._settle(self._key, outcome="success")

    def fail(self) -> None:
        if not self._settled:
            self._settled = True
            self._limiter._settle(self._key, outcome="failure")

    def abort(self) -> None:
        if not self._settled:
            self._settled = True
            self._limiter._settle(self._key, outcome="abort")

    def __enter__(self) -> "AttemptTicket":
        return self

    def __exit__(self, exc_type: object, _exc: object, _tb: object) -> None:
        if not self._settled:
            self.abort()


class AuthRateLimiter:
    """Atomic two-layer authentication rate limiter."""

    def __init__(
        self,
        *,
        window_seconds: float = 60.0,
        max_ip_requests: int = 30,
        max_account_failures: int = 5,
        max_ip_keys: int = 4096,
        max_account_keys: int = 4096,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._window = window_seconds
        self._max_ip = max_ip_requests
        self._max_failures = max_account_failures
        self._max_ip_keys = max_ip_keys
        self._max_account_keys = max_account_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._ip_buckets: dict[str, deque[float]] = {}
        self._account_buckets: dict[tuple[str, str], _AccountBucket] = {}

    def admit_ip_only(self, client_ip: str) -> None:
        with self._lock:
            now = self._clock()
            self._check_ip_locked(client_ip, now)
            self._ip_buckets.setdefault(client_ip, deque()).append(now)

    def reserve_credential_check(
        self, client_ip: str, normalized_username: str
    ) -> AttemptTicket:
        key = (client_ip, normalized_username)
        with self._lock:
            now = self._clock()
            acct = self._account_buckets.get(key)
            if acct is not None:
                self._prune_deque(acct.failures, now)
                if not acct.failures and acct.in_flight == 0:
                    del self._account_buckets[key]
                    acct = None
                elif len(acct.failures) + acct.in_flight >= self._max_failures:
                    oldest = acct.failures[0] if acct.failures else now
                    raise AuthRateLimitError(self._retry_after(oldest, now))

            if acct is None and len(self._account_buckets) >= self._max_account_keys:
                self._sweep_accounts_locked(now)
                if len(self._account_buckets) >= self._max_account_keys:
                    raise AuthRateLimitError(math.ceil(self._window))

            self._check_ip_locked(client_ip, now)

            self._ip_buckets.setdefault(client_ip, deque()).append(now)
            target = self._account_buckets.setdefault(key, _AccountBucket())
            target.in_flight += 1
            return AttemptTicket(self, key)

    def _check_ip_locked(self, client_ip: str, now: float) -> None:
        ip_q = self._ip_buckets.get(client_ip)
        if ip_q is not None:
            self._prune_deque(ip_q, now)
            if not ip_q:
                del self._ip_buckets[client_ip]
                ip_q = None
            elif len(ip_q) >= self._max_ip:
                raise AuthRateLimitError(self._retry_after(ip_q[0], now))

        if ip_q is None and len(self._ip_buckets) >= self._max_ip_keys:
            self._sweep_ips_locked(now)
            if len(self._ip_buckets) >= self._max_ip_keys:
                raise AuthRateLimitError(math.ceil(self._window))

    def _settle(self, key: tuple[str, str], *, outcome: str) -> None:
        with self._lock:
            now = self._clock()
            acct = self._account_buckets.get(key)
            if acct is None:
                return
            acct.in_flight = max(0, acct.in_flight - 1)
            if outcome == "success":
                if acct.in_flight == 0:
                    del self._account_buckets[key]
                else:
                    acct.failures.clear()
                return
            self._prune_deque(acct.failures, now)
            if outcome == "failure":
                acct.failures.append(now)
            elif not acct.failures and acct.in_flight == 0:
                del self._account_buckets[key]

    def _prune_deque(self, timestamps: deque[float], now: float) -> None:
        cutoff = now - self._window
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

    def _sweep_ips_locked(self, now: float) -> None:
        expired = [
            ip
            for ip, q in self._ip_buckets.items()
            if (self._prune_deque(q, now), not q)[1]
        ]
        for ip in expired:
            del self._ip_buckets[ip]

    def _sweep_accounts_locked(self, now: float) -> None:
        expired = [
            key
            for key, bucket in self._account_buckets.items()
            if (
                self._prune_deque(bucket.failures, now),
                not bucket.failures and bucket.in_flight == 0,
            )[1]
        ]
        for key in expired:
            del self._account_buckets[key]

    def _retry_after(self, oldest: float, now: float) -> int:
        return max(1, math.ceil((oldest + self._window) - now))
