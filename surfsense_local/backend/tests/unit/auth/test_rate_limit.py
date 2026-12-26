import pytest

from modules.auth.rate_limit import AuthRateLimiter, AuthRateLimitError

pytestmark = pytest.mark.unit


def test_layer2_pre_scrypt_reservation_nat_isolation_and_success_reset() -> None:
    """Layer 2 blocks the 6th concurrent or failed attempt per (IP, user) without locking NAT coworkers."""
    now = 1000.0
    limiter = AuthRateLimiter(
        window_seconds=60.0,
        max_ip_requests=30,
        max_account_failures=5,
        clock=lambda: now,
    )

    # 3 confirmed failures + 2 in-flight reservations exhaust the 5-slot budget for alice.
    for _ in range(3):
        with limiter.reserve_credential_check("203.0.113.10", "alice") as ticket:
            ticket.fail()

    in_flight_1 = limiter.reserve_credential_check("203.0.113.10", "alice")
    in_flight_2 = limiter.reserve_credential_check("203.0.113.10", "alice")
    with in_flight_1, in_flight_2:
        with pytest.raises(AuthRateLimitError) as blocked:
            limiter.reserve_credential_check("203.0.113.10", "alice")
        assert blocked.value.retry_after == 60

        # Same NAT IP, different coworker username still succeeds!
        with limiter.reserve_credential_check("203.0.113.10", "bob") as bob_ticket:
            bob_ticket.succeed()

        # Aborting in_flight_2 (e.g. ScryptLimiter 503) releases its reservation without recording a failure.
        in_flight_2.abort()
        # Succeeding in_flight_1 clears alice's failure bucket completely.
        in_flight_1.succeed()

    # Alice can now attempt again cleanly.
    with limiter.reserve_credential_check("203.0.113.10", "alice") as after_reset:
        after_reset.succeed()


def test_rate_limiter_never_evicts_unexpired_buckets_when_full() -> None:
    """Full Layer 1 or Layer 2 maps sweep expired entries and fail closed rather than evicting active penalties."""
    now = 500.0
    limiter = AuthRateLimiter(
        window_seconds=60.0,
        max_ip_requests=30,
        max_account_failures=2,
        max_ip_keys=2,
        max_account_keys=2,
        clock=lambda: now,
    )

    # Fill Layer 2 capacity (2 distinct accounts) with active failures.
    for user in ("victim1", "victim2"):
        for _ in range(2):
            with limiter.reserve_credential_check("198.51.100.1", user) as ticket:
                ticket.fail()

    # Attacker flooding a 3rd username cannot evict victim1 or victim2; fails closed instead.
    with pytest.raises(AuthRateLimitError):
        limiter.reserve_credential_check("198.51.100.1", "spray-user-3")

    # victim1 remains locked out.
    with pytest.raises(AuthRateLimitError):
        limiter.reserve_credential_check("198.51.100.1", "victim1")

    # Fill Layer 1 IP capacity (198.51.100.1 is already 1; add 198.51.100.2 as 2nd).
    limiter.admit_ip_only("198.51.100.2")
    with pytest.raises(AuthRateLimitError):
        limiter.admit_ip_only("198.51.100.3")

    # Advance past the 60s window: expired entries are swept and new keys are admitted again.
    now += 61.0
    limiter.admit_ip_only("198.51.100.3")
    with limiter.reserve_credential_check("198.51.100.1", "victim1") as recovered:
        recovered.succeed()
