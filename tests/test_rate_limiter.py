"""Unit tests for the per-department sliding-window rate limiter."""

import pytest

from ai_gateway.rate_limiter import SlidingWindowRateLimiter


def test_sliding_window_blocks_after_limit_and_recovers() -> None:
    current_time = [100.0]
    limiter = SlidingWindowRateLimiter(
        max_requests=3,
        window_seconds=60,
        clock=lambda: current_time[0],
    )

    first = limiter.check_and_record("finance")
    second = limiter.check_and_record("finance")
    third = limiter.check_and_record("finance")
    fourth = limiter.check_and_record("finance")

    assert (first.allowed, first.remaining) == (True, 2)
    assert (second.allowed, second.remaining) == (True, 1)
    assert (third.allowed, third.remaining) == (True, 0)
    assert fourth.allowed is False
    assert fourth.remaining == 0
    assert fourth.retry_after_seconds == 60

    # Advance clock past the 60s window; quota should replenish.
    current_time[0] = 161.0
    fifth = limiter.check_and_record("finance")
    assert fifth.allowed is True
    assert fifth.remaining == 2


def test_rate_limits_are_isolated_per_department() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60, clock=lambda: 50.0)

    assert limiter.check_and_record("finance").allowed is True
    assert limiter.check_and_record("finance").allowed is True
    assert limiter.check_and_record("finance").allowed is False

    # Different department retains its own full quota.
    eng_first = limiter.check_and_record("engineering")
    assert eng_first.allowed is True
    assert eng_first.remaining == 1


def test_invalid_limiter_configuration_raises() -> None:
    with pytest.raises(ValueError, match="max_requests"):
        SlidingWindowRateLimiter(max_requests=0, window_seconds=60)
    with pytest.raises(ValueError, match="window_seconds"):
        SlidingWindowRateLimiter(max_requests=5, window_seconds=0)
