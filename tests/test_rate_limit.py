import asyncio

from nexbackend.security.rate_limit import MemoryRateLimiter


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


def hit(limiter, key="1.2.3.4"):
    return asyncio.run(limiter.hit(key))


def test_allows_up_to_limit_then_blocks_with_retry_after():
    clock = Clock(1000.0)  # 40s into a 60s window
    limiter = MemoryRateLimiter(3, 60, clock=clock)
    results = [hit(limiter) for _ in range(4)]
    assert [r.allowed for r in results] == [True, True, True, False]
    assert results[-1].retry_after == 20
    assert results[0].remaining == 2


def test_clients_are_limited_independently():
    limiter = MemoryRateLimiter(1, 60, clock=Clock(1000.0))
    assert hit(limiter, "a").allowed
    assert not hit(limiter, "a").allowed
    assert hit(limiter, "b").allowed


def test_window_slides_instead_of_resetting_abruptly():
    clock = Clock(1000.0)
    limiter = MemoryRateLimiter(3, 60, clock=clock)
    for _ in range(3):
        hit(limiter)
    clock.now = 1020.0  # new window, but the previous one still counts fully
    assert not hit(limiter).allowed
    clock.now = 1021.0  # the previous window's weight has started to fade
    assert hit(limiter).allowed


def test_full_reset_after_two_windows():
    clock = Clock(1000.0)
    limiter = MemoryRateLimiter(2, 60, clock=clock)
    hit(limiter), hit(limiter)
    assert not hit(limiter).allowed
    clock.now = 1200.0
    assert hit(limiter).allowed


def test_memory_is_bounded():
    clock = Clock(1000.0)
    limiter = MemoryRateLimiter(5, 60, max_keys=100, clock=clock)
    for i in range(1000):
        hit(limiter, f"client-{i}")
    assert len(limiter._data) <= 100


def test_is_blocked_reflects_limit_without_counting_as_a_hit():
    clock = Clock(1000.0)
    limiter = MemoryRateLimiter(3, 60, clock=clock)
    assert not limiter.is_blocked("1.2.3.4")
    for _ in range(3):
        hit(limiter)
    assert limiter.is_blocked("1.2.3.4")
    assert limiter.is_blocked("1.2.3.4")  # peeking repeatedly changes nothing
    assert not limiter.is_blocked("other")
    clock.now = 1200.0
    assert not limiter.is_blocked("1.2.3.4")


def test_connection_limiter_caps_and_releases():
    from nexbackend.security.rate_limit import ConnectionLimiter

    limiter = ConnectionLimiter(2)
    assert limiter.acquire("a") and limiter.acquire("a")
    assert not limiter.acquire("a")
    assert limiter.acquire("b")
    limiter.release("a")
    assert limiter.acquire("a")
    for _ in range(5):
        limiter.release("b")  # extra releases never go negative
    assert limiter.acquire("b") and limiter.acquire("b") and not limiter.acquire("b")
