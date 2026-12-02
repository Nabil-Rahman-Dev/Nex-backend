import pytest

from nexbackend.balancing import Backend, create_balancer


def make(n=3, weights=None):
    weights = weights or [1] * n
    return [Backend(name=f"b{i}", host="127.0.0.1", port=5000 + i, weight=w) for i, w in enumerate(weights)]


def picks(balancer, count, ip=None):
    return [balancer.select(ip).name for _ in range(count)]


def test_round_robin_cycles_through_backends():
    lb = create_balancer("round_robin", make(3))
    assert picks(lb, 6) == ["b0", "b1", "b2", "b0", "b1", "b2"]


def test_round_robin_skips_unhealthy_and_disabled():
    backends = make(4)
    backends[1].healthy = False
    backends[2].enabled = False
    lb = create_balancer("round_robin", backends)
    assert set(picks(lb, 8)) == {"b0", "b3"}


def test_round_robin_returns_none_when_nothing_available():
    backends = make(2)
    for b in backends:
        b.healthy = False
    assert create_balancer("round_robin", backends).select() is None


def test_weighted_matches_nginx_smooth_sequence():
    lb = create_balancer("weighted_round_robin", make(3, [5, 1, 1]))
    assert picks(lb, 7) == ["b0", "b0", "b1", "b0", "b2", "b0", "b0"]


def test_weighted_distribution_over_many_requests():
    lb = create_balancer("weighted_round_robin", make(3, [3, 2, 1]))
    sample = picks(lb, 600)
    assert (sample.count("b0"), sample.count("b1"), sample.count("b2")) == (300, 200, 100)


def test_weighted_ignores_unhealthy_backend():
    backends = make(2, [10, 1])
    backends[0].healthy = False
    lb = create_balancer("weighted_round_robin", backends)
    assert set(picks(lb, 5)) == {"b1"}


def test_least_connections_prefers_idle_backend():
    backends = make(3)
    lb = create_balancer("least_connections", backends)
    lb.acquire(backends[0])
    lb.acquire(backends[0])
    lb.acquire(backends[1])
    assert lb.select().name == "b2"
    lb.release(backends[0])
    lb.release(backends[0])
    assert lb.select().name == "b0"


def test_least_connections_accounts_for_weight():
    backends = make(2, [4, 1])
    lb = create_balancer("least_connections", backends)
    for _ in range(3):
        lb.acquire(backends[0])  # 3/4 = 0.75 per unit of weight
    lb.acquire(backends[1])  # 1/1 = 1.0
    assert lb.select().name == "b0"


def test_release_never_goes_negative():
    backends = make(1)
    lb = create_balancer("least_connections", backends)
    lb.release(backends[0])
    assert backends[0].active_connections == 0


def test_ip_hash_is_sticky_per_client():
    lb = create_balancer("ip_hash", make(4))
    first = lb.select("203.0.113.7").name
    assert all(lb.select("203.0.113.7").name == first for _ in range(25))


def test_ip_hash_groups_ipv4_by_slash_24():
    lb = create_balancer("ip_hash", make(4))
    assert lb.select("198.51.100.1").name == lb.select("198.51.100.250").name


def test_ip_hash_spreads_different_clients():
    lb = create_balancer("ip_hash", make(3))
    used = {lb.select(f"10.{i}.0.1").name for i in range(60)}
    assert len(used) > 1


def test_ip_hash_fails_over_and_returns_when_recovered():
    backends = make(3)
    lb = create_balancer("ip_hash", backends)
    original = lb.select("192.0.2.10")
    original.healthy = False
    fallback = lb.select("192.0.2.10")
    assert fallback is not None and fallback is not original
    original.healthy = True
    assert lb.select("192.0.2.10") is original


@pytest.mark.parametrize("algorithm", ["round_robin", "weighted_round_robin", "least_connections", "ip_hash"])
def test_exclude_removes_backend_from_selection(algorithm):
    backends = make(2)
    lb = create_balancer(algorithm, backends)
    for _ in range(5):
        assert lb.select("1.2.3.4", exclude=[backends[0]]) is backends[1]
    assert lb.select("1.2.3.4", exclude=backends) is None


@pytest.mark.parametrize("algorithm", ["round_robin", "weighted_round_robin", "least_connections", "ip_hash"])
def test_failover_disabled_keeps_routing_to_unhealthy(algorithm):
    backends = make(2)
    backends[0].healthy = backends[1].healthy = False
    lb = create_balancer(algorithm, backends, health_aware=False)
    assert lb.select("1.2.3.4") is not None


def test_unknown_algorithm_rejected():
    with pytest.raises(ValueError):
        create_balancer("random", make(1))


def test_record_probe_requires_thresholds_both_ways():
    b = Backend("x", "127.0.0.1", 1)
    assert b.record_probe(False, 3, 2, "boom") is None
    assert b.record_probe(False, 3, 2, "boom") is None
    assert b.healthy
    assert b.record_probe(False, 3, 2, "boom") is False
    assert not b.healthy and b.last_error == "boom"
    assert b.record_probe(True, 3, 2) is None
    assert not b.healthy
    assert b.record_probe(True, 3, 2) is True
    assert b.healthy and b.last_error is None


def test_a_single_success_resets_the_failure_streak():
    b = Backend("x", "127.0.0.1", 1)
    b.record_probe(False, 3, 1)
    b.record_probe(False, 3, 1)
    b.record_probe(True, 3, 1)
    b.record_probe(False, 3, 1)
    assert b.healthy


def test_authority_brackets_ipv6():
    assert Backend("x", "::1", 80).authority == "[::1]:80"
    assert Backend("x", "10.0.0.1", 80).authority == "10.0.0.1:80"
