import asyncio
from types import SimpleNamespace

from nexbackend.balancing import Backend
from nexbackend.monitoring.health import HealthMonitor


def config(**kw):
    values = dict(enabled=True, path="/health", interval=0.05, timeout=0.2, unhealthy_threshold=2, healthy_threshold=2)
    values.update(kw)
    return SimpleNamespace(**values)


def make(names=("a", "b")):
    return [Backend(n, "127.0.0.1", 5000 + i) for i, n in enumerate(names)]


def test_backend_removed_after_threshold_and_recovered_after_threshold():
    backends = make()
    up = {"a": True, "b": True}

    async def probe(backend):
        return up[backend.name]

    async def scenario():
        monitor = HealthMonitor(backends, config(), probe)
        await monitor.check_all()
        assert all(b.healthy for b in backends)
        up["a"] = False
        await monitor.check_all()
        assert backends[0].healthy  # one failure is not enough
        await monitor.check_all()
        assert not backends[0].healthy and backends[1].healthy
        up["a"] = True
        await monitor.check_all()
        assert not backends[0].healthy  # needs two successes
        await monitor.check_all()
        assert backends[0].healthy

    asyncio.run(scenario())


def test_initial_check_marks_dead_backends_immediately():
    backends = make()

    async def probe(backend):
        return backend.name == "b"

    async def scenario():
        await HealthMonitor(backends, config(), probe).check_all(initial=True)

    asyncio.run(scenario())
    assert [b.healthy for b in backends] == [False, True]


def test_probe_exceptions_count_as_failures_and_never_crash_the_monitor():
    backends = make(("a",))

    async def probe(backend):
        raise RuntimeError("boom")

    async def scenario():
        monitor = HealthMonitor(backends, config(unhealthy_threshold=1), probe)
        await monitor.check_all()

    asyncio.run(scenario())
    assert not backends[0].healthy


def test_slow_probe_times_out():
    backends = make(("a",))

    async def probe(backend):
        await asyncio.sleep(5)
        return True

    async def scenario():
        monitor = HealthMonitor(backends, config(timeout=0.05, unhealthy_threshold=1), probe)
        await asyncio.wait_for(monitor.check_all(), 3)

    asyncio.run(scenario())
    assert not backends[0].healthy


def test_disabled_backends_are_not_probed():
    backends = make()
    backends[1].enabled = False
    probed = []

    async def probe(backend):
        probed.append(backend.name)
        return True

    asyncio.run(HealthMonitor(backends, config(), probe).check_all())
    assert probed == ["a"]


def test_background_loop_detects_failure_and_stops_cleanly():
    backends = make(("a",))
    state = {"up": True}

    async def probe(backend):
        return state["up"]

    async def scenario():
        monitor = HealthMonitor(backends, config(interval=0.05, timeout=0.05, unhealthy_threshold=1), probe)
        await monitor.start()
        state["up"] = False
        for _ in range(40):
            await asyncio.sleep(0.05)
            if not backends[0].healthy:
                break
        await monitor.stop()
        assert monitor._task is None

    asyncio.run(scenario())
    assert not backends[0].healthy
