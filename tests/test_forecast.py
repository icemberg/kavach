"""Predict CPU and memory exhaustion before the failure, and fix it before the crash."""
from __future__ import annotations

from kavach.detectors.base import ResourceBatch
from kavach.detectors.forecast import ExhaustionForecastDetector
from kavach.domain.models import ResourceSample


def smp(mem, cpu, t, mem_limit=512.0, cpu_limit=0.5, pod="cart-1"):
    return ResourceSample("shop", pod, 0.1, cpu_limit, 128.0, mem_limit, cpu, mem, 0, t, workload="cart")


def run(d, series):
    out = []
    for i, (mem, cpu) in enumerate(series):
        out = d.detect(ResourceBatch([smp(mem, cpu, i * 60.0)]))
    return out


def test_a_memory_leak_is_predicted_minutes_before_the_oom_kill():
    d = ExhaustionForecastDetector(repo=None)
    out = run(d, [(200, 0.1), (240, 0.1), (280, 0.1), (320, 0.1)])  # +40 MiB/min, 192 MiB left: ~5 min
    assert [s.label for s in out] == ["MemoryLimitSoon"]
    assert 4 <= out[0].evidence["minutes_to_limit"] <= 6 and out[0].evidence["used_ratio"] < 0.7


def test_flat_memory_and_a_finished_burst_are_not_predicted():
    d = ExhaustionForecastDetector(repo=None)
    assert run(d, [(300, 0.1)] * 5) == []
    d = ExhaustionForecastDetector(repo=None)
    assert run(d, [(200, 0.1), (300, 0.1), (400, 0.1), (400, 0.1)]) == []  # grew, then stopped: not "soon"


def test_cpu_held_at_the_limit_is_throttling():
    d = ExhaustionForecastDetector(repo=None)
    out = run(d, [(100, 0.2), (100, 0.47), (100, 0.48)])
    assert [s.label for s in out] == ["CPULimitSoon"]


def test_a_pod_without_limits_is_never_forecast():
    d = ExhaustionForecastDetector(repo=None)
    out = []
    for i, mem in enumerate((100, 200, 300, 400)):
        out = d.detect(ResourceBatch([smp(mem, 0.1, i * 60.0, mem_limit=0.0, cpu_limit=0.0)]))
    assert out == []


def test_predicted_memory_exhaustion_raises_the_limit_before_the_crash(cluster):
    from test_remediation_coverage import change, remedies
    from test_remediation_coverage import run as run_case

    from kavach.domain.models import Domain, Subject, SubjectKind

    r = run_case(cluster, "exhaustion_forecast", Domain.RESOURCE, Subject(SubjectKind.POD, "cart-1", "shop"),
                 "MemoryLimitSoon", {"resource": "memory", "workload": "cart", "minutes_to_limit": 5.0, "used_ratio": 0.62})
    assert remedies(r) == ["set_resource_limits"]
    assert "memory" in str(change(r, "Deployment")["spec"])


def test_predicted_cpu_throttling_of_a_server_adds_a_replica(cluster):
    from test_remediation_coverage import remedies
    from test_remediation_coverage import run as run_case

    from kavach.domain.models import Domain, Subject, SubjectKind

    r = run_case(cluster, "exhaustion_forecast", Domain.RESOURCE, Subject(SubjectKind.POD, "cart-1", "shop"),
                 "CPULimitSoon", {"resource": "cpu", "workload": "cart", "used_ratio": 0.95})
    assert remedies(r) == ["scale_deployment"]


def test_file_cache_near_the_limit_is_not_a_memory_risk_but_anonymous_memory_is():
    """Found live (console scene 4 with real SIE, 2026-12-03): 'diskfill' wrote 54 MB of files with a 32Mi
    memory limit. The file cache kept its working set at 90 % of the limit, MemoryNearLimit never stopped,
    and verification undid the correct disk fix. The kernel frees file cache on demand: only memory it
    cannot free (RSS) counts for "near the limit". A growing working set is still predicted (a /dev/shm
    leak is not in RSS, and it is never freed)."""
    def at(mem, rss, t):
        s = smp(mem, 0.0, t, mem_limit=32.0, cpu_limit=0.0)
        return ResourceSample(**{**s.__dict__, "memory_rss": rss})

    d = ExhaustionForecastDetector(repo=None)
    for i in range(4):  # flat working set at 94 %, almost all of it file cache
        out = d.detect(ResourceBatch([at(30.0, 0.4, i * 60.0)]))
    assert out == []
    d = ExhaustionForecastDetector(repo=None)
    for i in range(4):  # the same, but the memory cannot be freed
        out = d.detect(ResourceBatch([at(30.0, 29.5, i * 60.0)]))
    assert [s.label for s in out] == ["MemoryNearLimit"] and out[0].evidence["measure"] == "rss"
    d = ExhaustionForecastDetector(repo=None)
    for i, mem in enumerate((16.0, 20.0, 24.0, 28.0)):  # growing (a /dev/shm leak): RSS stays small
        out = d.detect(ResourceBatch([at(mem, 0.4, i * 60.0)]))
    assert [s.label for s in out] == ["MemoryLimitSoon"]
    d = ExhaustionForecastDetector(repo=None)
    for i in range(4):  # RSS unknown (no kubelet summary): the working set, as before
        out = d.detect(ResourceBatch([at(30.0, -1.0, i * 60.0)]))
    assert [s.label for s in out] == ["MemoryNearLimit"]


def _mem(ws, rss, kws, t, limit=32.0, workload="cart"):
    s = smp(ws, 0.0, t, mem_limit=limit, cpu_limit=0.0)
    return ResourceSample(**{**s.__dict__, "memory_rss": rss, "memory_kubelet_ws": kws, "workload": workload})


def test_file_cache_from_the_pods_own_disk_writes_is_not_a_coming_oom_kill():
    """Found live (2026-12-08, tools/prevention_eval.py): a pod writing 75 MB of files with a 32Mi memory limit
    was predicted to be OOM-killed, and its MEMORY was raised, while its disk filled up. metrics-server's
    working set counts the file cache; the kubelet's own pod working set does not (measured: 1.5 vs 30 MiB)."""
    d = ExhaustionForecastDetector(repo=None)
    out = []
    for i, ws in enumerate((8.0, 14.0, 20.0, 26.0)):  # metrics-server grows with the cache; the kubelet: flat
        out = d.detect(ResourceBatch([_mem(ws, 0.2, 1.5, i * 60.0)]))
    assert out == []
    d = ExhaustionForecastDetector(repo=None)
    for i, ws in enumerate((8.0, 14.0, 20.0, 26.0)):  # a /dev/shm leak: the kubelet's working set grows too
        out = d.detect(ResourceBatch([_mem(ws, 0.2, ws, i * 60.0)]))
    assert [s.label for s in out] == ["MemoryLimitSoon"]


def test_a_new_pod_without_kubelet_stats_yet_gives_no_memory_forecast():
    """A new pod's first ~20 s: the kubelet has the pod but no stats; every number is wrong then (measured)."""
    d = ExhaustionForecastDetector(repo=None)
    out = []
    for i, ws in enumerate((8.0, 16.0, 24.0, 30.0)):
        out = d.detect(ResourceBatch([_mem(ws, 0.0, -2.0, i * 10.0)]))
    assert out == []


def test_after_a_raise_a_warming_pod_is_not_raised_again_until_it_is_near_the_new_limit():
    """Found live: 64 -> 96 -> 144 -> 216Mi for a workload that needs 80 MB, because each new pod grows again
    for a few minutes after the rollout."""
    d = ExhaustionForecastDetector(repo=None)
    for i, rss in enumerate((30.0, 40.0, 50.0)):  # first pod, limit 64: a real coming OOM kill
        out = d.detect(ResourceBatch([_mem(rss, rss, rss, i * 60.0, limit=64.0)]))
    assert [s.label for s in out] == ["MemoryLimitSoon"]
    for i, rss in enumerate((20.0, 40.0, 60.0, 76.0)):  # new pod, limit raised to 96: grows to 80, then stays
        out = d.detect(ResourceBatch([_mem(rss, rss, rss, 600.0 + i * 60.0, limit=96.0)]))
    assert out == []  # 76/96 = 0.79: below the 90 % that a second raise needs
    for i, rss in enumerate((80.0, 84.0, 88.0)):  # a real leak goes on toward the new limit
        out = d.detect(ResourceBatch([_mem(rss, rss, rss, 900.0 + i * 60.0, limit=96.0)]))
    assert [s.label for s in out] == ["MemoryLimitSoon"]
