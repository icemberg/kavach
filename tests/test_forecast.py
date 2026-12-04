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
    from test_remediation_coverage import run as run_case, remedies, change
    from kavach.domain.models import Domain, Subject, SubjectKind

    r = run_case(cluster, "exhaustion_forecast", Domain.RESOURCE, Subject(SubjectKind.POD, "cart-1", "shop"),
                 "MemoryLimitSoon", {"resource": "memory", "workload": "cart", "minutes_to_limit": 5.0, "used_ratio": 0.62})
    assert remedies(r) == ["set_resource_limits"]
    assert "memory" in str(change(r, "Deployment")["spec"])


def test_predicted_cpu_throttling_of_a_server_adds_a_replica(cluster):
    from test_remediation_coverage import run as run_case, remedies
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
