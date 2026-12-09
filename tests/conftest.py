from __future__ import annotations

import sys
from pathlib import Path
from typing import List

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.adapters.memory import InMemoryCluster  # noqa: E402
from kavach.domain.models import FlowRecord  # noqa: E402


@pytest.fixture
def cluster() -> InMemoryCluster:
    """A tiny shop: frontend -> cart -> redis, plus a compromised 'batch' pod."""
    c = InMemoryCluster()
    c.add_pod("frontend-1", "shop", "10.0.0.10", {"app": "frontend"}, workload="frontend")
    c.add_pod("cart-1", "shop", "10.0.0.20", {"app": "cart"}, workload="cart")
    c.add_pod("redis-1", "shop", "10.0.0.30", {"app": "redis"}, workload="redis")
    c.add_pod("batch-1", "shop", "10.0.0.66", {"app": "batch"}, workload="batch")
    c.add_pod("coredns-1", "kube-system", "10.0.9.2", {"k8s-app": "kube-dns"})
    for name in ("frontend", "cart", "redis", "batch"):
        c.add_deployment(name, "shop", replicas=2, containers=[
            {"name": name, "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}}}])
    c.add_ingress("shop", "shop")
    for name, vip in (("frontend", "10.96.0.10"), ("cart", "10.96.0.20"), ("redis", "10.96.0.30")):
        c.add_service(name, "shop", {"app": name}, cluster_ip=vip)
    return c


def flow(src: str, dst: str, dport: int, ts: float = 1_700_000_000.0, proto: str = "tcp",
         nbytes: float = 600, sport: int = 40000, fid: str = "") -> FlowRecord:
    return FlowRecord(fid or f"{src}-{dst}-{dport}-{sport}-{ts}", src, dst, sport, dport, proto, nbytes, 0.01, ts)


def normal_traffic(ts: float = 1_700_000_000.0) -> List[FlowRecord]:
    return [
        flow("10.0.0.10", "10.0.0.20", 8080, ts),   # frontend -> cart
        flow("10.0.0.20", "10.0.0.30", 6379, ts),   # cart -> redis
        flow("10.0.0.66", "10.0.0.30", 6379, ts),   # batch -> redis (legit before compromise)
    ]


@pytest.fixture(autouse=True)
def _learner_in_memory(monkeypatch):
    """The learner of new fixes (kavach/learning.py) keeps its file in the data folder: tests use memory only,
    so one test's learned fixes never reach another test."""
    import kavach.bootstrap as boot
    from kavach.learning import FixLearner

    monkeypatch.setattr(boot, "_learner", lambda settings: FixLearner(None) if settings.learn_fixes else None)
    from kavach.fix_debt import FixDebt

    monkeypatch.setattr(boot, "_debts", lambda settings: FixDebt(None) if settings.fix_debt_review_hours else None)
