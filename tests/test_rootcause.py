"""Root-cause localization: many alarms, one cause."""
from __future__ import annotations

from conftest import flow, normal_traffic

from kavach.adapters.local_ai import KeywordSie, RulePlanner
from kavach.correlation import Diagnoser
from kavach.domain.models import Domain, Incident, Signal, Subject, SubjectKind
from kavach.rootcause import RootCauseLocalizer, ServiceGraph

REDIS_VIP, CART_VIP = "10.96.0.30", "10.96.0.20"


def lost(pod, workload, dst_ip, port):
    s = Subject(SubjectKind.POD, pod, "shop")
    return Incident(s, [Signal("connectivity_baseline", Domain.CONNECTIVITY, s, 1.0, True, "ConnectivityLoss",
                               {"dst_port": port, "dropped": 9, "dst_ips": [dst_ip], "last_worked_ticks_ago": 1,
                                "workload": workload})])


def test_two_clients_losing_redis_become_one_root_incident(cluster):
    incs = [lost("cart-1", "cart", REDIS_VIP, 6379), lost("batch-1", "batch", REDIS_VIP, 6379)]
    handled, causes = RootCauseLocalizer(cluster).localize(incs)
    assert len(handled) == 1 and handled[0].subject == Subject(SubjectKind.WORKLOAD, "redis", "shop")
    assert sorted(handled[0].symptoms) == ["pod:shop/batch-1", "pod:shop/cart-1"]
    assert causes[0].chain[-1] == "shop/redis"


def test_failing_dependency_is_the_root_and_client_alarm_is_its_symptom(cluster):
    redis = Subject(SubjectKind.POD, "redis-1", "shop")
    redis_inc = Incident(redis, [Signal("pod_status_rules", Domain.POD_HEALTH, redis, 0.9, True, "CrashLoopBackOff",
                                        {"workload": "redis", "events": []})])
    cart = lost("cart-1", "cart", "10.0.0.30", 6379)  # pod IP of redis this time
    handled, causes = RootCauseLocalizer(cluster).localize([cart, redis_inc])
    assert handled == [redis_inc] and redis_inc.symptoms == ["pod:shop/cart-1"]
    assert "its own incident" in causes[0].reason


def test_chain_is_followed_to_the_deepest_broken_dependency(cluster):
    incs = [lost("frontend-1", "frontend", CART_VIP, 8080), lost("cart-1", "cart", REDIS_VIP, 6379)]
    handled, causes = RootCauseLocalizer(cluster).localize(incs)
    assert [h.subject.name for h in handled] == ["redis"]
    assert causes[0].chain == ("shop/frontend", "shop/cart", "shop/redis")


def test_a_single_client_stays_an_ordinary_incident(cluster):
    inc = lost("cart-1", "cart", REDIS_VIP, 6379)
    handled, causes = RootCauseLocalizer(cluster).localize([inc])
    assert handled == [inc] and causes == []


def test_root_incident_diagnosis_names_the_policy_that_selects_the_dependency(cluster):
    cluster.add_network_policy({"kind": "NetworkPolicy", "metadata": {"name": "someone-elses-mistake", "namespace": "shop"},
                                "spec": {"podSelector": {"matchLabels": {"app": "redis"}}, "policyTypes": ["Ingress"]}})
    handled, _ = RootCauseLocalizer(cluster).localize([lost("cart-1", "cart", REDIS_VIP, 6379),
                                                       lost("batch-1", "batch", REDIS_VIP, 6379)])
    d = Diagnoser(KeywordSie()).diagnose(handled[0])
    planner = RulePlanner(cluster)
    assert d.category == "dependency_unreachable" and planner.plan(handled[0], d, ["isolate_pod"]) == []
    assert "someone-elses-mistake" in planner.last_reason and "root cause" in planner.last_reason


def test_service_graph_from_real_flows(cluster):
    g = ServiceGraph.from_flows(cluster, normal_traffic() + [flow("10.0.0.20", REDIS_VIP, 6379)])
    rows = {(r["client"], r["server"], r["port"]) for r in g.as_rows()}
    assert ("shop/frontend", "shop/cart", 8080) in rows and ("shop/cart", "shop/redis", 6379) in rows
    assert g.dependents(("shop", "redis")) == [("shop", "batch"), ("shop", "cart")]


def test_a_late_client_alarm_joins_the_open_root_instead_of_paging_again(cluster):
    """Found live: drops from the bad policy arrived in the poll after the root was escalated,
    and 'batch' alone was paged a second time for the same cause."""
    loc = RootCauseLocalizer(cluster, memory_s=120)
    handled, causes = loc.localize([lost("cart-1", "cart", REDIS_VIP, 6379), lost("batch-1", "batch", REDIS_VIP, 6379)],
                                   now=1000.0)
    root = handled[0]
    late = lost("batch-1", "batch", REDIS_VIP, 6379)
    handled2, causes2 = loc.localize([late], now=1080.0)
    assert handled2 == []  # not a new page
    assert causes2[0].root_incident == root.id and causes2[0].symptoms == (late.id,)
    assert "already open" in causes2[0].reason


def test_the_root_is_forgotten_after_its_window(cluster):
    loc = RootCauseLocalizer(cluster, memory_s=120)
    loc.localize([lost("cart-1", "cart", REDIS_VIP, 6379), lost("batch-1", "batch", REDIS_VIP, 6379)], now=1000.0)
    late = lost("batch-1", "batch", REDIS_VIP, 6379)
    handled, causes = loc.localize([late], now=1121.0)
    assert handled == [late] and causes == []  # a later outage pages again


def test_other_dependencies_are_not_folded(cluster):
    loc = RootCauseLocalizer(cluster, memory_s=120)
    loc.localize([lost("cart-1", "cart", REDIS_VIP, 6379), lost("batch-1", "batch", REDIS_VIP, 6379)], now=1000.0)
    other = lost("frontend-1", "frontend", CART_VIP, 8080)  # cannot reach cart, not redis
    handled, causes = loc.localize([other], now=1010.0)
    assert handled == [other] and causes == []


def test_workload_index_lists_pods_once_per_ttl_and_remembers_other_ips():
    from kavach.adapters.memory import InMemoryCluster
    from kavach.rootcause import WorkloadIndex

    class Counting(InMemoryCluster):
        lists = 0

        def pods(self, namespace=None):
            Counting.lists += 1
            return super().pods(namespace)

    c = Counting()
    c.add_pod("web-1", "shop", "10.0.0.5", {"app": "web"}, workload="web")
    c.add_service("db", "shop", {"app": "db"}, cluster_ip="10.96.0.9")
    c.add_pod("db-1", "shop", "10.0.0.6", {"app": "db"}, workload="db")
    now = [0.0]
    index = WorkloadIndex(c, ttl_s=10, clock=lambda: now[0])
    assert index("10.0.0.5") == ("shop", "web")
    assert index("10.96.0.9") == ("shop", "db")  # a Service IP: looked up once, then remembered
    assert index("203.0.113.1") is None
    for _ in range(100):
        index("10.0.0.5"), index("10.96.0.9"), index("203.0.113.1")
    first = Counting.lists
    c.add_pod("api-1", "shop", "10.0.0.7", {"app": "api"}, workload="api")
    assert index("10.0.0.7") is not None and Counting.lists == first + 1  # unknown IP: one fallback lookup
    now[0] = 11.0
    index("10.0.0.5")
    assert Counting.lists == first + 2  # rebuilt after the TTL
