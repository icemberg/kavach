"""Wide views for the investigator (kavach/diagnostics.py): fixed rules find the problem in one call."""
from __future__ import annotations

from kavach import diagnostics as dg

PODS = [{"name": "checkout-7f9c-abcde", "labels": {"app": "checkout"}, "ready": True, "phase": "Running", "node": "w1",
         "containers": [{"name": "server", "ports": [{"containerPort": 5050, "protocol": "TCP"}]}]}]


def test_a_selector_that_matches_no_pod_is_named_with_the_labels_the_pods_have():
    out = dg.service_wiring([{"name": "checkout", "selector": {"application": "checkout"},
                              "ports": [{"port": 5050, "targetPort": 5050}], "ready_endpoints": 0}], PODS)
    assert "matches no pod" in out["problems"][0] and "app=checkout" in out["problems"][0]


def test_a_target_port_the_pods_do_not_declare_and_a_protocol_mismatch_are_found():
    out = dg.service_wiring([{"name": "checkout", "selector": {"app": "checkout"}, "ready_endpoints": 0,
                              "ports": [{"port": 5050, "targetPort": 8080}, {"port": 53, "targetPort": 5050, "protocol": "UDP"}]}],
                            PODS)
    text = " ".join(out["problems"])
    assert "targetPort 8080 is not a port the selected pods declare (they declare [5050])" in text
    assert "protocol UDP but the pods declare 5050/TCP" in text


def test_a_dead_node_service_and_a_stopped_control_plane_are_found():
    nodes = [{"name": "w1", "ready": "True", "conditions": {"Ready": "True"}},
             {"name": "w2", "ready": "Unknown", "ready_reason": "NodeStatusUnknown", "conditions": {"Ready": "Unknown"}}]
    out = dg.node_health(nodes, [{"name": "kube-scheduler-master", "node": "master", "phase": "Pending", "ready": False}],
                         [{"node": "w1", "service": "kube-proxy", "active": "inactive (dead)"}])
    text = " ".join(out["problems"])
    assert "node w1: kube-proxy on this node: inactive (dead)" in text and "Ready=Unknown (NodeStatusUnknown)" in text
    assert "control plane: no kube-scheduler pod is running" in text


def test_cpu_overload_failed_requests_and_retransmissions_are_found_against_the_usual():
    out = dg.resource_usage([{"pod": "redis", "cpu_m": 96, "cpu_base_m": 17, "throttled": 0.43, "throttled_base": 0.05},
                             {"pod": "shipping", "success_rate": 0.6, "success_base": 1.0},
                             {"pod": "worker-02", "tcp_retransmits": 0.22, "tcp_retransmits_base": 0.13},
                             {"pod": "quiet", "cpu_m": 10, "cpu_base_m": 9}])
    text = " ".join(out["problems"])
    assert "redis: CPU 96m, usually 17m" in text and "throttled 43%" in text
    assert "shipping: success rate 60%, usually 100%" in text and "worker-02: TCP retransmissions" not in text
    assert "worker-02: TCP retransmissions 0.22/s, usually 0.13/s (a small rise)" in out["notes"]  # a note, not a problem
    assert "quiet" not in text


def test_error_summary_counts_errors_per_service_and_ignores_info_lines():
    out = dg.error_summary({"checkout-7f9c-abcde": "ERROR could not reach payment\nERROR could not reach payment\nok",
                            "web-1a2b3c4d5e-fghij": '{"severity":"info","message":"request failed? no, it is fine"}'})
    assert out["services_with_errors"][0]["service"] == "checkout" and out["services_with_errors"][0]["error_lines"] == 2
    assert out["services_without_errors"] == ["web"]


def test_slowness_is_traced_to_where_it_starts_not_to_the_services_that_wait():
    usage = dg.resource_usage([{"pod": "frontend", "latency_ms": 500, "latency_base_ms": 40},
                               {"pod": "checkout", "latency_ms": 400, "latency_base_ms": 20},
                               {"pod": "shipping", "success_rate": 0.6, "success_base": 1.0}])
    out = dg.latency_origin(usage, {"frontend": ["checkout"], "checkout": ["shipping"], "shipping": []})
    assert [o["service"] for o in out["likely_origin"]] == ["shipping"]
    assert {s["service"] for s in out["slow_only_because_they_wait"]} == {"frontend", "checkout"}


def test_source_search_cannot_leave_its_root(tmp_path):
    import pytest

    from kavach.source_search import SourceIndex

    (tmp_path / "svc").mkdir()
    (tmp_path / "secret.txt").write_text("x", encoding="utf-8")
    with pytest.raises(KeyError):
        SourceIndex({"svc": str(tmp_path / "svc")}).read("svc", "../secret.txt")


def test_a_selected_pod_that_cannot_start_is_a_wiring_problem_even_with_a_stale_endpoint_count():
    from kavach.diagnostics import service_wiring

    svc = [{"name": "email", "selector": {"app": "email"}, "ready_endpoints": 1, "ports": []}]
    pods = [{"name": "email-7f-abcde", "labels": {"app": "email"}, "ready": False, "phase": "Pending", "reason": "ErrImagePull"}]
    assert service_wiring(svc, pods)["problems"] == ["Service email: selected pod email-7f-abcde is not ready (ErrImagePull)"]


def test_start_failures_rank_first_and_settings_lines_are_not_errors():
    from kavach.diagnostics import error_summary

    logs = {"redis-cart": "<bf> { bf-error-rate : 0.01 }\nquery timeout (ms): 10000, timeout policy: return\n"
                          "Cluster configuration: coordinator timeout: 10000ms",
            "frontend": "\n".join(['{"severity":"error","message":"x failed"}'] * 3),
            "email": 'container "server" in pod "email-1" is waiting to start: image can\'t be pulled'}
    out = error_summary(logs, service_of=lambda x: x)
    assert "redis-cart" in out["services_without_errors"]
    assert out["services_with_errors"][0]["service"] == "email"
    assert out["problems"][0].startswith("email: ")


def test_a_failed_remote_call_that_names_the_thing_blames_the_service_that_owns_it():
    from kavach.diagnostics import error_summary

    line = '{"error":"could not retrieve product: rpc error: code = NotFound desc = no product with ID"}'
    logs = {"frontend": line, "productcatalogservice": "ok", "cartservice": "ok", "adservice": "ok"}
    out = error_summary(logs, service_of=lambda x: x)
    assert out["blamed_by_callers_errors"] == [{"service": "productcatalogservice", "error_lines_that_name_it": 1,
                                                "by_word": "product"}]
    assert "callers' errors point at productcatalogservice" in out["problems"][0]
    # a word that fits two services blames neither
    logs2 = {"frontend": '{"error":"could not get cart: rpc error: code = Unavailable"}', "cartservice": "ok",
             "cartcache": "ok"}
    assert error_summary(logs2, service_of=lambda x: x)["blamed_by_callers_errors"] == []


def test_source_changes_show_only_the_new_code_of_a_release(tmp_path):
    from kavach.source_search import SourceIndex

    (tmp_path / "old" / "checkout").mkdir(parents=True)
    (tmp_path / "new" / "checkout").mkdir(parents=True)
    base = "package main\n\nfunc PlaceOrder() {\n\ttotal := MultiplySlow(a, b)\n}\n"
    (tmp_path / "old" / "checkout" / "main.go").write_text(base)
    (tmp_path / "new" / "checkout" / "main.go").write_text(base.replace(
        "}\n", "\tfor i := 0; i < 10; i++ {\n\t\tos.ReadFile(\"/src/log.csv\")\n\t}\n}\n", 1))
    idx = SourceIndex({"checkout": str(tmp_path / "new" / "checkout")},
                      previous_roots={"checkout": str(tmp_path / "old" / "checkout")})
    out = idx.changes("checkout")
    added = [x for x in out["diff"] if x.startswith("+") and not x.startswith("+++")]
    assert idx.has_changes() and out["changed_lines"] == 3 and any("log.csv" in x for x in added)
    assert not any("MultiplySlow" in x for x in added)            # old code is not shown as a change
    assert SourceIndex({"checkout": str(tmp_path / "new" / "checkout")}).changes("checkout")["changes"] == []


def test_source_changes_is_offered_only_when_a_previous_release_is_known(tmp_path):
    from kavach.investigator import FixtureReader, Investigator
    from kavach.source_search import SourceIndex

    (tmp_path / "svc").mkdir()
    plain = Investigator(None, FixtureReader({}, source=SourceIndex({"svc": str(tmp_path / "svc")})))._available()
    both = Investigator(None, FixtureReader({}, source=SourceIndex({"svc": str(tmp_path / "svc")},
                                                                   previous_roots={"svc": str(tmp_path)})))._available()
    assert "search_source" in plain and "source_changes" not in plain and "source_changes" in both


def test_source_changes_without_a_service_names_the_changed_ones(tmp_path):
    from kavach.source_search import SourceIndex

    for side in ("old", "new"):
        for svc in ("a", "b"):
            (tmp_path / side / svc).mkdir(parents=True)
            (tmp_path / side / svc / "m.py").write_text("def f():\n    return 1\n")
    (tmp_path / "new" / "b" / "m.py").write_text("def f():\n    return None\n")
    idx = SourceIndex({s: str(tmp_path / "new" / s) for s in "ab"}, previous_roots={s: str(tmp_path / "old" / s) for s in "ab"})
    out = idx.changes_all()
    assert out["changed_services"] == {"b": 2} and out["unchanged"] == ["a"] and "+    return None" in out["diff"]


def test_one_node_whose_retransmissions_stand_out_is_named_alone():
    from kavach.diagnostics import latency_origin, resource_usage

    rows = [{"pod": n, "tcp_retransmits": r, "tcp_retransmits_base": b} for n, r, b in
            (("master", 0.14, 0.02), ("worker-01", 0.19, 0.08), ("worker-02", 2.08, 0.27), ("worker-03", 0.15, 0.05))]
    rows.append({"pod": "adservice", "latency_ms": 45, "latency_base_ms": 14})
    on = {"adservice": "worker-02"}
    assert "retransmit_leader" not in resource_usage(rows)                     # nodes unknown: no node is named
    assert "retransmit_leader" not in resource_usage(rows, pod_nodes={"adservice": "worker-01"})  # nothing slow on it
    u = resource_usage(rows, pod_nodes=on)
    assert u["retransmit_leader"] == "worker-02" and u["problems"][0].startswith("worker-02: TCP retransmissions rose")
    out = latency_origin(u, {})
    assert out["node"]["retransmitting"] == ["worker-02"]
    even = resource_usage([{"pod": "a", "tcp_retransmits": 1.0, "tcp_retransmits_base": 0.1},
                           {"pod": "b", "tcp_retransmits": 0.9, "tcp_retransmits_base": 0.1},
                           {"pod": "svc", "latency_ms": 90, "latency_base_ms": 10}], pod_nodes={"svc": "a"})
    assert "retransmit_leader" not in even                     # two nodes alike: no single node is named



def test_a_cordoned_node_is_a_note_not_a_problem():
    from kavach.diagnostics import node_health

    out = node_health([{"name": "master", "ready": "True", "unschedulable": True},
                       {"name": "w1", "ready": "True"}], [])
    assert out["problems"] == ["no node problem found"] and out["notes"] == ["node master: cordoned (unschedulable): no new pods are placed here"]


def test_one_origin_is_the_fault_and_its_cpu_says_network_or_overload_not_its_node():
    from kavach.diagnostics import latency_origin, resource_usage

    deps = {"frontend": ["checkout", "email"], "checkout": ["email"], "email": []}
    nodes = {"frontend": "w1", "checkout": "w2", "email": "w2"}
    slow = resource_usage([{"pod": "email", "latency_ms": 588, "latency_base_ms": 101, "cpu_m": 6, "cpu_base_m": 5, "throttled": 0},
                           {"pod": "checkout", "latency_ms": 900, "latency_base_ms": 30},
                           {"pod": "frontend", "latency_ms": 1500, "latency_base_ms": 40}])
    out = latency_origin(slow, deps, nodes)
    assert out["problems"][0].startswith("single origin email") and "own network" in out["problems"][0]
    assert not any("hosts" in x for x in out["problems"])           # waiting services do not make a node suspect
    busy = resource_usage([{"pod": "email", "latency_ms": 588, "latency_base_ms": 101, "cpu_m": 90, "cpu_base_m": 5}])
    assert "CPU overload" in latency_origin(busy, deps, nodes)["problems"][0]


def test_two_independent_origins_on_one_node_name_that_node():
    from kavach.diagnostics import latency_origin, resource_usage

    u = resource_usage([{"pod": "pay", "latency_ms": 400, "latency_base_ms": 5},
                        {"pod": "catalog", "latency_ms": 120, "latency_base_ms": 3}])
    out = latency_origin(u, {"pay": [], "catalog": []}, {"pay": "w1", "catalog": "w1"})
    assert "node w1 hosts 2 independent origins of the slowness" in out["problems"]
    assert not any(x.startswith("single origin") for x in out["problems"])


def test_live_pod_rows_with_handshake_latency_give_a_single_origin_by_service():
    """Live: metrics-server has no latency; the tcp_handshake detector's per-server times are put on each pod's row."""
    from kavach.diagnostics import latency_origin, resource_usage

    rows = [{"pod": "email-7f-abcde", "service": "email", "cpu_m": 5, "cpu_base_m": 5, "latency_ms": 310.0, "latency_base_ms": 2.1},
            {"pod": "checkout-5c-fghij", "service": "checkout", "cpu_m": 8}]
    out = latency_origin(resource_usage(rows), {"checkout": ["email"], "email": []}, {"email": "n1", "checkout": "n1"})
    assert out["problems"][0].startswith("single origin email") and "own network" in out["problems"][0]


def test_the_handshake_detector_reports_its_latest_latency_per_server():
    from kavach.detectors.connection import ConnectionHealthDetector

    d = ConnectionHealthDetector(repo=None, learn_polls=2, min_rtt_samples=1)
    d._rtt[("10.0.0.9", 80)].extend([2.0, 2.0, 2.0])
    from types import SimpleNamespace

    from kavach.detectors.connection import HandshakeBatch
    d._detect(HandshakeBatch([SimpleNamespace(src="10.0.0.1", dst="10.0.0.9", dport=80, syn=3, synack=3, rst=0, rtt_ms=[300.0, 310.0, 320.0])]))
    assert d.latency_now() == {"10.0.0.9": (310.0, 2.0)}


def test_node_paths_tell_a_slow_node_from_a_slow_pod():
    from kavach.diagnostics import node_paths

    ip_node = {"10.1.0.1": "n1", "10.1.0.2": "n1", "10.2.0.1": "n2", "10.2.0.2": "n2", "10.3.0.1": "n3", "10.3.0.2": "n3"}
    fast = (2.0, 2.0)
    # receiving side: both servers on n2 are slow, the others are not
    servers = {"10.1.0.1": fast, "10.1.0.2": fast, "10.2.0.1": (300.0, 2.0), "10.2.0.2": (280.0, 2.0),
               "10.3.0.1": fast, "10.3.0.2": fast}
    assert node_paths(servers, {}, ip_node)["problems"][0].startswith("node n2: 2 of its 2 servers are slow")
    # sending side: from n1 every server is slow, from n3 the same servers are fast
    usual = dict.fromkeys(ip_node, (2.0, 2.0))
    pairs = {("10.1.0.1", "10.2.0.1"): 300.0, ("10.1.0.1", "10.3.0.2"): 310.0,
             ("10.3.0.1", "10.2.0.1"): 2.1, ("10.3.0.1", "10.3.0.2"): 1.9}
    assert node_paths(usual, pairs, ip_node)["problems"][0].startswith("node n1: its connections are slow to servers on 2 nodes")
    # one pod: slow from every client node
    one = dict(usual, **{"10.2.0.2": (300.0, 2.0)})
    pairs = {("10.1.0.1", "10.2.0.2"): 300.0, ("10.3.0.1", "10.2.0.2"): 305.0, ("10.1.0.1", "10.3.0.1"): 2.0}
    assert "slow from every client node: that pod's own network" in node_paths(one, pairs, ip_node)["problems"][0]
    assert node_paths(usual, {}, ip_node)["problems"] == ["no node-level network problem found"]


def test_the_handshake_detector_keeps_per_pair_times():
    from types import SimpleNamespace

    from kavach.detectors.connection import ConnectionHealthDetector, HandshakeBatch

    d = ConnectionHealthDetector(repo=None)
    d._detect(HandshakeBatch([SimpleNamespace(src="10.0.0.1", dst="10.0.0.9", dport=80, syn=2, synack=2, rst=0, rtt_ms=[4.0, 6.0])]))
    assert d.pairs_now() == {("10.0.0.1", "10.0.0.9"): 5.0}


def test_the_live_reader_takes_its_inputs_by_name_and_the_registry_has_a_getter():
    from kavach.adapters.k8s_reader import LiveReader
    from kavach.detectors.base import DetectorRegistry
    from kavach.detectors.connection import ConnectionHealthDetector

    r = LiveReader.__new__(LiveReader)  # no cluster needed for this
    r.dependencies = r.latency = r.pairs = r.history = None
    det = ConnectionHealthDetector(repo=None)
    r.connect(latency=det.latency_now, pairs=det.pairs_now)
    assert r.latency() == {} and r.pairs() == {} and r.dependencies is None and not r.has_history()
    reg = DetectorRegistry()
    reg.register(det)
    assert reg.get("tcp_handshake") is det and reg.get("nope") is None


def test_an_unknown_port_name_is_not_a_mismatch():
    """Port names were not in the source (kubectl describe shows numbers only): the named targetPort cannot be
    checked, and must not be reported as broken. A known, different name still is."""
    from kavach import diagnostics as dg

    svc = [{"name": "db", "selector": {"app": "db"}, "ports": [{"port": 3306, "targetPort": "mysql"}]}]
    unnamed = [{"name": "db-0", "labels": {"app": "db"}, "ready": True, "phase": "Running",
                "containers": [{"name": "mysql", "ports": [{"containerPort": 3306, "protocol": "TCP"}]}]}]
    assert not any("port name" in p for p in dg.service_wiring(svc, unnamed)["problems"])  # endpoints unknown
    served = [{**svc[0], "ready_endpoints": 1}]
    assert not any("targetPort" in p for p in dg.service_wiring(served, unnamed)["problems"])  # the name resolves
    broken = [{**svc[0], "ready_endpoints": 1, "portless_endpoints": 1}]  # listed WITHOUT a port: did not resolve
    assert any("resolves to no pod port" in p for p in dg.service_wiring(broken, unnamed)["problems"])
    named = [{**unnamed[0], "containers": [{"name": "mysql", "ports": [{"containerPort": 3306, "protocol": "TCP", "name": "sql"}]}]}]
    assert any("targetPort name 'mysql'" in p for p in dg.service_wiring(svc, named)["problems"])


def test_log_lines_that_are_not_application_errors_are_not_counted():
    """Found on the benchmark's second application (2026-12-11): MySQL [Note] lines, a JVM option and the log
    collector's own messages ranked as the top "errors"; a real error is still counted."""
    from kavach import diagnostics as dg

    db = "\n".join(["2026-03-08T17:22:04 366 [Note] Aborted connection 366 to db: 'app' (Got an error reading communication packets)"] * 50)
    jvm = "+ JAVA_OPT=' -server -Xms1g -XX:+HeapDumpOnOutOfMemoryError'"
    collector = "Error: error: container istio-proxy is not valid for pod db-0\nDefaulted container 'db' out of: db, init"
    real = "2026-03-08T17:22:05 ERROR could not connect to orders: connection refused"
    out = dg.error_summary({"db-0": db + "\n" + jvm + "\n" + collector, "web-6d9f8b6c4d-abcde": real})
    with_errors = {r["service"]: r for r in out["services_with_errors"]}
    assert "db" not in with_errors and "db-0" not in with_errors  # [Note], a JVM option, collector messages
    assert with_errors["web"]["error_lines"] == 1 and "connection refused" in with_errors["web"]["most_common"][0]


def test_a_service_shows_its_last_change_not_its_creation_age():
    """An old Service edited a minute ago is a new fault: only the last change time is shown for a Service."""
    from kavach import diagnostics as dg

    svc = [{"name": "cart", "selector": {"app": "crat"}, "ports": [], "age": 8 * 86400, "changed": 60}]
    problems = dg.service_wiring(svc, [])["problems"]
    assert problems == ["Service cart: selector {'app': 'crat'} matches no pod (last changed 1m)"]


def test_an_unused_service_is_told_apart_from_a_broken_one():
    """A Service that selects nothing and has no workload of its name is unused (it was blamed for unrelated faults on
    the benchmark's second application); one whose workload exists is a real fault; with no workload list, no claim."""
    from kavach import diagnostics as dg

    svc = [{"name": "flags", "selector": {"app": "flags"}, "ports": []},
           {"name": "payment", "selector": {"app": "payment"}, "ports": []}]
    res = dg.service_wiring(svc, [], workloads={"payment", "cart"})
    # the unused Service is only a note (as a problem it drew the blame); payment's Deployment exists: a real problem
    assert res["problems"] == ["Service payment: selector {'app': 'payment'} matches no pod"]
    assert "unused Service" in res["notes"][0] and "flags" in res["notes"][0]
    without = dg.service_wiring(svc, [])
    assert len(without["problems"]) == 2 and "notes" not in without  # with no workload list, no claim


def test_a_service_is_never_its_own_dependency():
    """A dependency source that lists the service itself (a tree with its root) made a slow service a "symptom" of
    itself, and no origin was found (benchmark, 2026-12-11)."""
    from kavach import diagnostics as dg

    usage = {"pods": [{"pod": "users", "problems": ["latency 3409 ms, usually 38 ms"]}]}
    out = dg.latency_origin(usage, {"users": ["users", "auth"]})
    assert any(p.startswith("single origin users") for p in out["problems"])


def test_a_small_retransmission_rise_does_not_blame_the_node():
    """A pod's own network delay adds a few retransmissions on its node; only a clear rise names the node."""
    from kavach import diagnostics as dg

    slow = {"pod": "price", "problems": ["latency 3394 ms, usually 10 ms"]}
    node = {"pod": "worker-1", "problems": ["TCP retransmissions 0.12/s, usually 0.02/s"], "tcp_retransmits": 0.12,
            "tcp_retransmits_base": 0.02}
    out = dg.latency_origin({"pods": [slow, node]}, {"price": []})
    assert any(p.startswith("single origin price") for p in out["problems"]) and not any("worker-1" in p for p in out["problems"])
    big = {**node, "problems": ["TCP retransmissions 1.80/s, usually 0.02/s"], "tcp_retransmits": 1.8}
    assert any("node worker-1" in p for p in dg.latency_origin({"pods": [slow, big]}, {"price": []})["problems"])


def test_database_and_port_signs_point_at_the_right_side():
    """Database client errors: a database-side error that several services log points at the shared database; a
    client-side error that one service logs points at that service's settings; a port in use points at its own pod."""
    from kavach import diagnostics as dg

    full = {f"svc{i}-7d9f8c6b5-abcde": "ERROR java.sql.SQLException: Too many connections" for i in range(3)}
    full["tsdb-mysql"] = "[ERROR] Too many connections"
    lines = dg.error_summary(full)["problems"]
    assert lines[0].startswith("4 service(s) log: database refuses new connections") and "(tsdb-mysql)" in lines[0]
    one = {"payment-7d9f8c6b5-abcde": "Caused by: java.sql.SQLException: Access denied for user 'ts'@'10.0.0.1'",
           "order-7d9f8c6b5-abcde": "INFO started"}
    assert dg.error_summary(one)["problems"][0].startswith("payment: database refuses this client's login")
    port = {"user-7d9f8c6b5-abcde": "PortInUseException: Port 12342 is already in use"}
    assert "already in use inside its own pod" in dg.error_summary(port)["problems"][0]
    assert not any("database" in p for p in dg.error_summary({"a-7d9f8c6b5-abcde": "ERROR timeout calling b"})["problems"])


def test_a_delay_on_the_callers_own_network_makes_the_caller_the_origin():
    """All four services a caller calls look slower by about the same time, on two nodes, and the caller is slower
    still: the delay is on the caller's network, not at the callees or at the node most of them share (2026-12-12)."""
    from kavach import diagnostics as dg

    rows = [{"pod": "basic", "latency_ms": 6309, "latency_base_ms": 85, "problems": ["latency 6309 ms, usually 85 ms"]}]
    rows += [{"pod": n, "latency_ms": 1000 + i * 30, "latency_base_ms": 9, "problems": ["latency ~1 s, usually 9 ms"]}
             for i, n in enumerate(["price", "route", "station", "train"])]
    rows.append({"pod": "gateway", "latency_ms": 6208, "latency_base_ms": 1763, "problems": ["latency 6208 ms"]})
    deps = {"basic": ["price", "route", "station", "train"],
            "gateway": ["basic", "price", "route", "station", "train"]}  # a caller further up, through basic
    nodes = {"price": "w1", "station": "w1", "train": "w1", "route": "w2", "basic": "w3"}
    out = dg.latency_origin({"pods": rows}, deps, nodes)
    assert [o["service"] for o in out["likely_origin"]] == ["basic"] and "node" not in out
    assert out["problems"][0].startswith("single origin basic") and "own network" in out["likely_origin"][0]["why"][0]
    # the same callees slow on ONE node, with no common caller slower still: they stay the origins (a node fault)
    one_node = dg.latency_origin({"pods": rows[1:5]}, deps, dict.fromkeys(nodes, "w1"))
    assert {o["service"] for o in one_node["likely_origin"]} == {"price", "route", "station", "train"}


def test_a_crash_of_an_earlier_container_is_history_when_the_current_one_is_clean():
    from kavach import diagnostics as dg

    crash = "Traceback (most recent call last):\nFATAL could not start"
    out = dg.error_summary({"voucher.previous": crash, "voucher": "INFO serving on 16101"})
    assert not any("voucher" in p for p in out["problems"]) and "earlier container crashed" in out["notes"][0]
    still = dg.error_summary({"voucher.previous": crash, "voucher": "ERROR db down\n" + crash})
    assert any(p.startswith("voucher") for p in still["problems"])
