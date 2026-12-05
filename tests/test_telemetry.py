"""kavach/telemetry.py: metrics move, /metrics serves them, the no-op mode costs nothing and never fails,
spans are recorded; and the Grafana dashboard only asks for metrics that exist."""
from __future__ import annotations

import json
import platform
import re
import socket
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from kavach import telemetry
from kavach.telemetry import METRICS, PREFIX, Telemetry

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "deploy" / "grafana" / "kavach-dashboard.json"

prom = pytest.importorskip("prometheus_client")


def _sig(detector: str, anomaly: bool = True):
    return SimpleNamespace(detector=detector, is_anomaly=anomaly)


def _exercise(t: Telemetry) -> None:
    """Call every metric once (also gives every labelled family a sample)."""
    with t.tick():
        t.signals([_sig("flow_ann"), _sig("flow_ann"), _sig("pod_status_rules"), _sig("flow_ann", anomaly=False)])
    t.incident("pod_failure")
    t.plan("raise_memory_limit")
    t.guard_block("blast_radius")
    t.approval("approved")
    t.fix("raise_memory_limit", "verified")
    t.escalation()
    t.investigation("Qwen/Qwen3.8-27B-FP8", "proven")
    t.sie_request("classify", "ok")
    t.guard_health(True)
    t.autonomy(False)
    t.leader(True)


@pytest.fixture
def metrics_on():
    t = Telemetry(metrics=True)
    yield t
    t.shutdown()


# ------------------------------------------------------------------ counters
def test_counters_move(metrics_on):
    t = metrics_on
    v = t.registry.get_sample_value
    _exercise(t)
    assert v("kavach_ticks_total") == 1
    assert v("kavach_tick_duration_seconds_count") == 1
    assert v("kavach_signals_total", {"detector": "flow_ann"}) == 2  # only anomalous signals count
    assert v("kavach_signals_total", {"detector": "pod_status_rules"}) == 1
    assert v("kavach_incidents_total", {"category": "pod_failure"}) == 1
    assert v("kavach_plans_total", {"remedy": "raise_memory_limit"}) == 1
    assert v("kavach_guard_blocks_total", {"guard": "blast_radius"}) == 1
    assert v("kavach_approvals_total", {"decision": "approved"}) == 1
    assert v("kavach_fixes_total", {"remedy": "raise_memory_limit", "outcome": "verified"}) == 1
    assert v("kavach_escalations_total") == 1
    assert v("kavach_investigations_total", {"model": "Qwen/Qwen3.8-27B-FP8", "outcome": "proven"}) == 1
    assert v("kavach_sie_requests_total", {"function": "classify", "status": "ok"}) == 1
    assert v("kavach_guard_health") == 1
    assert v("kavach_autonomy_enabled") == 0
    assert v("kavach_leader") == 1
    assert v("kavach_build_info", {"version": telemetry.VERSION, "python": platform.python_version()}) == 1

    t.fix("raise_memory_limit", "rolled_back")
    t.guard_health(False)
    t.escalation()
    assert v("kavach_fixes_total", {"remedy": "raise_memory_limit", "outcome": "rolled_back"}) == 1
    assert v("kavach_guard_health") == 0
    assert v("kavach_escalations_total") == 2


def test_closed_label_sets_cannot_grow(metrics_on):
    t = metrics_on
    t.approval("maybe")
    t.fix("isolate_pod", "exploded")
    t.sie_request("encode", "teapot")
    t.investigation("m", "dunno")
    v = t.registry.get_sample_value
    assert v("kavach_approvals_total", {"decision": "other"}) == 1
    assert v("kavach_fixes_total", {"remedy": "isolate_pod", "outcome": "other"}) == 1
    assert v("kavach_sie_requests_total", {"function": "encode", "status": "other"}) == 1
    assert v("kavach_investigations_total", {"model": "m", "outcome": "other"}) == 1
    t.incident("x" * 500)  # long free text is cut, never refused
    assert v("kavach_incidents_total", {"category": "x" * telemetry.MAX_LABEL_LEN}) == 1


def test_a_tick_that_raises_is_still_counted_and_the_error_propagates(metrics_on):
    with pytest.raises(ZeroDivisionError):
        with metrics_on.tick():
            1 / 0
    assert metrics_on.registry.get_sample_value("kavach_ticks_total") == 1


def test_a_broken_metric_never_reaches_the_caller(metrics_on, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("registry on fire")

    monkeypatch.setattr(metrics_on._m["incidents"], "labels", boom)
    metrics_on.incident("pod_failure")  # no exception


# ------------------------------------------------------------------ /metrics endpoint
def test_metrics_endpoint_serves_the_counters(metrics_on):
    _exercise(metrics_on)
    server = metrics_on.start_metrics_server(0, "127.0.0.1")
    port = server.server_port
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
        assert r.status == 200
        body = r.read().decode()
    assert "kavach_ticks_total 1.0" in body
    assert 'kavach_incidents_total{category="pod_failure"} 1.0' in body
    assert "kavach_tick_duration_seconds_bucket" in body
    assert 'kavach_build_info{' in body
    metrics_on.shutdown()  # stops the server


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_configure_from_env_starts_metrics_and_tracing():
    port = _free_port()
    old = telemetry.get()
    try:
        t = telemetry.configure_from_env({"KAVACH_METRICS_PORT": str(port), "KAVACH_METRICS_ADDR": "127.0.0.1",
                                          "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
                                          "OTEL_SERVICE_NAME": "kavach-test"})
        assert t is telemetry.get() and t.metrics_enabled and t.tracing_enabled
        telemetry.incident("network_attack")  # the module functions act on the configured object
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
            assert 'kavach_incidents_total{category="network_attack"} 1.0' in r.read().decode()
    finally:
        telemetry.get().shutdown()
        telemetry.use(old)


def test_configure_from_env_without_settings_is_off():
    old = telemetry.get()
    try:
        t = telemetry.configure_from_env({})
        assert not t.metrics_enabled and not t.tracing_enabled
        t2 = telemetry.configure_from_env({"OTEL_EXPORTER_OTLP_ENDPOINT": "http://x:4318", "OTEL_SDK_DISABLED": "true"})
        assert not t2.tracing_enabled
    finally:
        telemetry.use(old)


# ------------------------------------------------------------------ no-op mode
def test_default_telemetry_is_a_no_op():
    t = Telemetry()
    assert not t.metrics_enabled and not t.tracing_enabled
    _exercise(t)
    with t.span("kavach.detect", n=3) as s:
        s.set_attribute("k", "v")  # the stand-in accepts the span API
        assert not s.is_recording()
    assert t.metrics_text() == b""
    assert t.start_metrics_server(0, "127.0.0.1") is None
    t.shutdown()


def test_missing_libraries_mean_no_op(monkeypatch):
    monkeypatch.setattr(telemetry, "_prom", None)
    monkeypatch.setattr(telemetry, "_TracerProvider", None)
    t = Telemetry(metrics=True, tracing=True)
    assert not t.metrics_enabled and not t.tracing_enabled
    _exercise(t)
    with t.span("x"):
        pass


def test_module_functions_follow_use(metrics_on):
    old = telemetry.use(metrics_on)
    try:
        with telemetry.tick():
            telemetry.signals([_sig("log_errors")])
        telemetry.fix("rollout_undo", "failed")
        telemetry.approval("rejected")
    finally:
        telemetry.use(old)
    v = metrics_on.registry.get_sample_value
    assert v("kavach_ticks_total") == 1
    assert v("kavach_signals_total", {"detector": "log_errors"}) == 1
    assert v("kavach_fixes_total", {"remedy": "rollout_undo", "outcome": "failed"}) == 1
    assert v("kavach_approvals_total", {"decision": "rejected"}) == 1


# ------------------------------------------------------------------ traces
def test_spans_are_recorded_with_an_in_memory_exporter():
    pytest.importorskip("opentelemetry.sdk")
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.trace import StatusCode

    exporter = InMemorySpanExporter()
    t = Telemetry(span_exporter=exporter, service_name="kavach-test")
    assert t.tracing_enabled
    with t.tick() as tick_span:
        tick_span.set_attribute("kavach.signals", 4)
        with t.span("kavach.detect", sources=["flows", "pods"]):
            pass
        with t.span("kavach.handle", incident="inc-1", confidence=0.9, subject=SimpleNamespace(k=1)):
            pass
    with pytest.raises(ValueError):
        with t.span("kavach.execute", remedy="isolate_pod"):
            raise ValueError("api server said no")
    t.shutdown()

    spans = {s.name: s for s in exporter.get_finished_spans()}
    assert set(spans) == {"kavach.tick", "kavach.detect", "kavach.handle", "kavach.execute"}
    tick = spans["kavach.tick"]
    assert tick.attributes["kavach.signals"] == 4
    assert tick.resource.attributes["service.name"] == "kavach-test"
    for child in ("kavach.detect", "kavach.handle"):
        assert spans[child].parent.span_id == tick.context.span_id
        assert spans[child].context.trace_id == tick.context.trace_id
    assert list(spans["kavach.detect"].attributes["sources"]) == ["flows", "pods"]
    assert spans["kavach.handle"].attributes["incident"] == "inc-1"
    assert isinstance(spans["kavach.handle"].attributes["subject"], str)  # non-primitive values become text
    failed = spans["kavach.execute"]
    assert failed.parent is None
    assert failed.status.status_code is StatusCode.ERROR
    assert any(e.name == "exception" for e in failed.events)


def test_otlp_endpoint_gets_the_traces_path():
    pytest.importorskip("opentelemetry.exporter.otlp.proto.http")
    t = Telemetry(tracing=True, tracing_endpoint="http://collector:4318")
    exporter = t._provider._active_span_processor._span_processors[0].span_exporter
    assert exporter._endpoint == "http://collector:4318/v1/traces"
    t.shutdown()


# ------------------------------------------------------------------ the Grafana dashboard
CADVISOR = {
    "container_cpu_usage_seconds_total", "container_cpu_cfs_periods_total", "container_cpu_cfs_throttled_periods_total",
    "container_memory_working_set_bytes", "container_memory_rss", "container_memory_usage_bytes",
    "container_spec_memory_limit_bytes", "container_spec_cpu_quota", "container_spec_cpu_period",
    "container_network_receive_bytes_total", "container_network_transmit_bytes_total",
}
METRIC_NAME = re.compile(r"\b((?:kavach|container|machine|node|kube)_[a-zA-Z0-9_]+)")


def _all_panels(panels):
    for p in panels:
        yield p
        yield from _all_panels(p.get("panels", []))


def _exposed_names() -> set:
    t = Telemetry(metrics=True)
    _exercise(t)
    names = set()
    for line in t.metrics_text().decode().splitlines():
        if line and not line.startswith("#"):
            names.add(re.match(r"[a-zA-Z_:][a-zA-Z0-9_:]*", line).group(0))
    return names


def test_dashboard_loads_and_uses_the_datasource_variable():
    d = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    variables = {v["name"]: v for v in d["templating"]["list"]}
    assert variables["DS_PROMETHEUS"]["type"] == "datasource"
    assert variables["DS_PROMETHEUS"]["query"] == "prometheus"
    assert d["schemaVersion"] >= 36 and d["uid"]
    rows = [p["title"] for p in d["panels"] if p["type"] == "row"]
    assert rows == ["Loop health", "Incidents and fixes", "Safety", "SIE and investigator",
                    "Cluster resources (watched namespaces)"]
    ids = [p["id"] for p in _all_panels(d["panels"])]
    assert len(ids) == len(set(ids))
    for p in _all_panels(d["panels"]):
        if p["type"] == "row":
            continue
        assert p["datasource"]["uid"] == "${DS_PROMETHEUS}", p["title"]
        assert p["targets"], p["title"]
        for tgt in p["targets"]:
            assert tgt["datasource"]["uid"] == "${DS_PROMETHEUS}", p["title"]
        assert p["gridPos"]["x"] + p["gridPos"]["w"] <= 24, p["title"]


def test_every_dashboard_query_uses_defined_or_cadvisor_metrics():
    d = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    exposed = _exposed_names()
    used = set()
    for p in _all_panels(d["panels"]):
        for tgt in p.get("targets", []):
            names = set(METRIC_NAME.findall(tgt["expr"]))
            assert names, f"{p['title']}: no metric in {tgt['expr']}"
            used |= names
    used |= set(METRIC_NAME.findall(json.dumps(d["templating"])))
    unknown = {n for n in used if n not in exposed and n not in CADVISOR}
    assert not unknown, f"dashboard asks for metrics nobody exports: {sorted(unknown)}"
    # and every Kavach metric family is on the dashboard
    families = {PREFIX + n for n in METRICS}
    shown = {re.sub(r"(_total|_bucket|_count|_sum|_info)$", "", n) for n in used if n.startswith(PREFIX)}
    shown |= {n for n in used if n.startswith(PREFIX)}
    missing = {f for f in families if f not in shown and f + "_info" not in used}
    assert not missing, f"metrics not on the dashboard: {sorted(missing)}"


def test_laptop_prometheus_scrapes_kavach_and_cadvisor():
    yaml = pytest.importorskip("yaml")
    docs = [d for d in yaml.safe_load_all((ROOT / "deploy" / "prometheus" / "prometheus.yaml").read_text(encoding="utf-8")) if d]
    by_kind = {(d["kind"], d["metadata"]["name"]) for d in docs}
    for k in [("Namespace", "monitoring"), ("ServiceAccount", "prometheus"), ("ClusterRole", "kavach-prometheus"),
              ("ClusterRoleBinding", "kavach-prometheus"), ("ConfigMap", "prometheus-config"),
              ("Deployment", "prometheus"), ("Service", "prometheus")]:
        assert k in by_kind, k
    role = next(d for d in docs if d["kind"] == "ClusterRole")
    verbs = {v for r in role["rules"] for v in r["verbs"]}
    assert verbs <= {"get", "list", "watch"}  # read only
    assert not any("secrets" in r["resources"] for r in role["rules"])
    cfg = yaml.safe_load(next(d for d in docs if d["kind"] == "ConfigMap")["data"]["prometheus.yml"])
    jobs = {j["job_name"]: j for j in cfg["scrape_configs"]}
    keep = [r for r in jobs["kavach"]["relabel_configs"] if r.get("action") == "keep"]
    assert {r["regex"] for r in keep} == {"kavach", "metrics"}  # the chart's Service label and port name
    cad = jobs["kubernetes-cadvisor"]
    assert any(r.get("replacement") == "/api/v1/nodes/${1}/proxy/metrics/cadvisor" for r in cad["relabel_configs"])
    kept = cad["metric_relabel_configs"][0]["regex"]
    for name in CADVISOR & set(METRIC_NAME.findall(DASHBOARD.read_text(encoding="utf-8"))):
        assert re.fullmatch(kept, name), f"{name} is dropped by the scrape but used by the dashboard"
