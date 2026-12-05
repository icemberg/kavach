"""PrometheusResourceSource against a fake Prometheus HTTP API (real /api/v1/query response format)."""
from __future__ import annotations

import json
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from kavach.adapters._http import HttpSourceError
from kavach.adapters.prometheus import PrometheusResourceSource

MIB = 2**20
T = 1764950400.0


def vector(*series):
    """series: (labels, value-string). The exact shape Prometheus returns for an instant query."""
    return {"status": "success", "data": {"resultType": "vector",
                                          "result": [{"metric": m, "value": [T, v]} for m, v in series]}}


def pod(ns, name, **extra):
    return dict({"namespace": ns, "pod": name}, **extra)


class FakePrometheus:
    """Answers by the metric name in the query. `answers`: metric -> JSON doc or (status, JSON doc)."""

    def __init__(self, answers):
        self.answers, self.requests = answers, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                form = dict(urllib.parse.parse_qsl(body))
                outer.requests.append({"path": self.path, "form": form, "headers": {k.lower(): v for k, v in self.headers.items()}})
                status, doc = 200, vector()
                for metric, answer in outer.answers.items():
                    if metric in form.get("query", ""):
                        status, doc = answer if isinstance(answer, tuple) else (200, answer)
                        break
                data = json.dumps(doc).encode()
                self.send_response(status)
                if status in (301, 302, 307, 308):
                    self.send_header("Location", "http://127.0.0.2:9/elsewhere")  # another host
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def prom():
    servers = []

    def make(answers):
        s = FakePrometheus(answers)
        servers.append(s)
        return s
    yield make
    for s in servers:
        s.close()


USAGE = {
    "container_cpu_usage_seconds_total": vector((pod("shop", "web-7d9f8b6c4d-abcde"), "0.25"),
                                                (pod("shop", "cache-0"), "0.5"),
                                                (pod("shop", "nanpod-1"), "NaN"),
                                                (pod("shop", "new-pod"), "0.1")),
    "container_memory_working_set_bytes": vector((pod("shop", "web-7d9f8b6c4d-abcde"), str(256 * MIB)),
                                                 (pod("shop", "cache-0"), str(64 * MIB)),
                                                 (pod("shop", "nanpod-1"), str(10 * MIB)),
                                                 (pod("shop", "new-pod"), str(5 * MIB))),
    "container_memory_rss": vector((pod("shop", "web-7d9f8b6c4d-abcde"), str(200 * MIB))),  # cache-0: no series
}

KSM = {
    "kube_pod_info": vector((pod("shop", "web-7d9f8b6c4d-abcde"), "1"), (pod("shop", "cache-0"), "1"),
                            (pod("shop", "nanpod-1"), "1")),  # new-pod: not seen by kube-state-metrics yet
    "kube_pod_container_resource_limits": vector(
        (pod("shop", "web-7d9f8b6c4d-abcde", resource="cpu"), "0.5"),
        (pod("shop", "web-7d9f8b6c4d-abcde", resource="memory"), str(512 * MIB)),
        (pod("shop", "cache-0", resource="memory"), "+Inf")),  # nonsense value: treated as missing
    "kube_pod_container_resource_requests": vector(
        (pod("shop", "web-7d9f8b6c4d-abcde", resource="cpu"), "0.1"),
        (pod("shop", "web-7d9f8b6c4d-abcde", resource="memory"), str(128 * MIB))),
    "kube_pod_container_status_restarts_total": vector((pod("shop", "web-7d9f8b6c4d-abcde"), "3")),
    "kube_pod_owner": vector((pod("shop", "web-7d9f8b6c4d-abcde", owner_kind="ReplicaSet", owner_name="web-7d9f8b6c4d"), "1"),
                             (pod("shop", "cache-0", owner_kind="StatefulSet", owner_name="cache"), "1")),
}


def test_samples_from_cadvisor_and_kube_state_metrics_in_resource_model_units(prom):
    p = prom(dict(USAGE, **KSM))
    src = PrometheusResourceSource(["shop"], p.url)
    out = {s.pod: s for s in src.poll()}
    assert src.last_mode == "kube-state-metrics"
    # nanpod-1: CPU is NaN -> no usage yet, skipped; new-pod: unknown to kube-state-metrics -> skipped
    assert set(out) == {"web-7d9f8b6c4d-abcde", "cache-0"}
    web = out["web-7d9f8b6c4d-abcde"]
    assert (web.cpu_usage, web.memory_usage, web.memory_rss) == (0.25, 256.0, 200.0)
    assert (web.cpu_request, web.cpu_limit, web.memory_request, web.memory_limit) == (0.1, 0.5, 128.0, 512.0)
    assert (web.restart_count, web.workload, web.namespace) == (3, "web", "shop")
    cache = out["cache-0"]
    assert cache.memory_rss == -1.0 and cache.memory_limit == 0.0 and cache.workload == "cache"
    assert cache.restart_count == 0


def test_queries_are_container_level_deduplicated_and_namespace_filtered(prom):
    p = prom(dict(USAGE, **KSM))
    PrometheusResourceSource(["shop", "pay"], p.url, rate_window="90s").poll()
    queries = [r["form"]["query"] for r in p.requests]
    cpu = next(q for q in queries if "container_cpu_usage_seconds_total" in q)
    assert 'namespace=~"shop|pay"' in cpu and 'container!=""' in cpu and 'container!="POD"' in cpu
    assert "[90s]" in cpu and cpu.startswith("sum by (namespace, pod) (max by (namespace, pod, container)")
    assert all(r["path"] == "/api/v1/query" and "time" in r["form"] for r in p.requests)


def test_without_kube_state_metrics_limits_come_from_the_kubernetes_api(prom):
    p = prom(USAGE)  # no kube_* series at all

    def container(cpu_lim, mem_lim, cpu_req=None):
        return SimpleNamespace(resources=SimpleNamespace(limits={"cpu": cpu_lim, "memory": mem_lim},
                                                         requests={"cpu": cpu_req} if cpu_req else None))

    def k8s_pod(name, containers, owner_kind, owner_name, restarts):
        statuses = [SimpleNamespace(restart_count=restarts, state=None, last_state=None, name="c")]
        return SimpleNamespace(metadata=SimpleNamespace(name=name, owner_references=[SimpleNamespace(kind=owner_kind, name=owner_name)]),
                               spec=SimpleNamespace(containers=containers),
                               status=SimpleNamespace(container_statuses=statuses, phase="Running"))

    kube = SimpleNamespace(pods=lambda ns: [
        k8s_pod("web-7d9f8b6c4d-abcde", [container("500m", "512Mi", "100m"), container("250m", "256Mi")],
                "ReplicaSet", "web-7d9f8b6c4d", 2),
        k8s_pod("idle-pod", [container("1", "1Gi")], "ReplicaSet", "idle-5f5f5f5f5f", 0),  # no usage: skipped
    ])
    src = PrometheusResourceSource(["shop"], p.url, kube=kube)
    out = src.poll()
    assert src.last_mode == "kubernetes-api"
    assert [s.pod for s in out] == ["web-7d9f8b6c4d-abcde"]
    s = out[0]
    assert (s.cpu_limit, s.memory_limit, s.cpu_request, s.memory_request) == (0.75, 768.0, 0.1, 0.0)
    assert (s.cpu_usage, s.memory_usage, s.memory_rss, s.restart_count, s.workload) == (0.25, 256.0, 200.0, 2, "web")


def test_a_failing_optional_query_degrades_instead_of_failing(prom):
    answers = dict(USAGE, **KSM)
    answers["container_memory_rss"] = (422, {"status": "error", "errorType": "execution", "error": "query timed out"})
    p = prom(answers)
    src = PrometheusResourceSource(["shop"], p.url)
    out = {s.pod: s for s in src.poll()}
    assert out["web-7d9f8b6c4d-abcde"].memory_rss == -1.0
    assert any("rss" in w and "422" in w for w in src.last_warnings)


def test_prometheus_error_on_usage_raises_with_its_message(prom):
    p = prom({"container_cpu_usage_seconds_total": (400, {"status": "error", "errorType": "bad_data",
                                                          "error": "parse error at char 7"})})
    with pytest.raises(HttpSourceError, match="HTTP 400 parse error"):
        PrometheusResourceSource(["shop"], p.url).poll()


def test_down_server_raises_so_the_controller_records_a_source_error():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens here now
    src = PrometheusResourceSource(["shop"], f"http://127.0.0.1:{port}", timeout=2)
    with pytest.raises(HttpSourceError):
        src.poll()
    # Controller._poll turns any exception into [] plus an audit "source_error" record; mirror its contract:
    audit = []

    def controller_poll(source):
        try:
            return source.poll()
        except Exception as e:  # noqa: BLE001
            audit.append({"source": "resources", "error": f"{type(e).__name__}: {str(e)[:200]}"})
            return []
    assert controller_poll(src) == [] and audit[0]["error"].startswith("HttpSourceError")


def test_bearer_token_from_file_and_no_cross_host_redirects(prom, tmp_path):
    p = prom(dict(USAGE, **KSM))
    token = tmp_path / "token"
    token.write_text("s3cret\n")
    PrometheusResourceSource(["shop"], p.url, bearer_token_file=str(token)).poll()
    assert all(r["headers"].get("authorization") == "Bearer s3cret" for r in p.requests)
    redirect = prom({"container_cpu_usage_seconds_total": (302, {})})
    with pytest.raises(HttpSourceError, match="HTTP 302"):
        PrometheusResourceSource(["shop"], redirect.url, bearer_token="x").poll()


def test_namespace_and_window_are_validated_before_they_reach_promql():
    with pytest.raises(ValueError):
        PrometheusResourceSource(['shop"}) or vector(1'], "http://127.0.0.1:1")
    with pytest.raises(ValueError):
        PrometheusResourceSource(["shop"], "http://127.0.0.1:1", rate_window="5m]) or (x")
    with pytest.raises(ValueError):
        PrometheusResourceSource(["shop"], "file:///etc/passwd")
    assert PrometheusResourceSource([], "http://127.0.0.1:1").poll() == []
