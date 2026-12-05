"""Watch cache (kavach/adapters/watch_cache.py) driven through the REAL kubernetes.watch.Watch, over a fake
API server that streams JSON lines like the real one."""
from __future__ import annotations

import json
import queue
import threading
import time
import types
from datetime import datetime, timezone

import pytest
from kubernetes import client

from kavach.adapters.k8s_sources import KubernetesEventSource, KubernetesPodSource, _KubeReader
from kavach.adapters.watch_cache import (CacheNotReady, CachedEventSource, CachedPodSource, WatchCache,
                                         wait_for_change)

_API = client.ApiClient()
_END = object()
NOW = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc).timestamp()


def _iso(offset_s):
    return datetime.fromtimestamp(NOW + offset_s, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deserialize(raw, type_name):
    return _API.deserialize(types.SimpleNamespace(data=json.dumps(raw)), type_name)


class _Response:
    """Like urllib3's streaming response of a watch request."""

    def __init__(self, server, q):
        self.server, self.q, self.closed = server, q, False

    def stream(self, amt=None, decode_content=False):
        while not self.closed and not self.server.shutdown.is_set():
            try:
                item = self.q.get(timeout=0.01)
            except queue.Empty:
                continue
            if item is _END:
                return
            yield (json.dumps(item) + "\n").encode("utf-8")

    def close(self):
        self.closed = True

    def release_conn(self):
        pass


class FakeServer:
    """Pods and events of several namespaces, with resourceVersions, a watch queue per (kind, ns), and
    scripted failures."""

    TYPES = {"pods": ("Pod", "V1PodList"), "events": ("Event", "CoreV1EventList")}

    def __init__(self):
        self.lock = threading.Lock()
        self.rv = 100
        self.objects = {}  # (kind, ns) -> name -> raw
        self.queues = {}  # (kind, ns) -> queue of watch events
        self.calls = []  # (kind, ns, "list"|"watch", kwargs)
        self.fail_lists = {}  # (kind, ns) -> number of list calls that fail with 500
        self.shutdown = threading.Event()

    def q(self, kind, ns):
        with self.lock:
            return self.queues.setdefault((kind, ns), queue.Queue())

    def _next_rv(self):
        self.rv += 1
        return str(self.rv)

    # ---------------------------------------------------------- mutations
    def seed(self, kind, ns, raw):
        """Exists before the cache starts (no watch event)."""
        with self.lock:
            raw["metadata"]["resourceVersion"] = self._next_rv()
            self.objects.setdefault((kind, ns), {})[raw["metadata"]["name"]] = raw

    def emit(self, kind, ns, etype, raw):
        with self.lock:
            raw["metadata"]["resourceVersion"] = self._next_rv()
            store = self.objects.setdefault((kind, ns), {})
            if etype == "DELETED":
                store.pop(raw["metadata"]["name"], None)
            else:
                store[raw["metadata"]["name"]] = raw
        self.q(kind, ns).put({"type": etype, "object": raw})

    def bookmark(self, kind, ns):
        with self.lock:
            rv = self._next_rv()
        self.q(kind, ns).put({"type": "BOOKMARK", "object": {"kind": self.TYPES[kind][0], "apiVersion": "v1",
                                                              "metadata": {"resourceVersion": rv}}})
        return rv

    def expire(self, kind, ns):
        self.q(kind, ns).put({"type": "ERROR", "object": {"kind": "Status", "apiVersion": "v1", "status": "Failure",
                                                           "message": "too old resource version", "reason": "Expired",
                                                           "code": 410}})

    def end_stream(self, kind, ns):
        self.q(kind, ns).put(_END)

    # ----------------------------------------------------------------- API
    def _list_or_watch(self, kind, ns, **kw):
        if kw.get("watch"):
            self.calls.append((kind, ns, "watch", kw))
            return _Response(self, self.q(kind, ns))
        self.calls.append((kind, ns, "list", kw))
        with self.lock:
            if self.fail_lists.get((kind, ns), 0) > 0:
                self.fail_lists[(kind, ns)] -= 1
                raise client.rest.ApiException(status=500, reason="etcd unavailable")
            items = [self.objects.get((kind, ns), {})[k] for k in sorted(self.objects.get((kind, ns), {}))]
            raw = {"apiVersion": "v1", "kind": self.TYPES[kind][0] + "List", "metadata": {"resourceVersion": str(self.rv)},
                   "items": json.loads(json.dumps(items))}
        return _deserialize(raw, self.TYPES[kind][1])

    def core(self):
        server = self

        class Core:
            def list_namespaced_pod(self, namespace, **kw):
                """:param bool watch: watch
                :return: V1PodList
                """
                return server._list_or_watch("pods", namespace, **kw)

            def list_namespaced_event(self, namespace, **kw):
                """:param bool watch: watch
                :return: CoreV1EventList
                """
                return server._list_or_watch("events", namespace, **kw)

        return Core()


class FakeCustom:
    def __init__(self, usage):
        self.usage = usage

    def list_namespaced_custom_object(self, group, version, ns, plural):
        return {"items": [{"metadata": {"name": n}, "containers": [{"usage": {"cpu": c, "memory": m}}]}
                          for n, (c, m) in self.usage.get(ns, {}).items()]}


def pod(name, ns="shop", status="running", restarts=0, start=-600, owner="ReplicaSet", node="node-1"):
    state = {"waiting": {"reason": "CrashLoopBackOff"}} if status == "crash" else {"running": {"startedAt": _iso(start)}}
    cs = {"name": "app", "image": "app:1", "imageID": "", "ready": status == "running", "restartCount": restarts,
          "state": state}
    if restarts:
        cs["lastState"] = {"terminated": {"reason": "OOMKilled", "exitCode": 137, "message": "killed: ünïcode"}}
    owners = [{"apiVersion": "apps/v1", "kind": owner, "name": name.rsplit("-", 1)[0], "uid": "u-" + name,
               "controller": True}] if owner else []
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": ns, "uid": "uid-" + name, "creationTimestamp": _iso(start - 5),
                         "ownerReferences": owners},
            "spec": {"nodeName": node, "containers": [{"name": "app", "image": "app:1"}]},
            "status": {"phase": "Running", "startTime": _iso(start), "containerStatuses": [cs]}}


def event(name, obj_name, ns="shop", kind="Pod", etype="Warning", reason="BackOff", age=-30, count=None, msg="m"):
    raw = {"apiVersion": "v1", "kind": "Event",
           "metadata": {"name": name, "namespace": ns, "uid": "uid-" + name},
           "involvedObject": {"kind": kind, "name": obj_name, "namespace": ns},
           "reason": reason, "message": msg, "type": etype, "lastTimestamp": _iso(age)}
    if count is not None:
        raw["count"] = count
    return raw


def list_sources(server, custom, namespaces):
    """The list-based sources over the same fake API (no kubeconfig)."""
    k = _KubeReader.__new__(_KubeReader)
    k.core, k.custom, k.namespaces, k.event_window_s = server.core(), custom, list(namespaces), 300
    ps, es = KubernetesPodSource.__new__(KubernetesPodSource), KubernetesEventSource.__new__(KubernetesEventSource)
    ps.k = es.k = k
    return ps, es


def wait_for(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.005)
    return False


@pytest.fixture
def frozen(monkeypatch):
    monkeypatch.setattr(time, "time", lambda: NOW)


@pytest.fixture
def server():
    s = FakeServer()
    yield s
    s.shutdown.set()


def make_cache(server, namespaces=("shop",), **kw):
    kw.setdefault("backoff_s", 0.01)
    kw.setdefault("max_backoff_s", 0.05)
    cache = WatchCache(namespaces, core=server.core(), **kw)
    real_stop = cache.stop

    def stop():  # end the fake streams too, as the server's watch timeout would
        cache._stop.set()
        server.shutdown.set()
        real_stop()

    cache.stop = stop
    return cache


def names(cache, ns="shop"):
    return [p.metadata.name for p in cache.pods(ns)]


# ------------------------------------------------------------------ tests
def test_list_then_added_modified_deleted(server):
    server.seed("pods", "shop", pod("cart-1"))
    cache = make_cache(server).start()
    try:
        assert cache.wait_synced(5)
        assert names(cache) == ["cart-1"]
        lists = [c for c in server.calls if c[2] == "list" and c[0] == "pods"]
        watches = [c for c in server.calls if c[2] == "watch" and c[0] == "pods"]
        assert len(lists) == 1 and watches[0][3]["resource_version"] == "101"
        assert watches[0][3]["allow_watch_bookmarks"] is True and watches[0][3]["timeout_seconds"] > 0

        cache.on_change.clear()
        server.emit("pods", "shop", "ADDED", pod("api-1"))
        assert wait_for(lambda: names(cache) == ["api-1", "cart-1"])
        assert cache.on_change.is_set()
        server.emit("pods", "shop", "MODIFIED", pod("cart-1", status="crash", restarts=4))
        assert wait_for(lambda: cache.pods("shop")[1].status.container_statuses[0].restart_count == 4)
        server.emit("pods", "shop", "DELETED", pod("api-1"))
        assert wait_for(lambda: names(cache) == ["cart-1"])
        assert len([c for c in server.calls if c[2] == "list" and c[0] == "pods"]) == 1  # no re-list for any of it
    finally:
        cache.stop()


def test_bookmark_moves_resource_version_without_change(server):
    cache = make_cache(server).start()
    try:
        assert cache.wait_synced(5)
        cache.on_change.clear()
        rv = server.bookmark("pods", "shop")
        assert wait_for(lambda: cache.status()["pods/shop"]["resource_version"] == rv)
        assert not cache.on_change.is_set() and names(cache) == []
        server.end_stream("pods", "shop")  # server timeout: watch again from the bookmark, no re-list
        assert wait_for(lambda: len([c for c in server.calls if c[0] == "pods" and c[2] == "watch"]) == 2)
        assert [c for c in server.calls if c[0] == "pods" and c[2] == "watch"][1][3]["resource_version"] == rv
        assert cache.status()["pods/shop"]["lists"] == 1
    finally:
        cache.stop()


def test_410_gone_relists_and_catches_up(server):
    server.seed("pods", "shop", pod("cart-1"))
    cache = make_cache(server).start()
    try:
        assert cache.wait_synced(5)
        # changes the watch never delivered (they happened while the stream was gone) ...
        with server.lock:
            server.objects[("pods", "shop")].pop("cart-1")
            fresh = pod("new-1")
            fresh["metadata"]["resourceVersion"] = "150"
            server.objects[("pods", "shop")]["new-1"] = fresh
            server.rv = 150
        server.expire("pods", "shop")  # ... then 410: the cache must re-list to see them
        assert wait_for(lambda: cache.status()["pods/shop"]["lists"] == 2)
        assert wait_for(lambda: names(cache) == ["new-1"])
        last_watch = [c for c in server.calls if c[0] == "pods" and c[2] == "watch"][-1]
        assert last_watch[3]["resource_version"] == "150"
    finally:
        cache.stop()


def test_errors_back_off_and_report_not_ready_until_listed(server):
    server.fail_lists[("pods", "shop")] = 3
    cache = make_cache(server, backoff_s=0.05, max_backoff_s=0.2).start()
    try:
        with pytest.raises(CacheNotReady):
            cache.pods("shop")  # never listed yet: no data is not "no pods"
        t0 = time.monotonic()
        assert cache.wait_synced(5)
        assert time.monotonic() - t0 >= 0.05 + 0.1 + 0.2 * 0.9  # 3 failures: 0.05 + 0.1 + 0.2 s of backoff
        assert len([c for c in server.calls if c[0] == "pods" and c[2] == "list"]) == 4
        assert cache.status()["pods/shop"]["ready"] and cache.status()["pods/shop"]["error"] == ""
    finally:
        cache.stop()


def test_long_failing_stream_makes_cache_not_ready(server):
    cache = make_cache(server, max_stale_s=0.1, backoff_s=0.05, max_backoff_s=0.05).start()
    try:
        assert cache.wait_synced(5)
        server.fail_lists[("pods", "shop")] = 10 ** 6  # API down from now on
        server.q("pods", "shop").put({"type": "ERROR", "object": {"code": 500, "reason": "x", "message": "boom"}})
        assert wait_for(lambda: not cache.status()["pods/shop"]["ready"], 3)
        with pytest.raises(CacheNotReady):
            cache.pods("shop")
        server.fail_lists[("pods", "shop")] = 0  # API back
        assert wait_for(lambda: cache.status()["pods/shop"]["ready"], 3)
    finally:
        cache.stop()


def test_wait_for_change_wakes_early_and_clears():
    ev = threading.Event()
    threading.Timer(0.05, ev.set).start()
    t0 = time.monotonic()
    assert wait_for_change(ev, 5.0, min_wait_s=0.1)
    assert 0.1 <= time.monotonic() - t0 < 3.0 and not ev.is_set()  # well below the 5 s timeout (slack for a busy CI)
    assert not wait_for_change(ev, 0.05)


def test_cached_sources_give_the_same_samples_as_list_sources(server, frozen):
    namespaces = ("shop", "payments")
    for ns in namespaces:
        server.seed("pods", ns, pod(f"cart-7d9f8c6b5-{ns[:5]}x", ns=ns, status="crash", restarts=3))
        server.seed("pods", ns, pod(f"api-5c4d7b9f8-{ns[:5]}y", ns=ns))
        server.seed("pods", ns, pod("standalone", ns=ns, owner=None))
        server.seed("events", ns, event("cart.1", f"cart-7d9f8c6b5-{ns[:5]}x", ns=ns, reason="BackOff", count=7))
        server.seed("events", ns, event("cart.2", f"cart-7d9f8c6b5-{ns[:5]}x", ns=ns, reason="OOMKilling", age=-900))
        server.seed("events", ns, event("gone.1", "old-6b8f9d7c5-abcde", ns=ns, reason="Killing", etype="Normal"))
        server.seed("events", ns, event("rs.1", "cart-7d9f8c6b5", ns=ns, kind="ReplicaSet", etype="Normal",
                                        reason="SuccessfulCreate"))
        server.seed("events", ns, event("dep.1", "cart", ns=ns, kind="Deployment", reason="ProgressDeadlineExceeded"))
    custom = FakeCustom({"shop": {"cart-7d9f8c6b5-shopx": ("250m", "512Mi")}, "payments": {}})
    list_pods, list_events = list_sources(server, custom, namespaces)
    cache = make_cache(server, namespaces).start()
    try:
        assert cache.wait_synced(5)
        pods, events = CachedPodSource(cache, custom=custom), CachedEventSource(cache)

        def same(n_pods, n_events):
            a, b = list_pods.poll(), pods.poll()
            c, d = list_events.poll(), events.poll()
            return a == b and c == d and len(a) == n_pods and len(c) == n_events

        assert same(6, 10)
        sample = {p.pod: p for p in pods.poll()}["cart-7d9f8c6b5-shopx"]
        assert sample.cpu_cores == 0.25 and sample.workload == "cart" and sample.restarts == 3
        assert any("OOMKilled" in e for e in sample.events) and not any("OOMKilling" in e for e in sample.events)

        # changes through the watch stream: the cache must follow exactly what a fresh list would show
        server.emit("pods", "shop", "MODIFIED", pod("standalone", ns="shop", status="crash", restarts=1, owner=None))
        server.emit("pods", "payments", "DELETED", pod("api-5c4d7b9f8-payme" + "y", ns="payments"))
        server.emit("events", "shop", "ADDED", event("standalone.1", "standalone", reason="Unhealthy", msg="probe ✗ \"x\""))
        server.emit("events", "shop", "MODIFIED", event("cart.1", "cart-7d9f8c6b5-shopx", reason="BackOff", count=9))
        server.emit("events", "payments", "DELETED", event("dep.1", "cart", ns="payments", kind="Deployment"))
        server.bookmark("pods", "shop")
        assert wait_for(lambda: same(5, 10))
    finally:
        cache.stop()


def test_unknown_namespace_is_an_error(server):
    cache = make_cache(server)
    with pytest.raises(KeyError):
        cache.pods("other")
