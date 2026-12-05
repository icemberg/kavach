"""Informer-style cache of Pods and Events: one list + one watch stream per namespace and kind.

The list-based sources (k8s_sources.KubernetesPodSource / KubernetesEventSource) list every pod and every
event of every namespace at each tick. With many namespaces that is most of the API load. This cache
lists once, then follows a watch stream, and the cached sources read memory:

    WatchCache(namespaces).start()  ->  CachedPodSource(cache), CachedEventSource(cache)

Each (kind, namespace) has a reflector thread:
    list (paged)  ->  replace the namespace in the store, remember resourceVersion
    watch from that resourceVersion with allowWatchBookmarks:
        ADDED / MODIFIED -> put, DELETED -> remove, BOOKMARK -> only move the resourceVersion on
        stream ends (server timeout) -> watch again from the last resourceVersion (no re-list)
        410 Gone (resourceVersion too old) -> re-list at once
        any other error -> wait (exponential backoff, capped), then re-list
Every change sets `on_change` (a threading.Event), so the loop can wake early instead of waiting for the
next tick (see wait_for_change).

The cached sources produce exactly the same samples as the list-based ones: they ARE those classes, with
a reader that answers pods(ns)/events(ns) from the cache (objects sorted by name, the order the API server
lists them in). Pod metrics (metrics.k8s.io) cannot be watched; they are still read once per tick.

A cache that has not finished its first list, or whose stream has failed for longer than max_stale_s,
raises CacheNotReady: the controller records a source error instead of acting on stale or empty data.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from kavach.adapters.k8s_sources import KubernetesEventSource, KubernetesPodSource, _KubeReader

log = logging.getLogger(__name__)

KINDS = ("pods", "events")
_LIST_FN = {"pods": "list_namespaced_pod", "events": "list_namespaced_event"}


class CacheNotReady(RuntimeError):
    """The cache has no trustworthy copy of this namespace yet (first list pending or stream failing)."""


def _status(e: BaseException) -> int:
    try:
        return int(getattr(e, "status", 0) or 0)
    except (TypeError, ValueError):
        return 0


class _Gone(Exception):
    """410: the resourceVersion is too old to watch from; re-list."""


class _Store:
    """namespace -> name -> object; thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: Dict[str, Dict[str, object]] = {}

    def replace(self, ns: str, items: Iterable) -> None:
        fresh = {o.metadata.name: o for o in items}
        with self._lock:
            self._data[ns] = fresh

    def put(self, ns: str, obj) -> None:
        with self._lock:
            self._data.setdefault(ns, {})[obj.metadata.name] = obj

    def delete(self, ns: str, obj) -> None:
        with self._lock:
            self._data.get(ns, {}).pop(obj.metadata.name, None)

    def list(self, ns: str) -> List:
        with self._lock:
            objs = dict(self._data.get(ns, {}))
        return [objs[k] for k in sorted(objs)]  # the API server lists in key (= name) order

    def count(self) -> int:
        with self._lock:
            return sum(len(v) for v in self._data.values())


class _Reflector:
    def __init__(self, cache: "WatchCache", kind: str, ns: str):
        self.cache, self.kind, self.ns = cache, kind, ns
        self.store = cache._stores[kind]
        self.list_fn = getattr(cache.core, _LIST_FN[kind])
        self.synced = False
        self.error_since: Optional[float] = None  # monotonic; None = healthy
        self.last_error = ""
        self.resource_version = ""
        self.lists = 0
        self._watch = None
        self.thread = threading.Thread(target=self._run, name=f"watch-{kind}-{ns}", daemon=True)

    # --------------------------------------------------------------- health
    def _ok(self) -> None:
        self.error_since, self.last_error = None, ""

    def _failed(self, e: BaseException) -> None:
        if self.error_since is None:
            self.error_since = time.monotonic()
        self.last_error = f"{type(e).__name__}: {str(e)[:200]}"

    def ready(self) -> bool:
        if not self.synced:
            return False
        return self.error_since is None or time.monotonic() - self.error_since < self.cache.max_stale_s

    # ----------------------------------------------------------------- loop
    def _run(self) -> None:
        c = self.cache
        delay = c.backoff_s
        rv: Optional[str] = None
        while not c._stop.is_set():
            try:
                if rv is None:
                    rv = self._list()
                rv = self._watch_once(rv)
                delay = c.backoff_s
            except _Gone:
                rv = None  # re-list at once
            except Exception as e:  # noqa: BLE001 - API down, timeout, 403...: back off, then re-list
                if _status(e) == 410:
                    rv = None
                    continue
                self._failed(e)
                log.warning("watch %s/%s: %s (retry in %.1fs)", self.kind, self.ns, self.last_error, delay)
                c._stop.wait(delay)
                delay = min(delay * 2, c.max_backoff_s)
                rv = None

    def _list(self) -> str:
        c = self.cache
        items: List = []
        token, rv = None, ""
        while True:
            kw = {"limit": c.page_size, "_request_timeout": c.request_timeout_s}
            if token:
                kw["_continue"] = token
            resp = self.list_fn(self.ns, **kw)
            items += list(resp.items or [])
            rv = resp.metadata.resource_version or rv
            token = getattr(resp.metadata, "_continue", None)
            if not token:
                break
        self.store.replace(self.ns, items)
        self.resource_version, self.synced = rv, True
        self.lists += 1
        self._ok()
        c.on_change.set()
        return rv

    def _watch_once(self, rv: str) -> str:
        c = self.cache
        w = c.watch_factory()
        self._watch = w
        stream = w.stream(self.list_fn, self.ns, resource_version=rv, allow_watch_bookmarks=True,
                          timeout_seconds=c.watch_timeout_s, _request_timeout=c.watch_timeout_s + c.request_timeout_s)
        for ev in stream:
            if c._stop.is_set():
                w.stop()
                break
            kind = ev.get("type")
            raw = ev.get("raw_object") or {}
            if kind == "ERROR":  # the client raises for these; handled here too in case it yields them
                if raw.get("code") == 410:
                    raise _Gone()
                raise RuntimeError(f"watch error {raw.get('code')}: {raw.get('message', '')[:200]}")
            if kind == "BOOKMARK":
                rv = ((raw.get("metadata") or {}).get("resourceVersion")) or rv
            else:
                obj = ev["object"]
                if kind in ("ADDED", "MODIFIED"):
                    self.store.put(self.ns, obj)
                elif kind == "DELETED":
                    self.store.delete(self.ns, obj)
                else:
                    continue
                rv = obj.metadata.resource_version or rv
                c.on_change.set()
            self.resource_version = rv
            self._ok()
        else:
            self._ok()  # the server closed the stream at its timeout: healthy, watch again from rv
        return rv


class WatchCache:
    def __init__(self, namespaces: Sequence[str], core=None, in_cluster: bool = False,
                 watch_factory: Optional[Callable[[], object]] = None, on_change: Optional[threading.Event] = None,
                 kinds: Sequence[str] = KINDS, watch_timeout_s: int = 300, request_timeout_s: float = 30.0,
                 backoff_s: float = 1.0, max_backoff_s: float = 30.0, max_stale_s: float = 60.0, page_size: int = 500):
        if core is None:
            from kubernetes import client, config

            (config.load_incluster_config if in_cluster else config.load_kube_config)()
            core = client.CoreV1Api()
        if watch_factory is None:
            from kubernetes import watch

            watch_factory = watch.Watch
        self.namespaces = list(namespaces)
        self.core, self.in_cluster, self.watch_factory = core, in_cluster, watch_factory
        self.on_change = on_change or threading.Event()
        self.watch_timeout_s, self.request_timeout_s = watch_timeout_s, request_timeout_s
        self.backoff_s, self.max_backoff_s, self.max_stale_s, self.page_size = backoff_s, max_backoff_s, max_stale_s, page_size
        self._stop = threading.Event()
        self._stores = {k: _Store() for k in kinds}
        self._reflectors: Dict[Tuple[str, str], _Reflector] = {
            (k, ns): _Reflector(self, k, ns) for k in kinds for ns in self.namespaces}

    # ------------------------------------------------------------ lifecycle
    def start(self) -> "WatchCache":
        for r in self._reflectors.values():
            if not r.thread.is_alive():
                r.thread.start()
        return self

    def stop(self, join_timeout_s: float = 1.0) -> None:
        """Stop all streams. A thread blocked in a quiet stream ends at the next event or the server's watch
        timeout; the threads are daemons, so this waits at most join_timeout_s in total."""
        self._stop.set()
        for r in self._reflectors.values():
            if r._watch is not None:
                r._watch.stop()
        end = time.monotonic() + join_timeout_s
        for r in self._reflectors.values():
            if r.thread.is_alive():
                r.thread.join(max(0.0, end - time.monotonic()))

    def wait_synced(self, timeout: float = 30.0) -> bool:
        """Block until every (kind, namespace) finished its first list; False on timeout."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if all(r.synced for r in self._reflectors.values()):
                return True
            self._stop.wait(0.02)
        return all(r.synced for r in self._reflectors.values())

    # ---------------------------------------------------------------- reads
    def _read(self, kind: str, ns: str) -> List:
        r = self._reflectors.get((kind, ns))
        if r is None:
            raise KeyError(f"{kind} of namespace {ns!r} are not cached")
        if not r.ready():
            why = "first list pending" if not r.synced else f"stream failing since {time.monotonic() - r.error_since:.0f}s"
            raise CacheNotReady(f"{kind}/{ns}: {why} {r.last_error}".strip())
        return self._stores[kind].list(ns)

    def pods(self, ns: str) -> List:
        return self._read("pods", ns)

    def events(self, ns: str) -> List:
        return self._read("events", ns)

    def status(self) -> Dict[str, Dict[str, object]]:
        """Per stream: synced, ready, resourceVersion, lists done, last error (for logs and /healthz)."""
        return {f"{k}/{ns}": {"synced": r.synced, "ready": r.ready(), "resource_version": r.resource_version,
                              "lists": r.lists, "error": r.last_error}
                for (k, ns), r in self._reflectors.items()}


def wait_for_change(on_change: threading.Event, timeout_s: float, min_wait_s: float = 0.0,
                    stop: Optional[threading.Event] = None) -> bool:
    """Sleep up to timeout_s, but return early (after at least min_wait_s) once on_change is set.
    Clears the event. True = woke because something changed. Use min_wait_s to stop an event storm
    from turning the loop into a busy loop."""
    t0 = time.monotonic()
    woke = on_change.wait(timeout_s)
    if woke and min_wait_s > 0:
        rest = min_wait_s - (time.monotonic() - t0)
        if rest > 0:
            (stop or threading.Event()).wait(rest)
    on_change.clear()
    return woke


# --------------------------------------------------------------- sources
class CachedKubeReader(_KubeReader):
    """_KubeReader whose pods/events come from the WatchCache; metrics and other calls use the API."""

    def __init__(self, cache: WatchCache, custom=None, event_window_s: float = 300):
        self.cache = cache
        self.namespaces = list(cache.namespaces)
        self.event_window_s = event_window_s
        self._custom = custom

    @property
    def core(self):
        return self.cache.core

    @property
    def custom(self):
        if self._custom is None:
            from kubernetes import client, config

            (config.load_incluster_config if self.cache.in_cluster else config.load_kube_config)()
            self._custom = client.CustomObjectsApi()
        return self._custom

    def pods(self, ns: str):
        return self.cache.pods(ns)

    def events(self, ns: str):
        return self.cache.events(ns)


class CachedPodSource(KubernetesPodSource):
    """KubernetesPodSource reading pods and Warning events from the cache (metrics still from the API)."""

    def __init__(self, cache: WatchCache, custom=None, event_window_s: float = 300):
        self.k = CachedKubeReader(cache, custom, event_window_s)


class CachedEventSource(KubernetesEventSource):
    """KubernetesEventSource reading events and pods from the cache (no API call per tick)."""

    def __init__(self, cache: WatchCache):
        self.k = CachedKubeReader(cache)
