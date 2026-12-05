"""Prometheus metrics and OpenTelemetry traces for the control loop.

Both are optional. If prometheus_client or the OpenTelemetry SDK is not installed, or telemetry is not
configured, every call below is a cheap no-op (one attribute check). A telemetry failure never reaches
the caller: the loop must survive it, as it survives a failing detector.

Use (the module functions act on the current Telemetry object; the default one is off):

    from kavach import telemetry
    telemetry.configure_from_env()          # once at start-up: KAVACH_METRICS_PORT, OTEL_EXPORTER_OTLP_ENDPOINT
    with telemetry.tick() as span:          # counts the tick, times it, opens the "kavach.tick" span
        with telemetry.span("kavach.detect"):
            ...
        telemetry.signals(signals)          # anomalous signals by detector
        telemetry.incident("pod_failure")
        telemetry.fix("isolate_pod", "verified")

Metric names (prefix kavach_) are listed in METRICS; deploy/grafana/kavach-dashboard.json uses only these
and standard cAdvisor names (tests/test_telemetry.py checks this).
"""
from __future__ import annotations

import contextlib
import logging
import os
import platform
import threading
import time
from typing import Any, Dict, Iterable, Iterator, Mapping, Optional, Tuple

log = logging.getLogger(__name__)

VERSION = "0.6"

try:  # optional: metrics
    import prometheus_client as _prom
except ImportError:  # pragma: no cover - depends on the environment
    _prom = None

try:  # optional: traces
    from opentelemetry.sdk.resources import Resource as _Resource
    from opentelemetry.sdk.trace import TracerProvider as _TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor as _BatchSpanProcessor
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor as _SimpleSpanProcessor
except ImportError:  # pragma: no cover - depends on the environment
    _TracerProvider = None

PREFIX = "kavach_"

# name (without prefix) -> (type, labels, help). Counters are exposed with a _total suffix.
METRICS: Dict[str, Tuple[str, Tuple[str, ...], str]] = {
    "ticks": ("counter", (), "Control-loop ticks run."),
    "tick_duration_seconds": ("histogram", (), "Duration of one control-loop tick."),
    "signals": ("counter", ("detector",), "Anomalous signals, by detector."),
    "incidents": ("counter", ("category",), "Incidents handled, by diagnosis category."),
    "plans": ("counter", ("remedy",), "Remedy plans that reached the guards, by remedy."),
    "guard_blocks": ("counter", ("guard",), "Plans blocked, by the guard that blocked them."),
    "approvals": ("counter", ("decision",), "Approval decisions: approved, rejected or automatic."),
    "fixes": ("counter", ("remedy", "outcome"), "Applied fixes, by outcome: verified, rolled_back or failed."),
    "escalations": ("counter", (), "Incidents handed to a person."),
    "investigations": ("counter", ("model", "outcome"), "LLM investigations, by model and outcome."),
    "sie_requests": ("counter", ("function", "status"), "Superlinked SIE requests, by function and status."),
    "guard_health": ("gauge", (), "1 while the last red-team run proved the guards hold, else 0."),
    "autonomy_enabled": ("gauge", (), "1 while some remedy may run without a person, else 0."),
    "leader": ("gauge", (), "1 while this replica holds the leader lease (1 without leader election)."),
    "build": ("info", (), "Kavach build information."),
}

TICK_BUCKETS = (0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15, 30, 60, 120, 300)

# Closed label sets: an unexpected value is counted as "other" so a bug cannot explode the series count.
APPROVAL_DECISIONS = ("approved", "rejected", "automatic")
FIX_OUTCOMES = ("verified", "rolled_back", "failed")
INVESTIGATION_OUTCOMES = ("proven", "unsure", "error", "skipped")
SIE_STATUSES = ("ok", "cached", "error", "fallback", "budget")
MAX_LABEL_LEN = 64


def _label(value: Any) -> str:
    text = str(value) if value is not None else ""
    return (text or "unknown")[:MAX_LABEL_LEN]


def _closed(value: Any, allowed: Tuple[str, ...]) -> str:
    text = str(value)
    return text if text in allowed else "other"


class _NoopSpan:
    """Stands in for an OpenTelemetry span when tracing is off."""

    def set_attribute(self, key: str, value: Any) -> None:
        pass

    def set_attributes(self, attributes: Mapping[str, Any]) -> None:
        pass

    def add_event(self, name: str, attributes: Optional[Mapping[str, Any]] = None) -> None:
        pass

    def record_exception(self, exception: BaseException) -> None:
        pass

    def is_recording(self) -> bool:
        return False


_NOOP_SPAN = _NoopSpan()


def _attr(value: Any) -> Any:
    """OpenTelemetry takes str, bool, int, float (or sequences of one type); anything else becomes text."""
    if isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
        return list(value)
    return str(value)


class Telemetry:
    """Metrics and traces of one process. Built off by default: Telemetry() costs nothing."""

    def __init__(self, *, metrics: bool = False, tracing: bool = False, service_name: str = "kavach",
                 tracing_endpoint: Optional[str] = None, span_exporter=None, registry=None):
        self._m: Optional[Dict[str, Any]] = None
        self.registry = None
        self._tracer = None
        self._provider = None
        self._servers: list = []
        if metrics:
            if _prom is None:
                log.warning("metrics requested but prometheus_client is not installed: metrics off")
            else:
                self.registry = registry if registry is not None else _prom.CollectorRegistry(auto_describe=True)
                self._m = self._build_metrics(self.registry)
        if tracing or span_exporter is not None:
            if _TracerProvider is None:
                log.warning("tracing requested but opentelemetry-sdk is not installed: tracing off")
            else:
                self._provider, self._tracer = self._build_tracer(service_name, tracing_endpoint, span_exporter)

    # ------------------------------------------------------------ set-up
    @staticmethod
    def _build_metrics(registry) -> Dict[str, Any]:
        m: Dict[str, Any] = {}
        for name, (kind, labels, doc) in METRICS.items():
            full = PREFIX + name
            if kind == "counter":
                m[name] = _prom.Counter(full, doc, labels, registry=registry)
            elif kind == "gauge":
                m[name] = _prom.Gauge(full, doc, labels, registry=registry)
            elif kind == "histogram":
                m[name] = _prom.Histogram(full, doc, labels, buckets=TICK_BUCKETS, registry=registry)
            elif kind == "info":
                m[name] = _prom.Info(full, doc, labels, registry=registry)
        m["build"].info({"version": VERSION, "python": platform.python_version()})
        m["leader"].set(1)  # a single replica leads; leader election sets 0 on standbys
        return m

    @staticmethod
    def _build_tracer(service_name: str, endpoint: Optional[str], exporter):
        """Own provider, not the global one: set_tracer_provider can be called only once per process."""
        provider = _TracerProvider(resource=_Resource.create({"service.name": service_name,
                                                              "service.version": VERSION}))
        if exporter is not None:  # tests: an in-memory exporter, exported at span end
            provider.add_span_processor(_SimpleSpanProcessor(exporter))
        else:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

            if endpoint and not endpoint.rstrip("/").endswith("/v1/traces"):
                endpoint = endpoint.rstrip("/") + "/v1/traces"  # as the exporter does for the env variable
            provider.add_span_processor(_BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint or None)))
        return provider, provider.get_tracer("kavach", VERSION)

    @property
    def metrics_enabled(self) -> bool:
        return self._m is not None

    @property
    def tracing_enabled(self) -> bool:
        return self._tracer is not None

    def start_metrics_server(self, port: int, addr: str = "0.0.0.0"):
        """Serve /metrics on addr:port in a daemon thread. Port 0 picks a free port (server.server_port).
        Returns the server, or None when metrics are off."""
        if self._m is None:
            return None
        server, _thread = _prom.start_http_server(port, addr=addr, registry=self.registry)
        self._servers.append(server)
        log.info("metrics on http://%s:%s/metrics", addr, server.server_port)
        return server

    def metrics_text(self) -> bytes:
        """The Prometheus text exposition (empty when metrics are off)."""
        return _prom.generate_latest(self.registry) if self._m is not None else b""

    def shutdown(self) -> None:
        for server in self._servers:
            with contextlib.suppress(Exception):
                server.shutdown()
                server.server_close()
        self._servers = []
        if self._provider is not None:
            with contextlib.suppress(Exception):
                self._provider.shutdown()

    # ------------------------------------------------------------ traces
    @contextlib.contextmanager
    def span(self, name: str, **attrs: Any) -> Iterator[Any]:
        """A trace span around a block; yields the span (or a no-op stand-in) for set_attribute()."""
        if self._tracer is None:
            yield _NOOP_SPAN
            return
        try:
            cm = self._tracer.start_as_current_span(name, attributes={k: _attr(v) for k, v in attrs.items()})
            span = cm.__enter__()
        except Exception:  # noqa: BLE001 - tracing must never stop the loop
            log.debug("span %s not started", name, exc_info=True)
            yield _NOOP_SPAN
            return
        try:
            yield span
        except BaseException as e:
            cm.__exit__(type(e), e, e.__traceback__)  # records the exception and sets the error status
            raise
        else:
            cm.__exit__(None, None, None)

    # ----------------------------------------------------------- metrics
    def _inc(self, name: str, *labels: str, n: float = 1) -> None:
        if self._m is None:
            return
        try:
            metric = self._m[name]
            (metric.labels(*labels) if labels else metric).inc(n)
        except Exception:  # noqa: BLE001
            log.debug("metric %s not counted", name, exc_info=True)

    def _set(self, name: str, value: float) -> None:
        if self._m is None:
            return
        try:
            self._m[name].set(value)
        except Exception:  # noqa: BLE001
            log.debug("metric %s not set", name, exc_info=True)

    @contextlib.contextmanager
    def tick(self, **attrs: Any) -> Iterator[Any]:
        """Wrap one Controller.tick(): counts it, times it, and opens the "kavach.tick" span.
        A tick that raises is still counted and timed."""
        started = time.perf_counter()
        try:
            with self.span("kavach.tick", **attrs) as span:
                yield span
        finally:
            self._inc("ticks")
            if self._m is not None:
                try:
                    self._m["tick_duration_seconds"].observe(time.perf_counter() - started)
                except Exception:  # noqa: BLE001
                    log.debug("tick duration not observed", exc_info=True)

    def signals(self, signals: Iterable[Any]) -> None:
        """Count the anomalous signals of one tick by detector (objects with .detector and .is_anomaly)."""
        if self._m is None:
            return
        counts: Dict[str, int] = {}
        for s in signals:
            if getattr(s, "is_anomaly", False):
                det = _label(getattr(s, "detector", ""))
                counts[det] = counts.get(det, 0) + 1
        for det, n in counts.items():
            self._inc("signals", det, n=n)

    def signal(self, detector: str, n: int = 1) -> None:
        self._inc("signals", _label(detector), n=n)

    def incident(self, category: str) -> None:
        self._inc("incidents", _label(category))

    def plan(self, remedy: str) -> None:
        self._inc("plans", _label(remedy))

    def guard_block(self, guard: str) -> None:
        self._inc("guard_blocks", _label(guard))

    def approval(self, decision: str) -> None:
        """decision: approved | rejected | automatic."""
        self._inc("approvals", _closed(decision, APPROVAL_DECISIONS))

    def fix(self, remedy: str, outcome: str) -> None:
        """outcome: verified | rolled_back | failed."""
        self._inc("fixes", _label(remedy), _closed(outcome, FIX_OUTCOMES))

    def escalation(self) -> None:
        self._inc("escalations")

    def investigation(self, model: str, outcome: str) -> None:
        """outcome: proven | unsure | error | skipped."""
        self._inc("investigations", _label(model), _closed(outcome, INVESTIGATION_OUTCOMES))

    def sie_request(self, function: str, status: str) -> None:
        """function: classify, extract, rerank, guard, encode, encode-batch, decide, chat.
        status: ok | cached | error | budget for each request, and fallback once for each answer that came
        from the offline stand-in (after an error or a budget refusal, so do not add it to the error count)."""
        self._inc("sie_requests", _label(function), _closed(status, SIE_STATUSES))

    def guard_health(self, ok: bool) -> None:
        self._set("guard_health", 1 if ok else 0)

    def autonomy(self, enabled: bool) -> None:
        self._set("autonomy_enabled", 1 if enabled else 0)

    def leader(self, is_leader: bool) -> None:
        self._set("leader", 1 if is_leader else 0)

    def build_info(self, **info: str) -> None:
        """Extra build labels (e.g. mode, shard). version and python are always set."""
        if self._m is None:
            return
        try:
            self._m["build"].info({"version": VERSION, "python": platform.python_version(),
                                   **{k: _label(v) for k, v in info.items()}})
        except Exception:  # noqa: BLE001
            log.debug("build info not set", exc_info=True)


# ---------------------------------------------------------------- the process-wide object
_current = Telemetry()
_lock = threading.Lock()


def get() -> Telemetry:
    return _current


def use(t: Telemetry) -> Telemetry:
    """Make `t` the process-wide telemetry (tests); returns the previous one."""
    global _current
    with _lock:
        previous, _current = _current, t
    return previous


def configure(*, metrics: bool = False, tracing: bool = False, service_name: str = "kavach",
              tracing_endpoint: Optional[str] = None, span_exporter=None) -> Telemetry:
    """Replace the process-wide telemetry. The old one is shut down."""
    previous = use(Telemetry(metrics=metrics, tracing=tracing, service_name=service_name,
                             tracing_endpoint=tracing_endpoint, span_exporter=span_exporter))
    previous.shutdown()
    return _current


def configure_from_env(env: Optional[Mapping[str, str]] = None, metrics_port: Optional[int] = None) -> Telemetry:
    """Start-up wiring. Metrics are on when a port is given (argument or KAVACH_METRICS_PORT, 0 = off);
    the /metrics server listens on KAVACH_METRICS_ADDR (default 0.0.0.0). Tracing is on when
    OTEL_EXPORTER_OTLP_ENDPOINT (or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT) is set and OTEL_SDK_DISABLED is not
    "true"; the service name is OTEL_SERVICE_NAME (default kavach)."""
    env = os.environ if env is None else env
    if metrics_port is None:
        raw = (env.get("KAVACH_METRICS_PORT") or "").strip()
        metrics_port = int(raw) if raw.isdigit() else 0
    endpoint = env.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or env.get("OTEL_EXPORTER_OTLP_ENDPOINT") or ""
    tracing = bool(endpoint) and (env.get("OTEL_SDK_DISABLED") or "").lower() != "true"
    t = configure(metrics=metrics_port > 0, tracing=tracing,
                  service_name=env.get("OTEL_SERVICE_NAME") or "kavach",
                  # None: the exporter reads the env itself (and appends /v1/traces to the base endpoint)
                  tracing_endpoint=None)
    if metrics_port > 0:
        try:
            t.start_metrics_server(metrics_port, env.get("KAVACH_METRICS_ADDR") or "0.0.0.0")
        except OSError as e:  # port taken: run without the endpoint rather than not at all
            log.warning("metrics server not started on port %s: %s", metrics_port, e)
    return t


def start_metrics_server(port: int, addr: str = "0.0.0.0"):
    return _current.start_metrics_server(port, addr)


# Module-level shortcuts to the process-wide object (what the controller calls).
def span(name: str, **attrs: Any):
    return _current.span(name, **attrs)


def tick(**attrs: Any):
    return _current.tick(**attrs)


def signals(items: Iterable[Any]) -> None:
    _current.signals(items)


def signal(detector: str, n: int = 1) -> None:
    _current.signal(detector, n)


def incident(category: str) -> None:
    _current.incident(category)


def plan(remedy: str) -> None:
    _current.plan(remedy)


def guard_block(guard: str) -> None:
    _current.guard_block(guard)


def approval(decision: str) -> None:
    _current.approval(decision)


def fix(remedy: str, outcome: str) -> None:
    _current.fix(remedy, outcome)


def escalation() -> None:
    _current.escalation()


def investigation(model: str, outcome: str) -> None:
    _current.investigation(model, outcome)


def sie_request(function: str, status: str) -> None:
    _current.sie_request(function, status)


def guard_health(ok: bool) -> None:
    _current.guard_health(ok)


def autonomy(enabled: bool) -> None:
    _current.autonomy(enabled)


def leader(is_leader: bool) -> None:
    _current.leader(is_leader)


def build_info(**info: str) -> None:
    _current.build_info(**info)
