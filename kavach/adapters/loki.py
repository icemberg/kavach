"""Pod log error statistics from Grafana Loki instead of one Kubernetes API log read per container.

LokiLogSource produces the same LogSample as KubernetesLogSource. Per watched namespace and poll:

  1. lines per pod   instant metric query  sum by (pod) (count_over_time({namespace="ns"}[W]))
  2. error lines     query_range           {namespace="ns"} |~ `<error or fatal pattern>`   (limit `max_lines`)
  3. only when (2) hit `max_lines`: exact error and fatal counts with two more count_over_time queries.

The error patterns are the ones KubernetesLogSource uses (kavach.detectors.service.ERROR_LINE and
FATAL_LINE); Loki pre-filters with them (RE2), and every returned line is checked again with the same
Python function (count_errors), so the numbers mean the same thing for both sources. RE2's \\b is
ASCII-only, Python's is Unicode: a keyword glued to a non-ASCII letter may be counted differently.

Window: from the end of the previous window to now - `lag_s` (Loki ingests with a delay), so no line
is counted twice. The first window is `first_window_s`. If a poll fails, the window is not moved on:
the next poll covers the missed time too (at most `max_window_s`).

Examples are attacker-writable text: control characters are removed and each one is cut to
`example_chars` characters before it reaches the detectors (and later the guard chain).

Pods with no lines in a window: KubernetesLogSource reports every running pod, also with 0 lines, and
the log-error baseline learns from those polls. Without the Kubernetes API, a pod seen in the last
`remember_s` seconds gets a zero sample. With `use_kube_api=True`, the running pods and their workload
come from the API (one pod list per namespace per poll), exactly like KubernetesLogSource.

Failure contract (Controller._poll): if Loki cannot be reached or rejects a query, poll() raises; the
controller records a `source_error` and uses no log data this tick.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Tuple

from kavach.adapters._http import HttpSourceError, JsonHttpClient
from kavach.adapters.prometheus import NAMESPACE
from kavach.domain.models import LogSample
from kavach.ports import LogSource

LABEL = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


class LokiError(HttpSourceError):
    """Loki answered with status "error" or an unexpected result type."""


def short_example(line: str, limit: int = 200) -> str:
    """One log line made safe to carry as evidence: no control characters (terminal escapes, newlines),
    at most `limit` characters."""
    return _CONTROL.sub(" ", line).strip()[:limit]


def _patterns() -> Tuple[str, str]:
    """(error, fatal) LogQL regexes from the patterns KubernetesLogSource uses. count_errors counts a
    fatal line as an error too, so the error regex matches either."""
    from kavach.detectors.service import ERROR_LINE, FATAL_LINE

    err, fat = ERROR_LINE.pattern, FATAL_LINE.pattern
    for p in (err, fat):
        if "`" in p:
            raise ValueError("error pattern cannot be put in a LogQL raw string")
    return f"(?i)(?:{err})|(?:{fat})", f"(?i)(?:{fat})"


class LokiLogSource(LogSource):
    def __init__(self, namespaces: Sequence[str], base_url: str, *, tenant: Optional[str] = None,
                 timeout: float = 15.0, bearer_token: Optional[str] = None, bearer_token_file: Optional[str] = None,
                 ca_file: Optional[str] = None, insecure_skip_verify: bool = False,
                 headers: Optional[Dict[str, str]] = None, namespace_label: str = "namespace", pod_label: str = "pod",
                 workload_label: str = "", max_lines: int = 2000, first_window_s: float = 20.0, lag_s: float = 2.0,
                 max_window_s: float = 300.0, example_chars: int = 200, remember_s: float = 300.0,
                 use_kube_api: bool = False, in_cluster: bool = False, kube=None,
                 client: Optional[JsonHttpClient] = None):
        """`tenant`: sent as X-Scope-OrgID (multi-tenant Loki). `namespace_label` / `pod_label`: the stream
        labels your log collector sets (Promtail and Grafana Alloy defaults: namespace, pod).
        `workload_label`: optional stream label that names the workload (e.g. "app")."""
        bad = [n for n in namespaces if not NAMESPACE.match(n)]
        if bad:
            raise ValueError(f"not a Kubernetes namespace name: {bad}")
        for lbl in (namespace_label, pod_label) + ((workload_label,) if workload_label else ()):
            if not LABEL.match(lbl):
                raise ValueError(f"not a Loki label name: {lbl!r}")
        if max_lines < 1:
            raise ValueError("max_lines must be >= 1")
        self.namespaces = list(namespaces)
        self.ns_label, self.pod_label, self.workload_label = namespace_label, pod_label, workload_label
        self.max_lines, self.first_window_s, self.lag_s = max_lines, first_window_s, lag_s
        self.max_window_s, self.example_chars, self.remember_s = max_window_s, example_chars, remember_s
        self.use_kube_api, self.in_cluster, self._kube = use_kube_api, in_cluster, kube
        hdrs = dict(headers or {})
        if tenant:
            hdrs["X-Scope-OrgID"] = tenant
        self.http = client or JsonHttpClient(base_url, timeout=timeout, bearer_token=bearer_token,
                                             bearer_token_file=bearer_token_file, ca_file=ca_file,
                                             insecure_skip_verify=insecure_skip_verify, headers=hdrs)
        self.error_re, self.fatal_re = _patterns()
        self._end: Optional[float] = None  # end of the last window that was read completely
        self._seen: Dict[Tuple[str, str], Tuple[str, float]] = {}  # (ns, pod) -> (workload, last time seen)
        self.last_window: Tuple[float, float] = (0.0, 0.0)
        self.last_truncated: List[str] = []  # namespaces whose error lines hit max_lines this poll

    # ------------------------------------------------------------ queries
    def _stream(self, ns: str) -> str:
        return "{" + f'{self.ns_label}="{ns}"' + "}"

    def _check(self, doc: Dict, kind: str) -> List[Dict]:
        if doc.get("status") != "success":
            raise LokiError(f"loki: {str(doc.get('error') or doc.get('message') or doc.get('status'))[:200]}")
        data = doc.get("data") or {}
        if data.get("resultType") != kind:
            raise LokiError(f"loki: expected {kind}, got {data.get('resultType')!r}")
        return [r for r in data.get("result") or [] if isinstance(r, dict)]

    def _count(self, selector: str, start: float, end: float) -> Dict[str, int]:
        """pod -> number of lines matching `selector` in (start, end]."""
        ms = max(1, int(round((end - start) * 1000)))
        query = f"sum by ({self.pod_label}) (count_over_time({selector}[{ms}ms]))"
        out: Dict[str, int] = {}
        for r in self._check(self.http.get("/loki/api/v1/query", {"query": query, "time": str(int(end * 1e9))}),
                             "vector"):
            pod = (r.get("metric") or {}).get(self.pod_label, "")
            value = r.get("value") or [None, "0"]
            try:
                n = int(float(value[1]))
            except (TypeError, ValueError, IndexError):
                continue
            if pod:
                out[pod] = out.get(pod, 0) + n
        return out

    def _error_lines(self, ns: str, start: float, end: float) -> Tuple[Dict[str, List[Tuple[int, str]]], Dict[str, str], int]:
        """-> (pod -> [(ns timestamp, line)], pod -> workload label value, lines returned)."""
        query = f"{self._stream(ns)} |~ `{self.error_re}`"
        params = {"query": query, "start": str(int(start * 1e9)), "end": str(int(end * 1e9)),
                  "limit": str(self.max_lines), "direction": "forward"}
        lines: Dict[str, List[Tuple[int, str]]] = defaultdict(list)
        workloads: Dict[str, str] = {}
        n = 0
        for stream in self._check(self.http.get("/loki/api/v1/query_range", params), "streams"):
            labels = stream.get("stream") or {}
            pod = labels.get(self.pod_label, "")
            if not pod:
                continue
            if self.workload_label and labels.get(self.workload_label):
                workloads[pod] = labels[self.workload_label]
            for v in stream.get("values") or []:
                if isinstance(v, list) and len(v) >= 2 and isinstance(v[1], str):
                    try:
                        lines[pod].append((int(v[0]), v[1]))
                    except (TypeError, ValueError):
                        continue
                    n += 1
        return lines, workloads, n

    # --------------------------------------------------------------- poll
    def _window(self, now: float) -> Tuple[float, float]:
        end = now - self.lag_s
        start = end - self.first_window_s if self._end is None else max(self._end, end - self.max_window_s)
        return start, max(end, start + 0.001)

    def _kube_reader(self):
        if self._kube is None:
            from kavach.adapters.k8s_sources import _KubeReader

            self._kube = _KubeReader(self.namespaces, self.in_cluster)
        return self._kube

    def poll(self) -> List[LogSample]:
        from kavach.adapters.k8s_sources import _deployment_of_pod_name, _workload
        from kavach.detectors.service import count_errors

        now = time.time()
        start, end = self._window(now)
        self.last_truncated = []
        out: List[LogSample] = []
        for ns in self.namespaces:
            totals = self._count(self._stream(ns), start, end)
            errs, labelled, returned = self._error_lines(ns, start, end)
            exact: Optional[Tuple[Dict[str, int], Dict[str, int]]] = None
            if returned >= self.max_lines:  # more error lines than fetched: count them exactly in Loki
                self.last_truncated.append(ns)
                exact = (self._count(f"{self._stream(ns)} |~ `{self.error_re}`", start, end),
                         self._count(f"{self._stream(ns)} |~ `{self.fatal_re}`", start, end))
            if self.use_kube_api:
                running = {p.metadata.name: _workload(p) for p in self._kube_reader().pods(ns)
                           if (p.status.phase or "") == "Running"}
            else:
                running = None
            pods = set(running) if running is not None else (
                set(totals) | set(errs) | {p for (n, p), (_w, t) in self._seen.items() if n == ns and now - t <= self.remember_s})
            for pod in sorted(pods):
                lines = [l for _ts, l in sorted(errs.get(pod, []), key=lambda x: x[0])]
                errors, fatal, examples = count_errors(lines)
                if exact is not None:
                    errors, fatal = max(errors, exact[0].get(pod, 0)), max(fatal, exact[1].get(pod, 0))
                if running is not None:
                    workload = running[pod]
                else:
                    workload = labelled.get(pod) or (self._seen.get((ns, pod)) or ("", 0.0))[0] \
                        or _deployment_of_pod_name(pod) or pod
                if pod in totals or pod in errs:
                    self._seen[(ns, pod)] = (workload, now)
                n_lines = max(totals.get(pod, 0), errors)
                out.append(LogSample(ns, pod, workload, n_lines, errors, fatal,
                                     tuple(short_example(e, self.example_chars) for e in examples)))
        self._seen = {k: v for k, v in self._seen.items() if now - v[1] <= self.remember_s}
        self._end = end  # only after every namespace was read: a failed poll is read again next time
        self.last_window = (start, end)
        return out
