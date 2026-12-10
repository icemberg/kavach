"""Metric history for the investigator: how a workload's metric changed over the last minutes (Prometheus range query).

The investigator's other views show "now against usual". A history shows WHEN something changed, which ties a fault to
a deploy or a load rise. The model never writes PromQL: it picks one of a few fixed metrics, and Kavach fills a fixed
template with a checked namespace and workload name, so no free text reaches the query.

  history(namespace, metric, workload=None, minutes=60) -> {"metric", "series": [...], "problems": [...]}

Each series is summarised in a few numbers (first, min, max, last, and the minute it jumped), not sent point by point:
the model's context window is small.
"""
from __future__ import annotations

import re
import statistics
import time
from typing import Any, Dict, List, Optional

from kavach.adapters._http import JsonHttpClient

NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")

# metric -> (PromQL template, unit, what a person reads). {sel} is the label selector Kavach builds.
TEMPLATES: Dict[str, tuple] = {
    "cpu": ('sum by (pod) (rate(container_cpu_usage_seconds_total{sel}[2m])) * 1000', "m", "CPU (millicores)"),
    "memory": ('sum by (pod) (container_memory_working_set_bytes{sel}) / 1048576', "MiB", "memory (MiB)"),
    "restarts": ('sum by (pod) (kube_pod_container_status_restarts_total{sel})', "", "container restarts"),
    "net_errors": ('sum by (pod) (rate(container_network_receive_errors_total{sel}[2m]) + '
                   'rate(container_network_transmit_packets_dropped_total{sel}[2m]))', "/s", "network errors and drops"),
    "http_5xx": ('sum by (destination_workload) (rate(istio_requests_total{sel_dest},response_code=~"5.."}[2m]))', "/s",
                 "HTTP 5xx answers (Istio)"),
    "latency_p95": ('histogram_quantile(0.95, sum by (le, destination_workload) '
                    '(rate(istio_request_duration_milliseconds_bucket{sel_dest}}[2m])))', "ms", "p95 latency (Istio)"),
}


def summarise(values: List[float], step_s: float) -> Dict[str, Any]:
    """first, min, max, last, and the first point that is 3x the earlier median (the jump), in minutes ago."""
    out = {"first": round(values[0], 2), "min": round(min(values), 2), "max": round(max(values), 2),
           "last": round(values[-1], 2)}
    for i in range(3, len(values)):
        base = statistics.median(values[:i])
        if values[i] >= 3 * max(base, 1e-9) and values[i] - base > 0.01 * max(abs(base), 1):
            out["jump"] = {"minutes_ago": round((len(values) - 1 - i) * step_s / 60, 1),
                           "from": round(base, 2), "to": round(values[i], 2)}
            break
    return out


class MetricHistory:
    def __init__(self, base_url: str = "", client: Optional[JsonHttpClient] = None, bearer_token_file: Optional[str] = None,
                 timeout: float = 10.0, clock=time.time):
        self.http = client or JsonHttpClient(base_url, timeout=timeout, bearer_token_file=bearer_token_file or None)
        self.clock = clock

    def history(self, namespace: str, metric: str, workload: Optional[str] = None, minutes: int = 60) -> Dict[str, Any]:
        if metric not in TEMPLATES:
            return {"error": f"unknown metric {metric!r}; one of {sorted(TEMPLATES)}"}
        if not NAME.match(namespace or "") or (workload and not NAME.match(workload)):
            return {"error": "namespace and workload must be Kubernetes names"}
        minutes = max(5, min(int(minutes or 60), 360))
        sel = f'namespace="{namespace}",container!="",container!="POD"' + (f',pod=~"{workload}-.*"' if workload else "")
        dest = f'destination_workload_namespace="{namespace}"' + (f',destination_workload="{workload}"' if workload else "")
        tmpl, unit, what = TEMPLATES[metric]
        query = tmpl.replace("{sel}", "{" + sel + "}").replace("{sel_dest}", "{" + dest)
        end = self.clock()
        step = max(15, minutes * 60 // 60)  # at most about 60 points
        doc = self.http.post_form("/api/v1/query_range", {"query": query, "start": f"{end - minutes * 60:.0f}",
                                                         "end": f"{end:.0f}", "step": f"{step}s"})
        if doc.get("status") != "success":
            return {"error": f"prometheus: {doc.get('errorType', '')} {str(doc.get('error', ''))[:160]}".strip()}
        series, problems = [], []
        for r in ((doc.get("data") or {}).get("result") or [])[:10]:
            vals = [float(v[1]) for v in r.get("values") or [] if v[1] not in ("NaN", "+Inf", "-Inf")]
            if not vals:
                continue
            who = (r.get("metric") or {}).get("pod") or (r.get("metric") or {}).get("destination_workload") or "?"
            s = {"series": who, **summarise(vals, step)}
            series.append(s)
            if "jump" in s:
                j = s["jump"]
                problems.append(f"{who}: {what} jumped from {j['from']}{unit} to {j['to']}{unit}, "
                                f"{j['minutes_ago']} min ago")
        return {"metric": what, "minutes": minutes, "series": series,
                "problems": problems or [f"no jump in {what} in the last {minutes} min" if series else
                                         f"no data for {what} (the metric may not be collected here)"]}
