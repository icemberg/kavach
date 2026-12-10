"""Is a pod or a change already contained: quarantine checks, and whether an earlier Kavach change is still on the cluster."""
from __future__ import annotations

import ipaddress
import logging
import time
from typing import Any

from kavach.domain.models import Incident, SubjectKind
from kavach.loop.common import _contains, _labels, _pod_ips, _watch_key  # noqa: F401
from kavach.remedies.catalog import QUARANTINE_LABEL, QUARANTINE_POLICY

log = logging.getLogger("kavach.controller")


_CLUSTER_RANGES = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                          "100.64.0.0/10", "fd00::/8"))


def _looks_in_cluster(ip: str) -> bool:
    """An address from the ranges clusters use for pods and Services (RFC 1918, CGNAT, IPv6 ULA): a vanished one was
    a pod. Any other address is outside the cluster, and a drop toward it is kept. (`is_private` is not used: it
    also counts documentation and other reserved ranges.)"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in _CLUSTER_RANGES)


class ContainmentMixin:
    # Set by Controller.__init__ (kavach/controller.py); declared here so the mixin's contract is explicit.
    _applied: Any
    _contained_noted: Any
    _quarantined_seen: Any
    _released_seen: Any
    audit: Any
    cluster: Any
    quarantine_grace_s: Any

    def change_still_applied(self, key: str) -> bool | None:
        """Is the last fix with this budget key still in the cluster? True / False (someone undid it) / None (not
        known, or Kavach undid it itself because it failed)."""
        changes = self._applied.get(key)
        if not changes:
            return None
        for c in changes:
            live = self.cluster.get(c.kind, c.name, c.namespace)
            if live is None:
                return False
            if c.action == "patch" and not _contains(live, c.spec):
                return False
        return True

    def _contained(self, incident: Incident) -> bool:
        """A pod under Kavach's own quarantine is contained: what it still does (an attack that keeps running uses
        CPU, its traffic is dropped) is the incident already fixed, not a new one. Found live (2026-12-06): the SYN
        flood kept the quarantined pod's CPU high and Kavach opened a second incident for it. Noted once in the audit
        log; a person lifts the quarantine, and from then on the pod is watched as usual."""
        subj = incident.subject
        if subj.kind is not SubjectKind.POD:
            return False
        try:
            live = self.cluster.get("Pod", subj.name, subj.namespace) or {}
        except Exception:
            return False
        labelled = ((live.get("metadata") or {}).get("labels") or {}).get(QUARANTINE_LABEL) == "true"
        if not labelled or self.cluster.get("NetworkPolicy", QUARANTINE_POLICY, subj.namespace) is None:
            self._contained_noted.discard(subj.key())  # not (or no longer fully) quarantined: watched as usual
            return False
        if subj.key() not in self._contained_noted:
            self._contained_noted.add(subj.key())
            self.audit.record("contained", {"incident": incident.id, "subject": subj.key(),
                                            "labels": sorted(_labels(incident.signals)),
                                            "reason": "the pod is under Kavach's quarantine: further alarms are the "
                                                      "contained problem, not a new one (a person lifts the quarantine)"})
        return True

    def _to_live_destinations(self, dropped):
        """Drops toward an IP that is no longer a pod or a Service are old connections to a pod that is gone (a
        rollout or a restart replaced it), not a loss of connectivity. Found on the production-app test
        (2026-12-11): a frontend rollout made its client look as if it had lost the frontend, and the client was
        then planned for quarantine. Unknown addresses outside the cluster are kept."""
        out, known = {}, {}
        for k, n in dropped.items():
            dst = k[2]
            if dst not in known:
                try:
                    pod = self.cluster.resolve_ip(dst)
                    svc = None if pod is not None else self.cluster.resolve_service_ip(dst)
                    in_cluster = _looks_in_cluster(dst)
                    known[dst] = pod is not None or svc is not None or not in_cluster
                except Exception:
                    log.debug("ignored a failed best-effort step", exc_info=True)
                    known[dst] = True  # cannot tell: keep it
            if known[dst]:
                out[k] = n
        return out

    def _not_quarantined(self, dropped, now: float | None = None):
        """Traffic Kavach itself cut (quarantined pods) is a fix working, not an outage.
        That includes drops reported shortly AFTER the quarantine was lifted (found live)."""
        now = time.time() if now is None else now

        def quarantined(ip: str) -> bool:
            pod = self.cluster.resolve_ip(ip)
            if pod is not None and pod.labels.get(QUARANTINE_LABEL) == "true":
                self._quarantined_seen[ip] = now
                self._released_seen.pop(ip, None)
                return True
            if ip not in self._quarantined_seen:
                return False
            # The grace starts when Kavach first SEES the quarantine gone, not at the last tick that saw it: ticks
            # can be 40 s apart (an investigation), and the first poll after the release still holds the drops
            # of the quarantine (found live, 2026-12-06: "connectivity loss" on the pod a person had just released).
            released = self._released_seen.setdefault(ip, now)
            return now - released <= self.quarantine_grace_s

        return {k: n for k, n in dropped.items() if not quarantined(k[0]) and not quarantined(k[2])}
