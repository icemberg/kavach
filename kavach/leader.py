"""Leader election with a coordination.k8s.io/v1 Lease (the client-go algorithm, in Python).

Several Kavach replicas can run; only the leader acts. The Lease holds:
    holderIdentity        the pod name of the leader ("" = free)
    leaseDurationSeconds  how long the others wait after the last change they SAW before they take over
    acquireTime/renewTime when the holder got / last renewed it
    leaseTransitions      +1 at each change of holder (usable as a fencing token)

Safety rules
  * Optimistic concurrency: every create/replace carries the resourceVersion that was read; a 409 Conflict
    means another replica wrote first, and this one loses the round.
  * Clock-skew safe: a candidate never compares the holder's renewTime with its own wall clock. It notes,
    on its OWN monotonic clock, when it last saw the record change, and takes over only when no change was
    seen for leaseDurationSeconds. So skew between nodes does not matter, only clock RATE (negligible).
  * Fencing: the leader's right to act ends at (monotonic time just BEFORE its last successful renew was
    sent) + renew_deadline. is_leader() checks that deadline on every call, so even if the renew thread is
    stuck in a hung API call, the leader stops acting at once at the deadline. renew_deadline is shorter
    than lease_duration, so the old leader has stopped before any other replica may take over:
        old leader stops  <= t_send + renew_deadline
        another acquires  >= t_seen + lease_duration >= t_send + lease_duration
  * Release on shutdown: the leader first stops acting (fence), then writes holderIdentity "" so a
    standby takes over at its next retry instead of after a full lease duration.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable, Optional

log = logging.getLogger(__name__)


class LeaseConflict(Exception):
    """409: the Lease changed since it was read (or already exists on create)."""


@dataclass(frozen=True)
class LeaseRecord:
    holder: str = ""
    lease_duration_s: int = 15
    acquire_time: Optional[datetime] = None
    renew_time: Optional[datetime] = None
    transitions: int = 0
    resource_version: str = ""


class LeaseApi:
    """The three calls the elector needs (a fake in tests, KubernetesLeaseApi in a cluster)."""

    def get(self, name: str, namespace: str) -> Optional[LeaseRecord]:
        raise NotImplementedError

    def create(self, name: str, namespace: str, record: LeaseRecord) -> LeaseRecord:
        """Raise LeaseConflict if it already exists."""
        raise NotImplementedError

    def replace(self, name: str, namespace: str, record: LeaseRecord) -> LeaseRecord:
        """record.resource_version is the version that was read; raise LeaseConflict if it is not current."""
        raise NotImplementedError


def _micro_time(dt: Optional[datetime]) -> Optional[str]:
    """MicroTime as the API server parses it (RFC 3339, always 6 fraction digits, UTC)."""
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class KubernetesLeaseApi(LeaseApi):
    """LeaseApi over CoordinationV1Api. RBAC: get, create, update on leases in the namespace."""

    def __init__(self, in_cluster: bool = False, coordination=None, request_timeout_s: float = 5.0):
        if coordination is None:
            from kubernetes import client, config

            (config.load_incluster_config if in_cluster else config.load_kube_config)()
            coordination = client.CoordinationV1Api()
        self.api = coordination
        self.timeout = request_timeout_s  # a hung call must not outlive the renew deadline by much

    @staticmethod
    def _status(e: Exception) -> int:
        return int(getattr(e, "status", 0) or 0)

    @staticmethod
    def _record(lease) -> LeaseRecord:
        spec = lease.spec
        return LeaseRecord(holder=spec.holder_identity or "", lease_duration_s=int(spec.lease_duration_seconds or 0),
                           acquire_time=spec.acquire_time, renew_time=spec.renew_time,
                           transitions=int(spec.lease_transitions or 0),
                           resource_version=lease.metadata.resource_version or "")

    @staticmethod
    def _body(name: str, namespace: str, r: LeaseRecord) -> dict:
        meta = {"name": name, "namespace": namespace}
        if r.resource_version:
            meta["resourceVersion"] = r.resource_version
        return {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": meta,
                "spec": {"holderIdentity": r.holder, "leaseDurationSeconds": r.lease_duration_s,
                         "acquireTime": _micro_time(r.acquire_time), "renewTime": _micro_time(r.renew_time),
                         "leaseTransitions": r.transitions}}

    def get(self, name: str, namespace: str) -> Optional[LeaseRecord]:
        try:
            return self._record(self.api.read_namespaced_lease(name, namespace, _request_timeout=self.timeout))
        except Exception as e:  # noqa: BLE001 - ApiException; only 404 means "no lease yet"
            if self._status(e) == 404:
                return None
            raise

    def create(self, name: str, namespace: str, record: LeaseRecord) -> LeaseRecord:
        try:
            out = self.api.create_namespaced_lease(namespace, self._body(name, namespace, replace(record, resource_version="")),
                                                   _request_timeout=self.timeout)
        except Exception as e:  # noqa: BLE001
            if self._status(e) == 409:
                raise LeaseConflict(str(e)) from e
            raise
        return self._record(out)

    def replace(self, name: str, namespace: str, record: LeaseRecord) -> LeaseRecord:
        try:
            out = self.api.replace_namespaced_lease(name, namespace, self._body(name, namespace, record),
                                                    _request_timeout=self.timeout)
        except Exception as e:  # noqa: BLE001
            if self._status(e) == 409:
                raise LeaseConflict(str(e)) from e
            raise
        return self._record(out)


class LeaderElector:
    def __init__(self, lease_name: str, namespace: str, identity: str, api: LeaseApi, *,
                 lease_duration_s: float = 15.0, renew_deadline_s: float = 10.0, renew_period_s: float = 5.0,
                 retry_period_s: float = 2.0,
                 on_started_leading: Optional[Callable[[], None]] = None,
                 on_stopped_leading: Optional[Callable[[], None]] = None,
                 clock: Callable[[], float] = time.monotonic,
                 wall_clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        if not identity:
            raise ValueError("identity (the pod name) must not be empty")
        if not 0 < renew_deadline_s < lease_duration_s:
            raise ValueError("need 0 < renew_deadline_s < lease_duration_s (the fence must close before takeover)")
        if not 0 < renew_period_s < renew_deadline_s or not 0 < retry_period_s < renew_deadline_s:
            raise ValueError("renew_period_s and retry_period_s must be shorter than renew_deadline_s")
        self.lease_name, self.namespace, self.identity, self.api = lease_name, namespace, identity, api
        self.lease_duration_s, self.renew_deadline_s = lease_duration_s, renew_deadline_s
        self.renew_period_s, self.retry_period_s = renew_period_s, retry_period_s
        self.on_started_leading, self.on_stopped_leading = on_started_leading, on_stopped_leading
        self._clock, self._wall = clock, wall_clock
        self._lock = threading.RLock()
        self._valid_until = 0.0  # monotonic; acting is allowed only before this instant
        self._leading = False  # callback state (is_leader() is the authority)
        self._observed: Optional[LeaseRecord] = None
        self._observed_at = 0.0  # monotonic time the observed record last CHANGED
        self._token = -1
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ---------------------------------------------------------------- status
    def is_leader(self) -> bool:
        """The fence: True only while the last successful renew is younger than renew_deadline."""
        with self._lock:
            return self._clock() < self._valid_until

    def fencing_token(self) -> int:
        """leaseTransitions of the term this replica holds (-1 if not leader). It grows at each new holder, so
        a store can refuse writes that carry an older token."""
        with self._lock:
            return self._token if self.is_leader() else -1

    def holder(self) -> str:
        """Holder as last observed ("" = unknown or free)."""
        with self._lock:
            return self._observed.holder if self._observed else ""

    # ------------------------------------------------------------- one round
    def try_acquire_or_renew(self) -> bool:
        """One round: create the Lease, renew it, or take it over if it expired. True = this replica leads."""
        t_send = self._clock()  # taken BEFORE any request: the fence never outlives what the server saw
        now = self._wall()
        try:
            current = self.api.get(self.lease_name, self.namespace)
            if current is None:
                mine = LeaseRecord(self.identity, int(round(self.lease_duration_s)), now, now, 0, "")
                return self._won(self.api.create(self.lease_name, self.namespace, mine), t_send)
            with self._lock:
                if self._observed is None or current.resource_version != self._observed.resource_version:
                    self._observed, self._observed_at = current, self._clock()
                observed_at = self._observed_at
            duration = current.lease_duration_s or self.lease_duration_s
            held_by_other = bool(current.holder) and current.holder != self.identity
            if held_by_other and self._clock() < observed_at + duration:
                return False  # someone else holds an unexpired lease
            if current.holder == self.identity:
                mine = replace(current, renew_time=now, lease_duration_s=int(round(self.lease_duration_s)))
            else:  # expired or released: take it over
                mine = replace(current, holder=self.identity, acquire_time=now, renew_time=now,
                               lease_duration_s=int(round(self.lease_duration_s)), transitions=current.transitions + 1)
            return self._won(self.api.replace(self.lease_name, self.namespace, mine), t_send)
        except LeaseConflict:
            return False
        except Exception as e:  # noqa: BLE001 - API down: this round fails, the fence handles the rest
            log.warning("lease %s/%s: %s: %s", self.namespace, self.lease_name, type(e).__name__, str(e)[:200])
            return False

    def _won(self, rec: LeaseRecord, t_send: float) -> bool:
        with self._lock:
            self._observed, self._observed_at = rec, self._clock()
            if self._stop.is_set():
                return False  # stopped while this round was in flight: never re-arm the fence
            self._valid_until = t_send + self.renew_deadline_s
            self._token = rec.transitions
        return True

    # ---------------------------------------------------------------- thread
    def _notify(self) -> None:
        leading = self.is_leader()
        cb = None
        with self._lock:
            if leading and not self._leading:
                self._leading, cb = True, self.on_started_leading
            elif not leading and self._leading:
                self._leading, cb = False, self.on_stopped_leading
        if cb is not None:
            try:
                cb()
            except Exception:  # noqa: BLE001 - a callback must not kill the elector
                log.exception("leader election callback failed")

    def _run(self) -> None:
        while not self._stop.is_set():
            ok = self.try_acquire_or_renew()
            self._notify()
            if ok:
                wait = self.renew_period_s
            elif self.is_leader():  # a renew failed but the fence is still open: retry soon, wake at the deadline
                wait = min(self.retry_period_s, max(0.0, self._valid_until - self._clock()))
            else:
                wait = self.retry_period_s
            self._stop.wait(wait)
            self._notify()  # fence closed while waiting: tell the owner promptly

    def start(self) -> "LeaderElector":
        if self._thread is None or not self._thread.is_alive():
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name=f"leader-{self.lease_name}", daemon=True)
            self._thread.start()
        return self

    def stop(self, release: bool = True, join_timeout_s: float = 5.0) -> None:
        """Stop the renew thread. With release, a leader first stops acting, then frees the Lease."""
        with self._lock:
            self._valid_until = 0.0  # fence first: never act again from this instance
            self._stop.set()
        if self._thread is not None:
            self._thread.join(join_timeout_s)
        with self._lock:
            observed = self._observed
        # resourceVersion of our own last write: if anyone wrote since, the replace conflicts and nothing is lost
        if release and observed is not None and observed.holder == self.identity:
            freed = replace(observed, holder="", lease_duration_s=1, renew_time=self._wall())
            try:
                rec = self.api.replace(self.lease_name, self.namespace, freed)
                with self._lock:
                    self._observed = rec
            except Exception as e:  # noqa: BLE001 - conflict or API down: the lease simply expires
                log.warning("lease release failed (%s); it expires in %ss", type(e).__name__, self.lease_duration_s)
        self._notify()
