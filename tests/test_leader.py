"""Lease leader election (kavach/leader.py) against a thread-safe in-memory Lease API."""
from __future__ import annotations

import threading
import time
import types
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from kavach.leader import KubernetesLeaseApi, LeaderElector, LeaseApi, LeaseConflict, LeaseRecord


class FakeLeaseServer:
    """One Lease store with resourceVersion checks, like the API server."""

    def __init__(self):
        self.lock = threading.Lock()
        self.leases = {}
        self.rv = 0
        self.writes = []  # (holder, transitions)

    def _bump(self, rec):
        self.rv += 1
        out = replace(rec, resource_version=str(self.rv))
        self.writes.append((out.holder, out.transitions))
        return out

    def client(self, identity):
        return FakeLeaseClient(self, identity)


class FakeLeaseClient(LeaseApi):
    def __init__(self, server, identity):
        self.server, self.identity = server, identity
        self.partitioned = False  # every call fails (network cut)
        self.hang = threading.Event()  # set: every call blocks until released
        self.unhang = threading.Event()

    def _gate(self):
        if self.hang.is_set():
            self.unhang.wait(10)
        if self.partitioned:
            raise ConnectionError("network partition")

    def get(self, name, namespace):
        self._gate()
        with self.server.lock:
            return self.server.leases.get((namespace, name))

    def create(self, name, namespace, record):
        self._gate()
        with self.server.lock:
            if (namespace, name) in self.server.leases:
                raise LeaseConflict("exists")
            rec = self.server._bump(record)
            self.server.leases[(namespace, name)] = rec
            return rec

    def replace(self, name, namespace, record):
        self._gate()
        with self.server.lock:
            cur = self.server.leases.get((namespace, name))
            if cur is None or cur.resource_version != record.resource_version:
                raise LeaseConflict("conflict")
            rec = self.server._bump(record)
            self.server.leases[(namespace, name)] = rec
            return rec


FAST = {"lease_duration_s": 0.6, "renew_deadline_s": 0.4, "renew_period_s": 0.1, "retry_period_s": 0.05}


def elector(server, ident, **kw):
    events = []
    e = LeaderElector("kavach-shard-0", "kavach", ident, server.client(ident),
                      on_started_leading=lambda: events.append("start"),
                      on_stopped_leading=lambda: events.append("stop"), **{**FAST, **kw})
    e.events = events
    return e


def wait_for(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.005)
    return False


class Monitor:
    """Samples is_leader() of every elector; records any instant with two leaders."""

    def __init__(self, electors):
        self.electors, self.overlap, self.stop = electors, [], threading.Event()
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        while not self.stop.is_set():
            leaders = [e.identity for e in self.electors if e.is_leader()]
            if len(leaders) > 1:
                self.overlap.append(leaders)
            time.sleep(0.001)

    def close(self):
        self.stop.set()
        self.t.join()


def test_only_one_leader_of_two():
    server = FakeLeaseServer()
    a, b = elector(server, "kavach-0"), elector(server, "kavach-1")
    mon = Monitor([a, b])
    a.start(), b.start()
    try:
        assert wait_for(lambda: a.is_leader() or b.is_leader())
        time.sleep(1.0)  # several renew rounds
        assert [a.is_leader(), b.is_leader()].count(True) == 1
        leader = a if a.is_leader() else b
        assert {h for h, _ in server.writes} == {leader.identity}  # the other never wrote a takeover
        assert leader.events == ["start"]
    finally:
        mon.close()
        a.stop(), b.stop()
    assert mon.overlap == []


def test_simultaneous_first_acquire_one_wins_by_conflict():
    server = FakeLeaseServer()
    a, b = elector(server, "kavach-0"), elector(server, "kavach-1")
    results = []
    barrier = threading.Barrier(2)

    def go(e):
        barrier.wait()
        results.append((e.identity, e.try_acquire_or_renew()))

    ts = [threading.Thread(target=go, args=(e,)) for e in (a, b)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(ok for _, ok in results) == [False, True]
    assert a.is_leader() != b.is_leader()


def test_failover_after_leader_stops_renewing():
    server = FakeLeaseServer()
    a = elector(server, "kavach-0").start()
    assert wait_for(a.is_leader)
    b = elector(server, "kavach-1").start()
    mon = Monitor([a, b])
    try:
        time.sleep(0.3)
        assert not b.is_leader()
        cut = time.monotonic()
        server_client_a = a.api
        server_client_a.partitioned = True  # leader can no longer renew
        assert wait_for(b.is_leader)
        took = time.monotonic() - cut
        assert took >= FAST["lease_duration_s"] * 0.9  # B waited for the lease to expire on its own clock
        assert server.leases[("kavach", "kavach-shard-0")].holder == "kavach-1"
        assert server.leases[("kavach", "kavach-shard-0")].transitions == 1
        assert a.events == ["start", "stop"] and b.events == ["start"]
    finally:
        mon.close()
        a.stop(release=False), b.stop()
    assert mon.overlap == []


def test_leader_that_cannot_renew_stops_acting_before_takeover():
    server = FakeLeaseServer()
    a = elector(server, "kavach-0").start()
    assert wait_for(a.is_leader)
    b = elector(server, "kavach-1").start()
    time.sleep(0.2)
    a.api.partitioned = True
    cut = time.monotonic()
    assert wait_for(lambda: not a.is_leader())
    stopped = time.monotonic() - cut
    assert stopped <= FAST["renew_deadline_s"] + 0.05  # the fence: at most renew_deadline after the last renew
    assert not b.is_leader()  # and the other has not taken over yet
    assert wait_for(lambda: "stop" in a.events, 1.0)
    assert wait_for(b.is_leader)
    a.stop(release=False), b.stop()


def test_hung_renew_call_still_closes_the_fence():
    server = FakeLeaseServer()
    a = elector(server, "kavach-0").start()
    assert wait_for(a.is_leader)
    a.api.hang.set()  # the next API call blocks (e.g. a stuck TCP connection)
    cut = time.monotonic()
    assert wait_for(lambda: not a.is_leader(), 2.0)
    assert time.monotonic() - cut <= FAST["renew_deadline_s"] + 0.05
    a.api.unhang.set()
    a.stop(release=False)


def test_release_hands_over_quickly():
    server = FakeLeaseServer()
    a = elector(server, "kavach-0").start()
    assert wait_for(a.is_leader)
    b = elector(server, "kavach-1", lease_duration_s=30.0, renew_deadline_s=10.0, renew_period_s=1.0,
                retry_period_s=0.05).start()
    time.sleep(0.2)
    assert not b.is_leader()
    t0 = time.monotonic()
    a.stop(release=True)
    assert not a.is_leader() and a.events == ["start", "stop"]
    assert wait_for(b.is_leader, 2.0)
    assert time.monotonic() - t0 < 1.0  # far below any lease duration
    assert server.leases[("kavach", "kavach-shard-0")].holder == "kavach-1"
    b.stop()
    assert server.leases[("kavach", "kavach-shard-0")].holder == ""


def test_expiry_uses_local_observation_not_remote_wall_clock():
    """A holder whose renewTime is far in the past (clock skew) is NOT taken over until this replica has
    itself seen no change for a full lease duration."""
    server = FakeLeaseServer()
    old = datetime(2000, 1, 1, tzinfo=timezone.utc)
    server.leases[("kavach", "kavach-shard-0")] = LeaseRecord("other", 15, old, old, 3, "7")
    now = [100.0]
    b = LeaderElector("kavach-shard-0", "kavach", "kavach-1", server.client("kavach-1"), clock=lambda: now[0])
    assert not b.try_acquire_or_renew()
    now[0] += 14.9
    assert not b.try_acquire_or_renew()
    now[0] += 0.2
    assert b.try_acquire_or_renew() and b.is_leader() and b.fencing_token() == 4
    now[0] += 10.0  # renew_deadline (10 s) passed without a renew
    assert not b.is_leader() and b.fencing_token() == -1


def test_renew_keeps_term_and_acquire_time():
    server = FakeLeaseServer()
    now = [0.0]
    a = LeaderElector("l", "ns", "kavach-0", server.client("kavach-0"), clock=lambda: now[0])
    assert a.try_acquire_or_renew()
    first = server.leases[("ns", "l")]
    now[0] += 5
    assert a.try_acquire_or_renew()
    second = server.leases[("ns", "l")]
    assert second.transitions == first.transitions == 0 and second.acquire_time == first.acquire_time
    assert int(second.resource_version) > int(first.resource_version)


def test_bad_timings_are_rejected():
    with pytest.raises(ValueError):
        LeaderElector("l", "ns", "x", LeaseApi(), lease_duration_s=10, renew_deadline_s=10)
    with pytest.raises(ValueError):
        LeaderElector("l", "ns", "", LeaseApi())


# ------------------------------------------------------- kubernetes adapter
class FakeCoordination:
    def __init__(self):
        self.bodies = []

    def read_namespaced_lease(self, name, ns, **kw):
        err = Exception("not found")
        err.status = 404
        raise err

    def create_namespaced_lease(self, ns, body, **kw):
        self.bodies.append(body)
        err = Exception("exists")
        err.status = 409
        raise err

    def replace_namespaced_lease(self, name, ns, body, **kw):
        self.bodies.append(body)
        spec = body["spec"]
        return types.SimpleNamespace(
            metadata=types.SimpleNamespace(resource_version="43"),
            spec=types.SimpleNamespace(holder_identity=spec["holderIdentity"], lease_duration_seconds=spec["leaseDurationSeconds"],
                                       acquire_time=None, renew_time=None, lease_transitions=spec["leaseTransitions"]))


def test_kubernetes_lease_api_maps_status_codes_and_formats_micro_time():
    fake = FakeCoordination()
    api = KubernetesLeaseApi(coordination=fake)
    assert api.get("l", "ns") is None
    t = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)  # microsecond 0: isoformat() would drop the fraction
    with pytest.raises(LeaseConflict):
        api.create("l", "ns", LeaseRecord("kavach-0", 15, t, t, 0, ""))
    out = api.replace("l", "ns", LeaseRecord("kavach-0", 15, t, t, 2, "42"))
    body = fake.bodies[-1]
    assert body["metadata"]["resourceVersion"] == "42"
    assert body["spec"]["renewTime"] == "2026-12-05T10:00:00.000000Z"
    assert "resourceVersion" not in fake.bodies[0]["metadata"]
    assert out.resource_version == "43" and out.holder == "kavach-0" and out.transitions == 2
