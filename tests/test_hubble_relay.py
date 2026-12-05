"""HubbleRelayFlowSource against an in-process fake Hubble Relay (observer.Observer gRPC server).

The equivalence test feeds the SAME recorded flows (in the JSON form `hubble observe -o json` prints)
to HubbleFlowSource (through a faked `kubectl exec`) and to the relay source (through gRPC, with the
field mask applied by the fake server like Relay does) and requires identical results."""
from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
from concurrent import futures
from types import SimpleNamespace

import grpc
import pytest
from google.protobuf import field_mask_pb2, json_format

from kavach.adapters.hubble import HubbleFlowSource
from kavach.adapters.hubble_pb.flow import flow_pb2
from kavach.adapters.hubble_pb.observer import observer_pb2, observer_pb2_grpc
from kavach.adapters.hubble_pb.relay import relay_pb2
from kavach.adapters.hubble_relay import FLOW_FIELDS, HubbleRelayFlowSource, response_to_line

T0 = "2030-01-01T10:00:0"  # later than the stream start (since=now)


def flow(n, sec, src, dst, l4, verdict="FORWARDED", reply=False, frac="", **extra):
    """One recorded flow with the fields a real `hubble observe -o json` line carries."""
    f = {"time": f"{T0}{sec}{frac}Z", "uuid": f"5c1f2b9e-0000-4000-8000-{n:012d}", "verdict": verdict,
         "ethernet": {"source": "aa:bb:cc:dd:ee:01", "destination": "aa:bb:cc:dd:ee:02"},
         "IP": {"source": src, "destination": dst, "ipVersion": "IPv4"}, "l4": l4,
         "source": {"ID": 101, "identity": 5001, "namespace": "shop", "labels": ["k8s:app=frontend"], "pod_name": "frontend-1"},
         "destination": {"ID": 102, "identity": 5002, "namespace": "shop", "labels": ["k8s:app=cart"], "pod_name": "cart-1"},
         "Type": "L3_L4", "node_name": "kavach", "event_type": {"type": 4 if verdict != "DROPPED" else 1},
         "traffic_direction": "EGRESS", "trace_observation_point": "TO_ENDPOINT", "is_reply": reply,
         "Summary": "recorded"}
    f.update(extra)
    return {"flow": f, "node_name": "kavach", "time": f["time"]}


def tcp(sp, dp, **flags):
    return {"TCP": {"source_port": sp, "destination_port": dp, "flags": flags}}


RECORDED = [
    flow(1, 0, "10.0.0.10", "10.0.0.20", tcp(40000, 8080, SYN=True), frac=".100000001"),
    flow(2, 0, "10.0.0.20", "10.0.0.10", tcp(8080, 40000, SYN=True, ACK=True), reply=True, frac=".100400000"),
    flow(3, 0, "10.0.0.10", "10.0.0.20", tcp(40000, 8080, ACK=True), frac=".200"),
    flow(4, 0, "10.0.0.10", "10.0.0.20", tcp(40000, 8080, ACK=True, PSH=True), frac=".300000"),
    flow(5, 1, "10.0.0.10", "10.96.0.10", {"UDP": {"source_port": 53000, "destination_port": 53}}),
    flow(6, 1, "10.0.0.66", "10.0.0.30", {"ICMPv4": {"type": 8}}),
    flow(7, 1, "10.0.0.30", "10.0.0.66", {"ICMPv4": {}}, reply=True),  # echo reply: type 0, code 0
    flow(8, 2, "10.0.0.66", "10.0.0.30", tcp(5000, 6379, SYN=True), verdict="DROPPED",
         drop_reason_desc="POLICY_DENIED", egress_denied_by=[{"name": "kavach-quarantine-batch", "namespace": "shop"}]),
    flow(9, 2, "10.0.0.67", "10.0.0.30", tcp(5001, 6379, SYN=True), verdict="DROPPED", drop_reason_desc="POLICY_DENIED"),
    flow(10, 2, "10.0.0.10", "10.0.0.40", tcp(40002, 80, SYN=True), frac=".500"),
    flow(11, 2, "10.0.0.40", "10.0.0.10", tcp(80, 40002, RST=True, ACK=True), reply=True, frac=".600"),
    flow(12, 3, "10.0.0.10", "10.0.0.50", {"SCTP": {"source_port": 1, "destination_port": 2}}),  # not a parsed protocol
    flow(13, 3, "fd00::1", "fd00::2", {"ICMPv6": {"type": 128}}),  # not a parsed protocol
    flow(14, 3, "10.0.0.10", "10.0.0.20", tcp(40001, 8080, SYN=True), verdict="AUDIT"),  # neither verdict
    flow(15, 6, "10.0.0.11", "10.0.0.20", tcp(41000, 8080, ACK=True)),  # the newest flow: settles the SYNs
]


def as_response(d):
    return json_format.ParseDict(d, observer_pb2.GetFlowsResponse())


class FakeRelay(observer_pb2_grpc.ObserverServicer):
    def __init__(self, script):
        """`script(request, n)` -> (responses to send, then "follow" | grpc.StatusCode to abort with)."""
        self.script, self.requests = script, []
        self.stop = threading.Event()
        self.server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
        observer_pb2_grpc.add_ObserverServicer_to_server(self, self.server)
        self.port = self.server.add_insecure_port("127.0.0.1:0")
        self.server.start()
        self.address = f"127.0.0.1:{self.port}"

    def GetFlows(self, request, context):  # noqa: N802 - gRPC method name
        self.requests.append(request)
        responses, then = self.script(request, len(self.requests))
        for r in responses:
            if r.WhichOneof("response_types") == "flow" and request.field_mask.paths:
                masked = flow_pb2.Flow()
                request.field_mask.MergeMessage(r.flow, masked)  # what Relay does with the field mask
                r = observer_pb2.GetFlowsResponse(flow=masked, node_name=r.node_name, time=r.time)
            yield r
        if then == "follow":
            while context.is_active() and not self.stop.is_set():
                self.stop.wait(0.02)
        else:
            context.abort(then, "fake relay says no")

    def close(self):
        self.stop.set()
        self.server.stop(0)


@pytest.fixture
def relay():
    made = []

    def make(script):
        r = FakeRelay(script)
        made.append(r)
        return r
    yield make
    for r in made:
        r.close()


def wait_for(cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def exec_source(monkeypatch, recorded):
    """HubbleFlowSource reading `recorded` as the output of `hubble observe -o json` on one agent."""
    stdout = "\n".join(json.dumps(d) for d in recorded) + "\n"

    def fake_run(cmd, **kw):
        if "get" in cmd:
            return SimpleNamespace(returncode=0, stdout="cilium-node1", stderr="")
        if "observe" in cmd:
            return SimpleNamespace(returncode=0, stdout=stdout, stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="not faked")  # packet counters
    monkeypatch.setattr(subprocess, "run", fake_run)
    return HubbleFlowSource(["shop"], context="test")


def relay_source(relay, recorded, **kw):
    r = relay(lambda req, n: ([as_response(d) for d in recorded], "follow"))
    src = HubbleRelayFlowSource(["shop"], r.address, backoff_initial=0.05, **kw)
    return r, src


def test_relay_and_exec_sources_give_the_same_records(monkeypatch, relay):
    expected_src = exec_source(monkeypatch, RECORDED)
    expected = expected_src.poll()
    r, src = relay_source(relay, RECORDED)
    try:
        assert wait_for(lambda: len(src._buf) == len(RECORDED))
        got = src.poll()
    finally:
        src.close()
    key = lambda f: f.flow_id  # noqa: E731
    assert sorted(got, key=key) == sorted(expected, key=key)
    assert len(got) == 5  # 3 tcp tuples + udp + icmp; replies, drops, SCTP, ICMPv6, AUDIT left out
    assert src.last_dropped == expected_src.last_dropped and sum(src.last_dropped.values()) == 2
    assert src.last_own_drops == expected_src.last_own_drops == {("10.0.0.66", 5000, "10.0.0.30", 6379, "tcp")}
    assert sorted(src.last_handshakes, key=repr) == sorted(expected_src.last_handshakes, key=repr)
    assert {(h.dst, h.synack, h.rst) for h in src.last_handshakes} == {("10.0.0.20", 1, 0), ("10.0.0.40", 0, 1)}
    assert src.last_initiators == expected_src.last_initiators
    assert src.last_packets == []  # packet counters stay on the kubectl-exec path


def test_each_converted_flow_reads_like_a_hubble_observe_line():
    """The field mask keeps every field the parsers read, in the CLI's JSON spelling."""
    resp = as_response(RECORDED[7])
    masked = flow_pb2.Flow()
    field_mask_pb2.FieldMask(paths=list(FLOW_FIELDS)).MergeMessage(resp.flow, masked)
    line = json.loads(response_to_line(observer_pb2.GetFlowsResponse(flow=masked)))
    original = RECORDED[7]["flow"]
    kept = [k for k in FLOW_FIELDS if k in original]
    assert "egress_denied_by" in kept and "is_reply" in kept
    for k in kept:
        assert line["flow"][k] == original[k], k
    assert "source" not in line["flow"] and "Summary" not in line["flow"]  # trimmed by the mask


def test_request_follows_from_now_and_filters_the_watched_namespaces(relay):
    r, src = relay_source(relay, [])
    try:
        assert wait_for(lambda: r.requests)
    finally:
        src.close()
    req = r.requests[0]
    assert req.follow and req.HasField("since") and abs(req.since.seconds - time.time()) < 30
    assert [list(f.source_pod) for f in req.whitelist] == [["shop/"], []]
    assert [list(f.destination_pod) for f in req.whitelist] == [[], ["shop/"]]
    assert set(req.field_mask.paths) == set(FLOW_FIELDS)


def test_reconnects_from_the_newest_flow_without_counting_a_replay_twice(relay):
    first, rest = RECORDED[:8], RECORDED[8:]

    def script(req, n):
        if n == 1:
            return [as_response(d) for d in first], grpc.StatusCode.UNAVAILABLE  # the stream breaks
        return [as_response(d) for d in RECORDED], "follow"  # the replay since the newest flow, and more

    r = relay(script)
    src = HubbleRelayFlowSource(["shop"], r.address, backoff_initial=0.05)
    try:
        assert wait_for(lambda: len(r.requests) >= 2 and len(src._buf) >= len(RECORDED))
        time.sleep(0.1)
        assert len(src._buf) == len(RECORDED)  # the 8 replayed flows were skipped by uuid
        flows = {f.flow_id: f.packets for f in src.poll()}
    finally:
        src.close()
    assert flows["10.0.0.10:40000-10.0.0.20:8080/tcp"] == 3.0
    resume = r.requests[1].since
    assert json_format.MessageToJson(resume).strip('"') == RECORDED[7]["flow"]["time"]
    assert src.reconnects >= 1 and len(rest) == 7


def test_relay_that_refuses_the_field_mask_gets_whole_flows(relay):
    def script(req, n):
        if req.field_mask.paths:
            return [], grpc.StatusCode.INVALID_ARGUMENT
        return [as_response(d) for d in RECORDED], "follow"

    r = relay(script)
    src = HubbleRelayFlowSource(["shop"], r.address, backoff_initial=0.05)
    try:
        assert wait_for(lambda: len(src._buf) == len(RECORDED))
        assert len(src.poll()) == 5 and src.use_field_mask is False
    finally:
        src.close()


def test_node_status_and_lost_events_are_reported(relay):
    down = observer_pb2.GetFlowsResponse(node_status=relay_pb2.NodeStatusEvent(
        state_change=relay_pb2.NODE_UNAVAILABLE, node_names=["kavach-m02"], message="connection refused"))
    lost = observer_pb2.GetFlowsResponse(lost_events=flow_pb2.LostEvent(num_events_lost=5))
    r = relay(lambda req, n: ([down, lost, as_response(RECORDED[0])], "follow"))
    src = HubbleRelayFlowSource(["shop"], r.address)
    try:
        assert wait_for(lambda: len(src._buf) == 1)
        src.poll()
    finally:
        src.close()
    assert src.last_agent_failures == ["kavach-m02: NODE_UNAVAILABLE connection refused"]
    assert src.lost_events == 5


def test_buffer_overflow_is_counted():
    src = HubbleRelayFlowSource(["shop"], "127.0.0.1:1", max_buffer=3, start=False)
    for d in RECORDED[:5]:
        src._handle(as_response(d))
    assert len(src._buf) == 3 and src.overflowed == 2


def test_down_relay_raises_after_the_stream_fails_and_clears_stale_drops():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    src = HubbleRelayFlowSource(["shop"], f"127.0.0.1:{port}", connect_timeout=0.3, backoff_initial=0.05)
    src.last_dropped = {("a", 1, "b", 2, "tcp"): 9}
    try:
        assert wait_for(lambda: src.last_error)
        with pytest.raises(RuntimeError, match="hubble relay unavailable"):
            src.poll()
        assert not src.last_dropped and src.last_handshakes == []
    finally:
        src.close()


def test_packet_counters_come_from_the_given_callable(relay):
    from kavach.domain.models import PacketSample

    sample = PacketSample("10.0.0.66", "shop", "batch-1", 10.0, 1.0, 600.0, 60.0, 1.0)
    calls = iter([[sample], RuntimeError("exec failed")])

    def counters():
        v = next(calls)
        if isinstance(v, Exception):
            raise v
        return v
    r, src = relay_source(relay, RECORDED[:1], packet_counters=counters)
    try:
        assert wait_for(lambda: len(src._buf) == 1)
        src.poll()
        assert src.last_packets == [sample]
        src.poll()
        assert src.last_packets == []  # a failing counter read never fails the flow poll
    finally:
        src.close()
