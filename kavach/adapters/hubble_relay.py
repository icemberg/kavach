"""Live flows from Hubble Relay over gRPC (observer.Observer/GetFlows, follow mode).

HubbleFlowSource runs `hubble observe` in EVERY Cilium agent pod through `kubectl exec` at each poll:
one process per node per poll, and each poll re-reads up to `max_events` events. This source keeps one
gRPC stream open to Hubble Relay instead, which merges the flows of all nodes:

  * GetFlows(follow=true, since=<start>, whitelist = the watched namespaces as source OR destination,
    the same filters `hubble observe --namespace ns` sends);
  * a background thread reads the stream into a bounded buffer; poll() drains the buffer;
  * on any stream error the thread reconnects with exponential backoff and asks for the flows since
    the newest one it has (flow uuids seen recently are skipped, so a replay is not counted twice);
  * a field mask asks only for the fields Kavach reads (the server applies it; if it refuses the mask,
    the source asks again without it).

Each flow is converted to the JSON form `hubble observe -o json` prints (google.protobuf.json_format,
proto field names), and the SAME functions as HubbleFlowSource parse it (hubble.parse_events and
hubble.parse_handshakes). So FlowRecords, verdict and drop handling, reply skipping and L4 protocol
handling are identical by construction; tests/test_hubble_relay.py checks it on recorded flows.

Exposed like HubbleFlowSource: dropped, last_dropped, last_own_drops, last_handshakes, last_initiators,
last_agent_failures (nodes Relay reports as unavailable or in error). Packet counters are NOT in flows:
they are kernel interface counters that HubbleFlowSource reads with `kubectl exec` in the Cilium agent.
Pass `packet_counters` (any callable that returns List[PacketSample], e.g. the bound method
HubbleFlowSource(ns, context)._packet_counters) to keep the packet-flood detector working; without it
`last_packets` stays empty and that detector gets no data.

Failure contract (Controller._poll): poll() returns the buffered flows even while the stream is down.
It raises only when the stream is down and nothing is buffered, so the controller records a
`source_error`; on that path last_dropped, last_own_drops and last_handshakes are cleared, so no
stale drop counts are reused.

Generated gRPC code: kavach/adapters/hubble_pb (see its README for the Cilium version).
"""
from __future__ import annotations

import json
import logging
import threading
import time
from collections import Counter, deque
from typing import Callable, Deque, Dict, List, Optional, Sequence, Set, Tuple

from kavach.adapters.hubble import parse_events, parse_handshakes
from kavach.domain.models import FlowRecord, HandshakeStat, PacketSample
from kavach.ports import FlowSource

log = logging.getLogger(__name__)

DEFAULT_ADDRESS = "hubble-relay.kube-system.svc:80"
# Every flow field hubble.parse_events and hubble.parse_handshakes read (+ uuid to skip replays).
FLOW_FIELDS = ("time", "uuid", "verdict", "IP", "l4", "is_reply", "ingress_denied_by", "egress_denied_by")


def namespace_filters(namespaces: Sequence[str]):
    """The whitelist `hubble observe --namespace a --namespace b` sends: source in a/ or b/, OR destination."""
    from kavach.adapters.hubble_pb.flow import flow_pb2

    if not namespaces:
        return []
    prefixes = [f"{ns}/" for ns in namespaces]
    return [flow_pb2.FlowFilter(source_pod=prefixes), flow_pb2.FlowFilter(destination_pod=prefixes)]


def response_to_line(resp) -> Optional[str]:
    """A GetFlowsResponse with a flow -> the line `hubble observe -o json` prints for it; else None."""
    from google.protobuf import json_format

    if resp.WhichOneof("response_types") != "flow":
        return None
    return json.dumps(json_format.MessageToDict(resp, preserving_proto_field_name=True), separators=(",", ":"))


class HubbleRelayFlowSource(FlowSource):
    def __init__(self, namespaces: Sequence[str], address: str = DEFAULT_ADDRESS, *,
                 ca_file: Optional[str] = None, cert_file: Optional[str] = None, key_file: Optional[str] = None,
                 server_name: Optional[str] = None, tls: bool = False, max_buffer: int = 100_000,
                 connect_timeout: float = 10.0, backoff_initial: float = 0.5, backoff_max: float = 30.0,
                 keepalive_s: Optional[float] = 300.0, use_field_mask: bool = True,
                 packet_counters: Optional[Callable[[], List[PacketSample]]] = None,
                 channel_factory: Optional[Callable[[], object]] = None, start: bool = True):
        """`address`: host:port of Hubble Relay (in the cluster: hubble-relay.kube-system.svc:80; from a
        laptop: `kubectl -n kube-system port-forward svc/hubble-relay 4245:80` and localhost:4245).
        TLS (`tls=True` or a `ca_file`): `cert_file`/`key_file` for mutual TLS, `server_name` to check the
        certificate against (Cilium's Relay certificate: *.hubble-relay.cilium.io).
        `max_buffer`: flows kept between two polls; older ones are dropped and counted in `overflowed`.
        `keepalive_s`: gRPC keepalive ping interval (a Go gRPC server refuses pings more often than 5 min)."""
        self.namespaces = list(namespaces)
        self.address = address
        self.ca_file, self.cert_file, self.key_file = ca_file, cert_file, key_file
        self.server_name, self.tls = server_name, bool(tls or ca_file)
        self.connect_timeout, self.backoff_initial, self.backoff_max = connect_timeout, backoff_initial, backoff_max
        self.keepalive_s = keepalive_s
        self.use_field_mask = use_field_mask
        self.packet_counters = packet_counters
        self._channel_factory = channel_factory or self._new_channel
        # State shared with the reader thread (under _lock).
        self._lock = threading.Lock()
        self._buf: Deque[str] = deque(maxlen=max_buffer)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._call = None
        self.connected = False
        self.ever_connected = False
        self.last_error = ""
        self.reconnects = 0
        self.overflowed = 0  # flows dropped because the buffer was full (cumulative)
        self.lost_events = 0  # events Hubble itself reported as lost (cumulative)
        self._resume = None  # google.protobuf.Timestamp of the newest flow seen
        self._uuids: Set[str] = set()
        self._uuid_order: Deque[str] = deque()
        self._uuid_cap = 20_000
        self._nodes_down: Dict[str, str] = {}
        # What HubbleFlowSource exposes.
        self.dropped: Counter = Counter()
        self.last_dropped: Counter = Counter()
        self.last_own_drops: set = set()
        self.last_agent_failures: List[str] = []
        self.last_handshakes: List[HandshakeStat] = []
        self.last_packets: List[PacketSample] = []
        self.last_initiators: List[Tuple[str, str, str]] = []
        self.last_lost = 0  # lost + overflowed during the last poll window
        if start:
            self.start()

    # ------------------------------------------------------------ stream
    def _new_channel(self):
        import grpc

        options = []
        if self.keepalive_s:
            options += [("grpc.keepalive_time_ms", int(self.keepalive_s * 1000)), ("grpc.keepalive_timeout_ms", 20000)]
        if not self.tls:
            return grpc.insecure_channel(self.address, options=options)

        def read(path: Optional[str]) -> Optional[bytes]:
            if not path:
                return None
            with open(path, "rb") as f:
                return f.read()

        creds = grpc.ssl_channel_credentials(root_certificates=read(self.ca_file), private_key=read(self.key_file),
                                             certificate_chain=read(self.cert_file))
        if self.server_name:
            options.append(("grpc.ssl_target_name_override", self.server_name))
        return grpc.secure_channel(self.address, creds, options=options)

    def request(self):
        from google.protobuf import field_mask_pb2, timestamp_pb2

        from kavach.adapters.hubble_pb.observer import observer_pb2

        req = observer_pb2.GetFlowsRequest(follow=True, whitelist=namespace_filters(self.namespaces))
        with self._lock:
            if self._resume is None:
                self._resume = timestamp_pb2.Timestamp()
                self._resume.GetCurrentTime()
            req.since.CopyFrom(self._resume)
        if self.use_field_mask:
            req.field_mask.CopyFrom(field_mask_pb2.FieldMask(paths=list(FLOW_FIELDS)))
        return req

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="hubble-relay-reader", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        call = self._call
        if call is not None:
            try:
                call.cancel()
            except Exception:  # noqa: BLE001
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _seen(self, uuid: str) -> bool:
        if not uuid:
            return False
        if uuid in self._uuids:
            return True
        self._uuids.add(uuid)
        self._uuid_order.append(uuid)
        if len(self._uuid_order) > self._uuid_cap:
            self._uuids.discard(self._uuid_order.popleft())
        return False

    def _handle(self, resp) -> None:
        from kavach.adapters.hubble_pb.relay import relay_pb2

        kind = resp.WhichOneof("response_types")
        if kind == "flow":
            f = resp.flow
            with self._lock:
                if self._seen(f.uuid):
                    return
                newer = self._resume is not None and f.HasField("time") and \
                    (f.time.seconds, f.time.nanos) > (self._resume.seconds, self._resume.nanos)
                if newer:
                    self._resume.CopyFrom(f.time)  # a reconnect asks for the flows since this one
            line = response_to_line(resp)  # outside the lock: the conversion is the slow part
            with self._lock:
                if len(self._buf) == self._buf.maxlen:
                    self.overflowed += 1
                    self.last_lost += 1
                self._buf.append(line)
        elif kind == "lost_events":
            with self._lock:
                self.lost_events += int(resp.lost_events.num_events_lost)
                self.last_lost += int(resp.lost_events.num_events_lost)
        elif kind == "node_status":
            st = resp.node_status
            state = relay_pb2.NodeState.Name(st.state_change)
            with self._lock:
                for node in st.node_names:
                    if state in ("NODE_UNAVAILABLE", "NODE_ERROR"):
                        self._nodes_down[node] = f"{state} {st.message[:200]}".strip()
                    else:  # connected again, or gone from the cluster
                        self._nodes_down.pop(node, None)

    def _run(self) -> None:
        import grpc

        from kavach.adapters.hubble_pb.observer import observer_pb2_grpc

        backoff = self.backoff_initial
        while not self._stop.is_set():
            channel = None
            error = ""
            try:
                channel = self._channel_factory()
                grpc.channel_ready_future(channel).result(timeout=self.connect_timeout)
                call = observer_pb2_grpc.ObserverStub(channel).GetFlows(self.request())
                with self._lock:
                    self._call = call
                    self.connected, self.ever_connected, self.last_error = True, True, ""
                for resp in call:
                    backoff = self.backoff_initial
                    self._handle(resp)
                error = "stream ended by the server"
            except grpc.FutureTimeoutError:
                error = f"cannot connect to {self.address} within {self.connect_timeout:g} s"
            except grpc.RpcError as e:
                code = e.code() if hasattr(e, "code") else None
                if self._stop.is_set() and code == grpc.StatusCode.CANCELLED:
                    break
                if code == grpc.StatusCode.INVALID_ARGUMENT and self.use_field_mask:
                    log.warning("hubble relay refused the field mask; asking for whole flows")
                    self.use_field_mask = False
                    backoff = 0.0
                details = e.details() if hasattr(e, "details") else str(e)
                error = f"{getattr(code, 'name', code)}: {str(details)[:200]}"
            except Exception as e:  # noqa: BLE001 - the reader must never die
                error = f"{type(e).__name__}: {str(e)[:200]}"
            finally:
                with self._lock:
                    self.connected, self._call = False, None
                if channel is not None:
                    try:
                        channel.close()
                    except Exception:  # noqa: BLE001
                        pass
            if self._stop.is_set():
                break
            with self._lock:
                self.last_error = error
                self.reconnects += 1
            log.warning("hubble relay stream: %s; reconnecting in %.1f s", error, backoff)
            self._stop.wait(backoff)
            backoff = min(max(backoff * 2, self.backoff_initial), self.backoff_max)

    # --------------------------------------------------------------- poll
    def drain(self) -> List[str]:
        with self._lock:
            lines = list(self._buf)
            self._buf.clear()
        return lines

    def poll(self) -> List[FlowRecord]:
        self.last_handshakes = []  # never reuse the previous poll's attempts if this one fails
        if self._thread is None or not self._thread.is_alive():
            self.start()
        lines = self.drain()
        with self._lock:
            connected, error = self.connected, self.last_error
            self.last_agent_failures = [f"{n}: {m}" for n, m in sorted(self._nodes_down.items())]
            lost, self.last_lost = self.last_lost, 0
        if not lines and not connected and error:
            self.last_dropped, self.last_own_drops, self.last_initiators = Counter(), set(), []
            raise RuntimeError(f"hubble relay unavailable ({self.address}): {error}")
        if lost:
            log.warning("hubble relay: %d flows lost since the last poll", lost)
        own: set = set()
        fwd, dropped = parse_events(lines, own)
        self.dropped.update(dropped)
        self.last_dropped = dropped
        self.last_own_drops = own
        self.last_handshakes = parse_handshakes(lines)
        self.last_initiators = sorted({(s, d, p) for (s, _sp, d, _dp, p) in fwd})
        self.last_packets = self._packets()
        return [
            FlowRecord(flow_id=f"{s}:{sp}-{d}:{dp}/{p}", src_ip=s, dst_ip=d, src_port=sp, dst_port=dp, protocol=p,
                       bytes=0.0, duration=0.0, timestamp=ts, packets=float(n))
            for (s, sp, d, dp, p), (n, ts) in fwd.items()
        ]

    def _packets(self) -> List[PacketSample]:
        if self.packet_counters is None:
            return []
        try:
            return list(self.packet_counters())
        except Exception:  # noqa: BLE001 - counters are extra evidence, never a reason to fail
            return []
