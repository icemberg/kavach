"""Live check of the node-pair latency view (diagnostics.node_paths) on a 2-node minikube with Cilium/Hubble.

Two nginx servers and one client on each node; every client calls every server once a second. After 8 learning ticks,
every server pod on the second node drops every 2nd SYN (the WSL2 kernel has no netem). The live reader's
latency view must then point at that NODE, not at one pod. The delay is removed at the end.

    python tools/node_paths_live.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CTX, NS, N1, N2 = "kavach", "kv-paths", "kavach", "kavach-m02"
MINIKUBE = ["minikube", "-p", "kavach"]
# which server pods on the second node get the fault: both (a node's receiving side) or one (one pod): --one-pod
SLOW = ("s2a",) if "--one-pod" in sys.argv else ("s2a", "s2b")


def kubectl(*args, input_text=None, timeout=180):
    return subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def manifest() -> str:
    docs = [f"apiVersion: v1\nkind: Namespace\nmetadata: {{name: {NS}}}"]
    servers = [("s1a", N1), ("s1b", N1), ("s2a", N2), ("s2b", N2)]
    for name, node in servers:
        docs.append(f"""apiVersion: v1
kind: Pod
metadata: {{name: {name}, namespace: {NS}, labels: {{app: {name}}}}}
spec:
  nodeName: {node}
  containers: [{{name: web, image: nginx:1.27-alpine, imagePullPolicy: IfNotPresent, ports: [{{containerPort: 80}}]}}]""")
        docs.append(f"apiVersion: v1\nkind: Service\nmetadata: {{name: {name}, namespace: {NS}}}\n"
                    f"spec: {{selector: {{app: {name}}}, ports: [{{port: 80, targetPort: 80}}]}}")
    loop = "while true; do for s in s1a s1b s2a s2b; do wget -q -O /dev/null -T 3 http://$s/ ; done; sleep 1; done"
    for name, node in (("c1", N1), ("c2", N2)):
        docs.append(f"""apiVersion: v1
kind: Pod
metadata: {{name: {name}, namespace: {NS}, labels: {{app: {name}}}}}
spec:
  nodeName: {node}
  containers: [{{name: client, image: busybox:1.36, imagePullPolicy: IfNotPresent, command: ["sh", "-c", {json.dumps(loop)}]}}]""")
    return "\n---\n".join(docs) + "\n"


def netem(add: bool) -> str:
    """The minikube node runs on the WSL2 kernel, which has no netem (tc: "qdisc kind is unknown"). So the receiving
    side of a node fault is made inside EVERY server pod on the second node: every 2nd SYN to port 80 is dropped (the
    client's SYN retry costs ~1 s), with the node's own nsenter and iptables. Labelled as a simulation in the docs."""
    out = []
    rule = "INPUT -p tcp --syn --dport 80 -m statistic --mode nth --every 2 --packet 0 -j DROP"
    for pod in SLOW:
        cmd = (f"pid=$(sudo docker inspect --format '{{{{.State.Pid}}}}' $(sudo docker ps -q --filter "
               f"label=io.kubernetes.pod.name={pod} --filter label=io.kubernetes.container.name=web)); "
               f"sudo nsenter -t $pid -n iptables -w 10 {'-I' if add else '-D'} {rule}")
        r = subprocess.run(MINIKUBE + ["ssh", "-n", N2, "--", cmd], capture_output=True, text=True, timeout=60)
        out.append(f"{pod}: {(r.stdout + r.stderr).strip() or 'ok'}")
    return "; ".join(out)


def main() -> int:
    from kavach.adapters.hubble import HubbleFlowSource
    from kavach.adapters.k8s_reader import LiveReader
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources
    from kavach.diagnostics import node_paths

    run = ROOT / "runs" / f"node_paths_live_{time.strftime('%Y%m%d-%H%M%S')}"
    run.mkdir(parents=True, exist_ok=True)
    kubectl("apply", "-f", "-", input_text=manifest())
    kubectl("-n", NS, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=240s")
    settings = Settings(mode="observe", autonomy_ledger="", incident_memory="", learned_fixes="", learn_fixes=False,
                        fix_debts="", investigations_per_hour=0, detectors=["tcp_handshake"])
    c = build_controller(settings, cluster=KubernetesCluster(), audit=MemoryAuditLog(), approval=StaticApproval(False),
                         sources=Sources(flows=HubbleFlowSource([NS], context=CTX, since="30s")))
    hs = c.registry.get("tcp_handshake")
    reader = LiveReader()
    ip_node = {}

    def view():
        nonlocal ip_node
        ip_node = {p.status.pod_ip: p.spec.node_name for p in reader.core.list_namespaced_pod(NS).items if p.status.pod_ip}
        return node_paths(hs.latency_now(), hs.pairs_now(), ip_node)

    def tick():
        t0 = time.time()
        c.tick()
        time.sleep(max(0.0, 15 - (time.time() - t0)))

    print("learning 8 ticks ...", flush=True)
    for _ in range(8):
        tick()
    before = view()
    print("before:", before["problems"], flush=True)
    print("delay on", N2, ":", netem(True) or "ok", flush=True)
    for pod in SLOW:  # show that the rule is really there
        chk = subprocess.run(MINIKUBE + ["ssh", "-n", N2, "--", f"pid=$(sudo docker inspect --format '{{{{.State.Pid}}}}' "
                                         f"$(sudo docker ps -q --filter label=io.kubernetes.pod.name={pod} --filter "
                                         f"label=io.kubernetes.container.name=web)); sudo nsenter -t $pid -n iptables -w 10 -S INPUT"],
                             capture_output=True, text=True, timeout=60)
        print(f"  rules in {pod}:", chk.stdout.strip().replace(chr(10), " | "), flush=True)
    after, t0 = None, time.time()
    try:
        for _ in range(8):
            tick()
            v = view()
            if not v["problems"][0].startswith("no node-level"):
                after = v
                break
        after = after or view()
    finally:
        print("delay removed:", netem(False) or "ok", flush=True)
    names = {ip: name for ip, name in ((p.status.pod_ip, p.metadata.name) for p in reader.core.list_namespaced_pod(NS).items)}
    report = {"fault_in": list(SLOW), "before": before["problems"], "after": after["problems"], "seconds": round(time.time() - t0),
              "servers": {names.get(ip, ip): v for ip, v in hs.latency_now().items() if ip in names},
              "pairs": {f"{names.get(a, a)}->{names.get(b, b)}": ms for (a, b), ms in hs.pairs_now().items()
                        if a in names and b in names}}
    (run / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps(report, indent=1, default=str))
    print(f"wrote {run / 'report.json'}")
    kubectl("delete", "namespace", NS, "--wait=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
