"""Live evaluation: service disruptions (events, endpoints, logs), connection health and network attacks.

Protocol (fixed before the first run):
  1. deploy a small app in namespace kv-eval: `web` (HTTP server + a netshoot sidecar with NET_ADMIN
     for tc), `api` (HTTP server with a readiness probe), `logger` (writes normal log lines),
     `client` (opens a new TCP connection to web and api every 0.5 s), `probe` (netshoot, attacker)
  2. learn: `--learn` ticks, then BENIGN: `--benign` ticks; every alarm of the detectors under test
     in the benign phase is a false alarm
  3. each fault in turn: start it, tick until the expected label appears (or `--max-ticks`), undo it,
     then `--recover` quiet ticks. Alarms of OTHER labels during a fault are reported, not hidden.
Ticks are 15 s, like the agent. The agent runs in suggest mode: each fix is planned, guarded and run only
as a server-side dry run, so nothing in the cluster is changed by it; the report lists the fixes.

    python tools/service_net_eval.py [--learn 8 --benign 20 --max-ticks 8 --recover 3] [--only refused,latency]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CTX, NS = "kavach", "kv-eval"
UNDER_TEST = {"tcp_handshake", "k8s_events", "service_endpoints", "log_errors", "packet_rate", "exhaustion_forecast"}

MANIFEST = f"""
apiVersion: v1
kind: Namespace
metadata: {{name: {NS}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      containers:
      - name: httpd
        image: busybox:1.36
        command: ["sh", "-c", "mkdir -p /www && echo ok > /www/index.html && httpd -p 8080 -h /www && while true; do sleep 3600; done"]
      - name: net
        image: nicolaka/netshoot:v0.13
        command: ["sleep", "infinity"]
        securityContext: {{capabilities: {{add: ["NET_ADMIN"]}}}}
---
apiVersion: v1
kind: Service
metadata: {{name: web, namespace: {NS}}}
spec: {{selector: {{app: web}}, ports: [{{port: 8080, targetPort: 8080}}]}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: api, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: api}}}}
  template:
    metadata: {{labels: {{app: api}}}}
    spec:
      containers:
      - name: httpd
        image: busybox:1.36
        command: ["sh", "-c", "mkdir -p /www && echo ok > /www/index.html && echo ok > /www/healthz && httpd -f -p 8080 -h /www"]
        readinessProbe: {{httpGet: {{path: /healthz, port: 8080}}, periodSeconds: 5, failureThreshold: 2}}
---
apiVersion: v1
kind: Service
metadata: {{name: api, namespace: {NS}}}
spec: {{selector: {{app: api}}, ports: [{{port: 8080, targetPort: 8080}}]}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: logger, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: logger}}}}
  template:
    metadata: {{labels: {{app: logger}}}}
    spec:
      containers:
      - name: app
        image: busybox:1.36
        command: ["sh", "-c", "n=0; while true; do n=$((n+1)); if [ -f /tmp/panic ]; then echo 'panic: runtime error: invalid memory address or nil pointer dereference'; elif [ -f /tmp/fail ]; then i=0; while [ $i -lt 20 ]; do echo \\"$(date +%T) ERROR payment: db connection refused\\"; i=$((i+1)); done; else echo \\"$(date +%T) INFO request ok\\"; if [ $((n % 7)) -eq 0 ]; then echo \\"$(date +%T) ERROR cache miss storm (retrying)\\"; fi; fi; sleep 1; done"]
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: client, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: client}}}}
  template:
    metadata: {{labels: {{app: client}}}}
    spec:
      containers:
      - name: curl
        image: curlimages/curl:8.10.1
        command: ["sh", "-c", "while true; do curl -s -m 2 -o /dev/null http://web:8080/; curl -s -m 2 -o /dev/null http://api:8080/; sleep 0.5; done"]
---
apiVersion: v1
kind: Pod
metadata: {{name: probe, namespace: {NS}, labels: {{app: probe}}}}
spec:
  containers:
  - name: net
    image: nicolaka/netshoot:v0.13
    command: ["sleep", "infinity"]
"""

MOUNTFAIL = f"""
apiVersion: v1
kind: Pod
metadata: {{name: mountfail, namespace: {NS}}}
spec:
  containers: [{{name: app, image: "busybox:1.36", command: ["sleep", "3600"], volumeMounts: [{{name: cfg, mountPath: /cfg}}]}}]
  volumes: [{{name: cfg, secret: {{secretName: db-credentials-missing}}}}]
"""
LEAKY = f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: leaky, namespace: {NS}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: leaky}}}}
  template:
    metadata: {{labels: {{app: leaky}}}}
    spec:
      containers:
      - name: app
        image: busybox:1.36
        # a memory leak: 2 MB more in tmpfs (counted as the pod's memory) every 5 s, up to the 64Mi limit
        command: ["sh", "-c", "i=0; while true; do i=$((i+1)); dd if=/dev/zero of=/dev/shm/leak$i bs=1M count=2 2>/dev/null; sleep 5; done"]
        resources: {{requests: {{memory: 16Mi}}, limits: {{memory: 64Mi}}}}
        volumeMounts: [{{name: shm, mountPath: /dev/shm}}]
      volumes: [{{name: shm, emptyDir: {{medium: Memory}}}}]
"""
QUOTA = f"""
apiVersion: v1
kind: ResourceQuota
metadata: {{name: cpu-quota, namespace: {NS}}}
spec: {{hard: {{requests.cpu: "1"}}}}
"""


def kubectl(*args, input_text=None, check=False, timeout=120):
    out = subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True, timeout=timeout)
    if check and out.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout.strip()


def pod(app):
    return kubectl("-n", NS, "get", "pod", "-l", f"app={app}", "--field-selector=status.phase=Running", "-o",
                   "jsonpath={.items[0].metadata.name}")


def pod_ip(app):
    return kubectl("-n", NS, "get", "pod", "-l", f"app={app}", "-o", "jsonpath={.items[0].status.podIP}")


def ex(app, container, cmd):
    # check=True: a fault command that fails must not look like a missed detection
    return kubectl("-n", NS, "exec", pod(app), "-c", container, "--", "sh", "-c", cmd, check=True)


_FLOOD = chr(10).join([
    "import sys, time",
    "from scapy.all import IP, TCP, RandShort, send",
    "end = time.time() + float(sys.argv[2])",
    "while time.time() < end:",
    "    send(IP(dst=sys.argv[1]) / TCP(sport=RandShort(), dport=8080, flags='S'), count=50, verbose=0)",
])


def flood(seconds=8):
    # SYN flood from the attacker pod to web: scapy, random source ports (netshoot v0.13 has no hping3).
    # The tool is checked first, so a missing tool is reported as "could not start", not as a miss.
    kubectl("-n", NS, "exec", "probe", "--", "python3", "-c", "import scapy.all", check=True)
    subprocess.Popen(["kubectl", "--context", CTX, "-n", NS, "exec", "probe", "--", "python3", "-c", _FLOOD, pod_ip("web"),
                      str(seconds)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


_BOT = chr(10).join([  # one bot: about 9 SYNs per second, under the one-client flood limit
    "import sys, time",
    "from scapy.all import IP, TCP, RandShort, send",
    "end = time.time() + float(sys.argv[2])",
    "while time.time() < end:",
    "    send(IP(dst=sys.argv[1]) / TCP(sport=RandShort(), dport=8080, flags='S'), verbose=0)",
    "    time.sleep(0.1)",
])
BOTNET = f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: botnet, namespace: {NS}}}
spec:
  replicas: 4
  selector: {{matchLabels: {{app: botnet}}}}
  template:
    metadata: {{labels: {{app: botnet}}}}
    spec:
      containers: [{{name: net, image: "nicolaka/netshoot:v0.13", command: ["sleep", "infinity"]}}]
"""


def botnet(seconds=35):
    """Distributed flood: 4 bot pods, each under the one-client limit, together far over the usual load."""
    kubectl("apply", "-f", "-", input_text=BOTNET, check=True)
    kubectl("-n", NS, "wait", "--for=condition=Available", "deploy/botnet", "--timeout=120s", check=True)
    bots = kubectl("-n", NS, "get", "pod", "-l", "app=botnet", "-o", "jsonpath={.items[*].metadata.name}").split()
    target = pod_ip("web")
    for b in bots:
        subprocess.Popen(["kubectl", "--context", CTX, "-n", NS, "exec", b, "--", "python3", "-c", _BOT, target, str(seconds)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


_UDP = chr(10).join([
    "import socket, sys, time",
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)",
    "end = time.time() + float(sys.argv[2])",
    "while time.time() < end:",
    "    try:",
    "        s.sendto(b'x' * 512, (sys.argv[1], 9999))",
    "    except OSError:",
    "        pass",
])


def udp_flood(seconds=12):
    kubectl("-n", NS, "exec", "probe", "--", "python3", "-c", "import socket", check=True)
    subprocess.Popen(["kubectl", "--context", CTX, "-n", NS, "exec", "probe", "--", "python3", "-c", _UDP, pod_ip("api"),
                      str(seconds)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ping_flood(seconds=12):
    kubectl("-n", NS, "exec", "probe", "--", "sh", "-c", "command -v ping", check=True)
    subprocess.Popen(["kubectl", "--context", CTX, "-n", NS, "exec", "probe", "--", "ping", "-f", "-q", "-w", str(seconds),
                      pod_ip("api")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


_NTH = "-m statistic --mode nth --every 2 --packet 0"
_RISE = {"stop": None}


def failures_rising(steps=(0.10, 0.25, 0.40), every_s=15.0):
    """A slow degradation: a growing random share of new connections to web is refused (TCP reset), one
    step per poll. Its own iptables chain, so the undo is one flush."""
    import threading

    ex("web", "net", "iptables -N KV-RISE 2>/dev/null; iptables -F KV-RISE; "
                     "iptables -C INPUT -p tcp --syn --dport 8080 -j KV-RISE 2>/dev/null || "
                     "iptables -I INPUT -p tcp --syn --dport 8080 -j KV-RISE")
    stop = threading.Event()
    _RISE["stop"] = stop

    def step(share):  # REJECT with tcp-reset needs "-p tcp" in the same rule
        ex("web", "net", f"iptables -F KV-RISE; iptables -A KV-RISE -p tcp -m statistic --mode random "
                         f"--probability {share} -j REJECT --reject-with tcp-reset")

    step(steps[0])  # the first step runs here: a command that fails makes the fault "could not start", not "missed"

    def run():
        for share in steps[1:]:
            if stop.wait(every_s):
                return
            step(share)

    threading.Thread(target=run, daemon=True).start()


def failures_rising_undo():
    if _RISE["stop"] is not None:
        _RISE["stop"].set()
    ex("web", "net", "iptables -D INPUT -p tcp --syn --dport 8080 -j KV-RISE; iptables -F KV-RISE; iptables -X KV-RISE")

# name -> (what it simulates, expected detector, expected label, start, undo)
FAULTS = {
    "refused": ("the web server process stops listening (pod stays Running)", "tcp_handshake", "ConnectionRefused",
                lambda: ex("web", "httpd", "pkill httpd"),
                lambda: ex("web", "httpd", "httpd -p 8080 -h /www")),
    "latency": ("slow connects: every 2nd SYN to web is lost, so most connects wait ~1 s for the SYN retransmit",
                "tcp_handshake", "HighLatency",
                lambda: ex("web", "net", f"iptables -I INPUT -p tcp --syn --dport 8080 {_NTH} -j DROP"),
                lambda: ex("web", "net", f"iptables -D INPUT -p tcp --syn --dport 8080 {_NTH} -j DROP")),
    "timeout": ("the web pod stops answering: every SYN to port 8080 is dropped inside the pod", "tcp_handshake",
                "ConnectionTimeout",
                lambda: ex("web", "net", "iptables -I INPUT -p tcp --syn --dport 8080 -j DROP"),
                lambda: ex("web", "net", "iptables -D INPUT -p tcp --syn --dport 8080 -j DROP")),
    "failures_rising": ("slow degradation: 10 %, then 25 %, then 40 % of new connections to web are refused",
                        "tcp_handshake", "FailuresRising", failures_rising, failures_rising_undo),
    "no_endpoints": ("the api readiness check fails: the Service has no ready pod", "service_endpoints", "NoReadyEndpoints",
                     lambda: ex("api", "httpd", "rm /www/healthz"),
                     lambda: ex("api", "httpd", "echo ok > /www/healthz")),
    "probe_events": ("same fault, seen in events: readiness probe keeps failing", "k8s_events", "Event:Unhealthy",
                     lambda: ex("api", "httpd", "rm /www/healthz"),
                     lambda: ex("api", "httpd", "echo ok > /www/healthz")),
    "mount": ("a pod needs a Secret that does not exist", "k8s_events", "Event:FailedMount",
              lambda: kubectl("apply", "-f", "-", input_text=MOUNTFAIL),
              lambda: kubectl("-n", NS, "delete", "pod", "mountfail", "--wait=false")),
    "quota": ("a ResourceQuota blocks new pods of a rollout", "k8s_events", "Event:FailedCreate",
              lambda: (kubectl("apply", "-f", "-", input_text=QUOTA), kubectl("-n", NS, "rollout", "restart", "deploy/logger")),
              lambda: kubectl("-n", NS, "delete", "resourcequota", "cpu-quota")),
    "log_burst": ("the application logs 20 errors per second", "log_errors", "LogErrorBurst",
                  lambda: ex("logger", "app", "touch /tmp/fail"),
                  lambda: ex("logger", "app", "rm -f /tmp/fail")),
    "log_fatal": ("the application logs panics", "log_errors", "LogFatal",
                  lambda: ex("logger", "app", "touch /tmp/panic"),
                  lambda: ex("logger", "app", "rm -f /tmp/panic")),
    "scan": ("TCP connect scan of 200 ports on web and api from the attacker pod", "tcp_handshake", "FailedConnectionFanout",
             lambda: kubectl("-n", NS, "exec", "probe", "--", "nmap", "-sT", "-Pn", "-T4", "-p", "1-200", pod_ip("web"),
                             pod_ip("api"), timeout=180),
             lambda: None),
    "syn_flood": ("8 s SYN flood against web from the attacker pod", "tcp_handshake", "SynFlood",
                  lambda: flood(8), lambda: None),
    "icmp_flood": ("12 s ICMP flood (ping -f) against api from the attacker pod", "packet_rate", "PacketFlood",
                   lambda: ping_flood(12), lambda: None),
    "udp_flood": ("12 s UDP flood (512-byte datagrams to a closed port) against api from the attacker pod",
                  "packet_rate", "PacketFlood", lambda: udp_flood(12), lambda: None),
    "ddos": ("distributed flood: 4 bot pods, each about 9 SYN/s (under the one-client limit), against web",
             "tcp_handshake", "DDoS", lambda: botnet(35),
             lambda: kubectl("-n", NS, "delete", "deploy", "botnet", "--wait=false")),
    "memory_leak": ("a pod leaks 2 MB every 5 s toward its 64Mi limit: predict the OOM kill before it happens",
                    "exhaustion_forecast", "MemoryLimitSoon",
                    lambda: kubectl("apply", "-f", "-", input_text=LEAKY, check=True),
                    lambda: kubectl("-n", NS, "delete", "deploy", "leaky", "--wait=false")),
    "dns": ("cluster DNS has no ready pod (CoreDNS scaled to 0)", "service_endpoints", "NoReadyEndpoints",
            lambda: _dns(0), lambda: _dns(None)),
}
_DNS_REPLICAS = {}


def _dns(replicas):
    if replicas == 0:
        _DNS_REPLICAS["n"] = kubectl("-n", "kube-system", "get", "deploy", "coredns", "-o", "jsonpath={.spec.replicas}") or "1"
    n = str(replicas) if replicas is not None else _DNS_REPLICAS.get("n", "1")
    kubectl("-n", "kube-system", "scale", "deploy", "coredns", f"--replicas={n}", check=True)


def _fixes(entries) -> list:
    """What Kavach proposed in these audit entries: dry-run fixes, guard refusals, escalations."""
    out = []
    for e in entries:
        if e["stage"] == "execute":
            targets = ", ".join(f"{c['kind']}/{c['namespace'] + '/' if c['namespace'] else ''}{c['name']}" for c in e["changes"])
            out.append(f"{e['remedy']} on {targets} (server-side dry run accepted)")
        elif e["stage"] == "guards" and not all(v["allowed"] for v in e["verdicts"]):
            v = next(v for v in e["verdicts"] if not v["allowed"])
            out.append(f"{e['remedy']} refused by {v['guard']}: {v['reason'][:120]}")
        elif e["stage"] in ("escalate", "plan_rejected"):
            out.append(f"to a person: {(e.get('reason') or '')[:160]}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--learn", type=int, default=8)
    ap.add_argument("--benign", type=int, default=20)
    ap.add_argument("--max-ticks", type=int, default=8)
    ap.add_argument("--recover", type=int, default=3)
    ap.add_argument("--only", default="")
    ap.add_argument("--keep", action="store_true", help="keep the namespace afterwards")
    a = ap.parse_args()

    from kavach.adapters.hubble import HubbleFlowSource
    from kavach.adapters.k8s_sources import (KubernetesEventSource, KubernetesLogSource, KubernetesPodSource,
                                             KubernetesResourceSource, KubernetesServiceSource)
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import MemoryAuditLog, StaticApproval
    from kavach.bootstrap import Settings, build_controller
    from kavach.controller import Sources

    kubectl("apply", "-f", "-", input_text=MANIFEST, check=True)
    kubectl("-n", NS, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=180s")
    kubectl("-n", NS, "wait", "--for=condition=Ready", "pod/probe", "--timeout=120s")
    ns = [NS]
    audit = MemoryAuditLog()
    # suggest mode: Kavach plans each fix and runs it only as a server-side dry run (nothing changes)
    settings = Settings(mode="suggest", autonomy_ledger="", incident_memory="",
                        detectors=["tcp_handshake", "packet_rate", "exhaustion_forecast", "k8s_events", "service_endpoints", "log_errors", "service_contract",
                                   "connectivity_baseline", "attack_type_rules", "pod_status_rules"])
    c = build_controller(settings, cluster=KubernetesCluster(), audit=audit, approval=StaticApproval(False),
                         sources=Sources(flows=HubbleFlowSource(ns, context=CTX, since="30s"), pods=KubernetesPodSource(ns),
                                         resources=KubernetesResourceSource(ns),
                                         events=KubernetesEventSource(ns), services=KubernetesServiceSource(ns),
                                         logs=KubernetesLogSource(ns)))

    def tick():
        t0 = time.time()
        n = len(audit.entries())
        c.tick()
        new = audit.entries()[n:]
        alarms = []
        for e in new:
            if e["stage"] == "signals":
                for det, subjects in e["anomalous_by_detector"].items():
                    alarms += [(det, s) for s in subjects]
        incidents = [(e["subject"], e["detectors"], e["diagnosis"]["category"]) for e in new if e["stage"] == "incident"]
        done = time.time()  # detection time is measured here, before the wait for the next tick
        time.sleep(max(0.0, 15 - (done - t0)))
        return alarms, incidents, new, done

    report = {"protocol": {k: getattr(a, k) for k in ("learn", "benign", "max_ticks", "recover")}, "faults": {}}
    print(f"learning {a.learn} ticks ...", flush=True)
    for _ in range(a.learn):
        tick()
    benign = []
    print(f"benign {a.benign} ticks ...", flush=True)
    for i in range(a.benign):
        alarms, incidents, _, _ = tick()
        bad = [x for x in alarms if x[0] in UNDER_TEST]
        benign.append({"tick": i, "alarms_under_test": bad, "incidents": incidents})
        if bad:
            print(f"  benign tick {i}: FALSE ALARM {bad}", flush=True)
    report["benign"] = {"ticks": a.benign, "ticks_with_alarm_under_test": sum(1 for b in benign if b["alarms_under_test"]),
                        "alarms": [b for b in benign if b["alarms_under_test"] or b["incidents"]]}

    names = [n for n in FAULTS if not a.only or n in a.only.split(",")]
    for name in names:
        what, det, label, start, undo = FAULTS[name]
        print(f"fault {name}: {what}", flush=True)
        detected, other, fixes = None, [], []
        try:
            start()
        except Exception as e:  # noqa: BLE001
            report["faults"][name] = {"what": what, "error": f"could not start: {e}"}
            continue
        t_start = time.time()
        try:
            for k in range(a.max_ticks):
                alarms, incidents, new, done = tick()
                fixes += _fixes(new)
                got = [s for s in c.last_signals if s.is_anomaly]
                hit_labels = sorted({f"{s.detector}:{s.label}" for s in got})
                if det == "*":
                    if alarms:
                        detected = {"tick": k + 1, "seconds": round(done - t_start), "alarms": hit_labels}
                        break
                elif any(s.detector == det and s.label == label for s in got):
                    detected = {"tick": k + 1, "seconds": round(done - t_start), "all_alarms": hit_labels}
                    break
                other += [h for h in hit_labels if h not in other]
        finally:  # the cluster is always put back, even if a tick fails
            try:
                undo()
            except Exception as e:  # noqa: BLE001
                other.append(f"undo failed: {e}")
        rec_alarms = []
        for _ in range(a.recover):
            alarms, _, _, _ = tick()
            rec_alarms.append([x for x in alarms if x[0] in UNDER_TEST])
        report["faults"][name] = {"what": what, "expected": f"{det}:{label}", "detected": detected,
                                  "other_alarms_while_waiting": other, "alarms_after_undo": rec_alarms[:10],
                                  "fixes": list(dict.fromkeys(fixes))}
        print(f"  -> {'DETECTED ' + json.dumps(detected) if detected else 'MISSED'}", flush=True)
        for f in dict.fromkeys(fixes):
            print(f"     fix: {f}", flush=True)

    out = ROOT / "runs" / f"service_net_eval_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(report, indent=1, default=str))
    print(f"wrote {out}")
    if not a.keep:
        kubectl("delete", "namespace", NS, "--wait=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
