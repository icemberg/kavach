"""Kavach demo runner (terminal): the whole story on the live cluster.

The scenes live in kavach/demo.py; the web console (`python -m kavach ui`)
runs the same scenes in a browser.

    python tools/demo.py                 # demo approvals answer yes automatically
    python tools/demo.py --human         # the presenter types y/N for every change
    python tools/demo.py --pause         # wait for Enter between scenes
    python tools/demo.py --scenes 1,5    # only some scenes
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.adapters.memory import ConsoleApproval, StaticApproval  # noqa: E402
from kavach.demo import Demo, DemoConfig  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--human", action="store_true", help="a person approves each change at the console")
    ap.add_argument("--pause", action="store_true", help="wait for Enter between scenes")
    ap.add_argument("--scenes", default="1,2,3,4,5,6")
    a = ap.parse_args()
    cfg = DemoConfig.load()
    current = subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True).stdout.strip()
    if current != cfg.context:  # the agent's Kubernetes client follows the current context
        print(f"refusing: kubectl context is not '{cfg.context}'")
        return 2
    d = Demo(ConsoleApproval() if a.human else StaticApproval(True), config=cfg)
    d.say("KAVACH - an agent that watches a Kubernetes cluster, fixes what it can prove, and asks when it cannot",
          f"cluster: {cfg.context}, namespace: {cfg.namespace}, detectors: {', '.join(d.c.registry.names)}")
    d.line(d.kubectl("-n", cfg.namespace, "get", "pods"))
    for s in a.scenes.split(","):
        d.run_scene(int(s))
        if a.pause:
            input("\n[press Enter for the next scene] ")
    return 0 if all(ok for _, ok in d.results) else 1


if __name__ == "__main__":
    sys.exit(main())
