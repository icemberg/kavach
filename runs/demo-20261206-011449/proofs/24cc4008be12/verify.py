"""Re-check an offline proof bundle of a network fix. Standard library only.

Every bundle (kavach/proof.py) has a copy of this file as `verify.py`, and a copy of the NetworkPolicy
evaluator Kavach used (`netpol.py`). Anyone can check the fix without Kavach and without the cluster:

    python -I verify.py            (in the bundle folder; exit code 0 = the proof holds)

or, with Kavach installed, `python -m kavach proof <bundle folder>` (that uses Kavach's own copies of both
files and says whether the bundle's copies are the same).

The proof holds when all of these are true:
  1. every file has the sha256 written in manifest.json (nothing was changed after the fix);
  2. under policies_after.json, every recorded attack flow is DENIED;
  3. no recorded benign flow (flows that do not involve the fixed pod) is allowed under
     policies_before.json but denied under policies_after.json: the fix cut nothing else;
  4. the numbers computed now are the numbers Kavach claimed in claims.json.

What it does not prove: that the flows and policies are a true copy of the cluster at that time. They are
what Kavach recorded; the receipt and the append-only audit log hold the bundle's digest.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import namedtuple
from pathlib import Path
from typing import Any, Dict, List

Pod = namedtuple("Pod", "name namespace labels")
FILES = ("policies_before.json", "policies_after.json", "flows.json", "claims.json", "netpol.py", "verify.py")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _flows(items: List[Dict[str, Any]], evaluator) -> list:
    def ep(e):
        pod = e.get("pod")
        return evaluator.Endpoint(e["ip"], Pod(pod["name"], pod["namespace"], dict(pod.get("labels") or {})) if pod else None)

    return [evaluator.Flow(ep(f["src"]), ep(f["dst"]), int(f["port"]), f.get("protocol", "TCP")) for f in items]


def recompute(bundle: Path, evaluator) -> Dict[str, Any]:
    """The numbers, computed from the bundle's data with `evaluator` (a netpol module)."""
    load = lambda name: json.loads((bundle / name).read_text(encoding="utf-8"))  # noqa: E731
    before, after, flows = load("policies_before.json"), load("policies_after.json"), load("flows.json")
    attack, benign = _flows(flows["attack"], evaluator), _flows(flows["benign"], evaluator)
    still_allowed = [i for i, f in enumerate(attack) if evaluator.allowed(after, f)]
    cut = [i for i, f in enumerate(benign) if evaluator.allowed(before, f) and not evaluator.allowed(after, f)]
    return {"attack_total": len(attack), "attack_denied": len(attack) - len(still_allowed),
            "attack_still_allowed": still_allowed, "benign_total": len(benign), "benign_cut": cut}


def check(bundle: Path, evaluator) -> Dict[str, Any]:
    bundle = Path(bundle)
    problems: List[str] = []
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    for name in FILES:
        want = manifest.get("files", {}).get(name)
        if not (bundle / name).exists():
            problems.append(f"{name} is missing")
        elif want != sha256(bundle / name):
            problems.append(f"{name} was changed after the fix (sha256 differs from manifest.json)")
    result = recompute(bundle, evaluator) if not any("missing" in p for p in problems) else {}
    claims = json.loads((bundle / "claims.json").read_text(encoding="utf-8")) if (bundle / "claims.json").exists() else {}
    if result:
        if result["attack_denied"] != result["attack_total"]:
            problems.append(f"{len(result['attack_still_allowed'])} attack flow(s) are still allowed")
        if result["benign_cut"]:
            problems.append(f"the fix cuts {len(result['benign_cut'])} benign flow(s)")
        if result != claims.get("result"):
            problems.append("the numbers computed now differ from the numbers Kavach claimed")
    return {"holds": not problems, "problems": problems, "result": result, "claims": claims.get("result"),
            "digest": hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()}


def report(out: Dict[str, Any], bundle: Path) -> str:
    r = out["result"] or {}
    lines = [f"Proof bundle {bundle}",
             f"  digest (sha256 of manifest.json): {out['digest']}"]
    if r:
        lines += [f"  attack flows denied:  {r['attack_denied']}/{r['attack_total']}",
                  f"  benign flows cut:     {len(r['benign_cut'])}/{r['benign_total']}"]
    lines += [f"  PROBLEM: {p}" for p in out["problems"]]
    lines.append("  THE PROOF HOLDS" if out["holds"] else "  THE PROOF DOES NOT HOLD")
    return "\n".join(lines)


def main() -> int:
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here))  # the bundle's own netpol.py, next to this file
    import netpol  # noqa: E402

    bundle = Path(sys.argv[1]) if len(sys.argv) > 1 else here
    out = check(bundle, netpol)
    print(report(out, bundle))
    return 0 if out["holds"] else 1


if __name__ == "__main__":
    sys.exit(main())
