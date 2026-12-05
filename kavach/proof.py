"""Offline proof bundles for network fixes.

After a network fix (a NetworkPolicy) passes its immediate check on the cluster, Kavach writes everything
needed to check that proof again, anywhere, by anyone, into proofs/<incident>/ next to the audit log:

  policies_before.json  the cluster's NetworkPolicies without the ones this fix created
  policies_after.json   the cluster's NetworkPolicies after the fix (read back from the cluster)
  flows.json            the recorded attack flows, and the recent benign flows that do not involve the
                        fixed pod (each flow: source, destination, port, protocol, and the pods' labels)
  claims.json           what Kavach claims: attack flows denied, benign flows cut (none), and why
  netpol.py             the exact NetworkPolicy evaluator Kavach used (kavach/safety/netpol.py)
  verify.py             the checker (kavach/proof_verifier.py), standard library only
  manifest.json         the sha256 of every file above; its own sha256 is the bundle's digest, which the
                        audit log and the fix receipt record

`python -I verify.py` in the folder re-checks it (see kavach/proof_verifier.py for what it proves and what
it does not).

With a signer (kavach/proof_signing.py), two more files say WHO wrote the bundle: manifest.sig (Ed25519 over the
exact bytes of manifest.json) and signer.json. They are not in manifest.json's list, so verify.py and the file
list above stay the same, and an unsigned bundle is still a valid bundle.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from kavach import proof_signing, proof_verifier
from kavach.safety import netpol

HERE = Path(__file__).resolve().parent
EVALUATOR = HERE / "safety" / "netpol.py"
VERIFIER = HERE / "proof_verifier.py"


def _ep(e: netpol.Endpoint) -> Dict[str, Any]:
    pod = None if e.pod is None else {"name": e.pod.name, "namespace": e.pod.namespace, "labels": dict(e.pod.labels)}
    return {"ip": e.ip, "pod": pod}


def _flow(f: netpol.Flow) -> Dict[str, Any]:
    return {"src": _ep(f.src), "dst": _ep(f.dst), "port": f.port, "protocol": f.protocol}


# Every file is written with "\n" line endings, on every OS: the manifest holds hashes of exact bytes, so a bundle
# made on Windows must have the same bytes as one made on Linux (found in CI, 2026-12-04: a bundle written on
# Windows had "\r\n", git stored "\n", and the checked-out copy no longer matched its manifest).
def _dump(path: Path, data: Any) -> None:
    path.write_bytes(json.dumps(data, indent=1, sort_keys=True, default=str).encode("utf-8"))


def _lf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def _copy_lf(src: Path, dst: Path) -> None:
    dst.write_bytes(_lf(src.read_bytes()))  # a Windows checkout of Kavach may have "\r\n" in its own files


def write_bundle(root: Path, incident_id: str, remedy: str, subject: str, before: List[Dict], after: List[Dict],
                 attack: List[netpol.Flow], benign: List[netpol.Flow],
                 signer: Optional[proof_signing.Signer] = None) -> Dict[str, Any]:
    """Write the bundle, check it with the copied files, and return {path, digest, holds, result, signed_by}.
    With a signer, manifest.json is signed (only when the proof holds: a signature vouches for the bundle)."""
    d = Path(root) / incident_id
    d.mkdir(parents=True, exist_ok=True)
    _dump(d / "policies_before.json", before)
    _dump(d / "policies_after.json", after)
    _dump(d / "flows.json", {"attack": [_flow(f) for f in attack], "benign": [_flow(f) for f in benign]})
    _copy_lf(EVALUATOR, d / "netpol.py")
    _copy_lf(VERIFIER, d / "verify.py")
    result = proof_verifier.recompute(d, netpol)
    _dump(d / "claims.json", {
        "incident": incident_id, "remedy": remedy, "subject": subject, "time": time.time(),
        "claim": "every recorded attack flow is denied by the policies after the fix, and the fix cuts no "
                 "recorded benign flow that does not involve the fixed pod",
        "result": result})
    files = {name: proof_verifier.sha256(d / name) for name in proof_verifier.FILES}
    _dump(d / "manifest.json", {"files": files, "evaluator": "kavach/safety/netpol.py",
                                "verifier": "kavach/proof_verifier.py"})
    out = proof_verifier.check(d, netpol)
    proof_signing.remove_signature(d)  # a signature from an earlier write of this folder no longer fits
    signed = proof_signing.sign_bundle(d, signer) if signer is not None and out["holds"] else None
    return {"path": str(d), "digest": out["digest"], "holds": out["holds"], "result": result,
            "problems": out["problems"], "signed_by": signed["fingerprint"] if signed else None,
            "key_id": signed["key_id"] if signed else None}


def check_with_kavach(bundle: Path, trusted: Iterable[Any] = ()) -> Dict[str, Any]:
    """Check a bundle with Kavach's OWN evaluator and verifier, and say whether the bundle's copies match them
    (a bundle could ship a changed netpol.py that always says 'denied'). out["signature"] is the signature check
    (proof_signing.verify_bundle; `trusted` = public keys the signer must be one of)."""
    bundle = Path(bundle)
    out = proof_verifier.check(bundle, netpol)
    out["same_evaluator"] = _same_code(bundle / "netpol.py", EVALUATOR)
    out["same_verifier"] = _same_code(bundle / "verify.py", VERIFIER)
    out["signature"] = proof_signing.verify_bundle(bundle, trusted)
    return out


def report(out: Dict[str, Any], bundle: Path) -> str:
    """proof_verifier.report, with the signature line ("signed by <fingerprint>: valid", ...) before the verdict."""
    lines = proof_verifier.report(out, bundle).split("\n")
    if "signature" in out:
        lines.insert(len(lines) - 1, "  " + proof_signing.signature_line(out["signature"]))
    return "\n".join(lines)


def _same_code(copy: Path, original: Path) -> bool:
    """Same code, whatever the line endings of either file (a git checkout may change them)."""
    return copy.exists() and hashlib.sha256(_lf(copy.read_bytes())).digest() == hashlib.sha256(_lf(original.read_bytes())).digest()
