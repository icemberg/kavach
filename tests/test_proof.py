"""Offline proof bundles of network fixes: written after a verified quarantine, checked again without Kavach."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from test_controller import build, normal_traffic, scan

from kavach.__main__ import main as kavach_main
from kavach.proof import check_with_kavach
from kavach.proof_verifier import sha256

FILES = {"policies_before.json", "policies_after.json", "flows.json", "claims.json", "netpol.py", "verify.py",
         "manifest.json"}


def _bundle(cluster, tmp_path):
    ticks = [normal_traffic() + scan(1_700_000_010), normal_traffic(1_700_000_020)]
    c, audit, _ = build(cluster, ticks)
    c.proof_dir = tmp_path / "proofs"
    assert c.tick().executed
    entry = next(e for e in audit.entries() if e["stage"] == "proof_bundle")
    return Path(entry["path"]), entry


def _verify_alone(bundle: Path, tmp_path: Path):
    """Run the bundle's own verify.py from a folder with no Kavach in it, isolated (-I)."""
    alone = tmp_path / "elsewhere" / bundle.name
    shutil.copytree(bundle, alone)
    return subprocess.run([sys.executable, "-I", str(alone / "verify.py")], cwd=str(alone),
                          capture_output=True, text=True, timeout=60)


def _rehash(bundle: Path, name: str) -> None:
    m = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    m["files"][name] = sha256(bundle / name)
    (bundle / "manifest.json").write_text(json.dumps(m), encoding="utf-8")


def test_a_verified_quarantine_writes_a_bundle_that_proves_itself_without_kavach(cluster, tmp_path):
    bundle, entry = _bundle(cluster, tmp_path)
    assert {p.name for p in bundle.iterdir()} == FILES
    assert entry["holds"] and entry["attack_total"] > 0 and entry["attack_denied"] == entry["attack_total"]
    assert entry["benign_total"] > 0 and entry["benign_cut"] == 0
    original = (Path(__file__).resolve().parents[1] / "kavach" / "safety" / "netpol.py").read_bytes()
    assert (bundle / "netpol.py").read_bytes() == original.replace(b"\r\n", b"\n")  # the same code, LF endings
    run = _verify_alone(bundle, tmp_path)
    assert run.returncode == 0 and "THE PROOF HOLDS" in run.stdout, run.stdout + run.stderr
    assert f"{entry['attack_denied']}/{entry['attack_total']}" in run.stdout


def test_a_changed_file_breaks_the_proof(cluster, tmp_path):
    bundle, _ = _bundle(cluster, tmp_path)
    after = json.loads((bundle / "policies_after.json").read_text(encoding="utf-8"))
    (bundle / "policies_after.json").write_text(json.dumps([p for p in after if "quarantine" not in p["metadata"]["name"]]),
                                                encoding="utf-8")
    run = _verify_alone(bundle, tmp_path)
    assert run.returncode == 1 and "was changed after the fix" in run.stdout
    _rehash(bundle, "policies_after.json")  # a careful forger also fixes the manifest: the numbers still differ
    run = _verify_alone(bundle, tmp_path / "2")
    assert run.returncode == 1 and "still allowed" in run.stdout and "differ from the numbers Kavach claimed" in run.stdout


def test_kavach_flags_a_bundle_that_ships_a_changed_evaluator(cluster, tmp_path):
    """A forged netpol.py that denies everything would make the bundle's own verify.py agree with any claim.
    `kavach proof` checks with Kavach's own evaluator and says that the bundle's copy differs."""
    bundle, _ = _bundle(cluster, tmp_path)
    src = (bundle / "netpol.py").read_text(encoding="utf-8")
    (bundle / "netpol.py").write_text(src.replace("def allowed(policies: List[Dict], flow: Flow) -> bool:\n",
                                                  "def allowed(policies: List[Dict], flow: Flow) -> bool:\n    return False\n"),
                                      encoding="utf-8")
    _rehash(bundle, "netpol.py")
    out = check_with_kavach(bundle)
    assert out["same_evaluator"] is False and out["same_verifier"] is True
    assert kavach_main(["proof", str(bundle.parent)]) == 0  # the data still holds with Kavach's own evaluator...
    # ...and the note about the changed evaluator is printed (checked through the function above)


def test_the_audit_names_the_bundle_relative_to_the_run_folder(cluster, tmp_path):
    """A receipt must work on another machine and must not show the local folder layout."""
    ticks = [normal_traffic() + scan(1_700_000_010)]
    c, audit, _ = build(cluster, ticks)
    audit.path = tmp_path / "audit.jsonl"  # as JsonlAuditLog has
    c.proof_dir = tmp_path / "proofs"
    c.tick()
    entry = next(e for e in audit.entries() if e["stage"] == "proof_bundle")
    assert entry["path"] == f"proofs/{entry['incident']}" and entry["holds"]


def test_a_bundle_has_the_same_bytes_on_every_os(cluster, tmp_path, monkeypatch):
    """Found in CI (2026-12-04): a bundle written on Windows had \r\n line endings, git stored \n, and the
    checked-out copy no longer matched its manifest. Bundles are now written with \n only, and the comparison
    of the evaluator copies ignores line endings (a Windows checkout of Kavach may have \r\n)."""
    import kavach.proof as proof

    crlf = tmp_path / "netpol_crlf.py"
    crlf.write_bytes(proof.EVALUATOR.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    monkeypatch.setattr(proof, "EVALUATOR", crlf)  # as on a Windows checkout
    bundle, entry = _bundle(cluster, tmp_path)
    for f in bundle.iterdir():
        assert b"\r" not in f.read_bytes(), f.name
    assert entry["holds"] and check_with_kavach(bundle)["same_evaluator"] is True
