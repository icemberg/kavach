"""Signed proof bundles (kavach/proof_signing.py): Ed25519 over the exact bytes of manifest.json, checked with
Kavach and without it (OpenSSL 3)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from kavach import proof, proof_signing
from kavach.proof_signing import SIG, SIGNER, Signer, keygen, sign_bundle, verify_bundle
from kavach.proof_verifier import FILES, Pod
from kavach.safety import netpol

BUNDLE_FILES = set(FILES) | {"manifest.json"}
QUARANTINE = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
              "metadata": {"name": "kavach-quarantine-batch", "namespace": "shop"},
              "spec": {"podSelector": {"matchLabels": {"app": "batch"}}, "policyTypes": ["Ingress", "Egress"]}}


def ep(name, ip):
    return netpol.Endpoint(ip, Pod(name, "shop", {"app": name.split("-")[0]}))


def write(tmp_path, signer=None, incident="inc-1"):
    batch, cart, front = ep("batch-0", "10.0.0.66"), ep("cart-0", "10.0.0.20"), ep("frontend-0", "10.0.0.10")
    attack = [netpol.Flow(batch, cart, 6379, "TCP"), netpol.Flow(batch, front, 22, "TCP")]
    benign = [netpol.Flow(front, cart, 8080, "TCP")]
    return proof.write_bundle(tmp_path / "proofs", incident, "isolate_pod", "pod:shop/batch-0", [], [QUARANTINE],
                              attack, benign, signer=signer)


@pytest.fixture
def key(tmp_path):
    r = keygen(tmp_path / "keys" / "proof-signing.pem")
    return r, Signer.from_file(r["private"])


def test_sign_and_verify(tmp_path, key):
    info, signer = key
    out = write(tmp_path, signer)
    bundle = Path(out["path"])
    assert out["holds"] and out["signed_by"] == info["fingerprint"] == signer.fingerprint
    assert {p.name for p in bundle.iterdir()} == BUNDLE_FILES | {SIG, SIGNER}
    sig = verify_bundle(bundle)
    assert sig["status"] == "valid" and sig["fingerprint"] == info["fingerprint"] and sig["trusted"] is None
    assert verify_bundle(bundle, [Path(info["public"])])["trusted"] is True
    assert len((bundle / SIG).read_bytes()) == 64  # raw Ed25519 signature
    meta = json.loads((bundle / SIGNER).read_text(encoding="utf-8"))
    assert meta["key_id"] == "kavach-" + info["fingerprint"][:16] and meta["signature_encoding"] == "raw"
    for f in (SIGNER, "manifest.json"):
        assert b"\r" not in (bundle / f).read_bytes()  # the same bytes on every OS

    checked = proof.check_with_kavach(bundle)
    assert checked["holds"] and checked["signature"]["status"] == "valid"
    text = proof.report(checked, bundle)
    assert f"signed by {info['fingerprint']} (key id {meta['key_id']}): valid" in text
    assert text.splitlines()[-1].strip() == "THE PROOF HOLDS"
    # the bundle's own verify.py, without Kavach, is not disturbed by the two extra files
    run = subprocess.run([sys.executable, "-I", str(bundle / "verify.py")], cwd=str(bundle), capture_output=True,
                         text=True, timeout=60)
    assert run.returncode == 0 and "THE PROOF HOLDS" in run.stdout, run.stdout + run.stderr


def test_a_changed_manifest_fails(tmp_path, key):
    _, signer = key
    bundle = Path(write(tmp_path, signer)["path"])
    m = bundle / "manifest.json"
    m.write_bytes(m.read_bytes().replace(b'"evaluator"', b'"evaluator" ', 1))  # one byte more, same JSON
    sig = verify_bundle(bundle)
    assert sig["status"] == "invalid" and "does not fit manifest.json" in sig["reason"]
    assert "INVALID" in proof_signing.signature_line(sig)


def test_a_different_key_fails(tmp_path, key):
    info, signer = key
    other = Signer.from_file(keygen(tmp_path / "other.pem")["private"])
    bundle = Path(write(tmp_path, signer)["path"])
    # 1. the signature is replaced by one from another key; signer.json still names the first key
    (bundle / SIG).write_bytes(other.sign((bundle / "manifest.json").read_bytes()))
    assert verify_bundle(bundle)["status"] == "invalid"
    # 2. a forger re-signs the whole bundle with their own key: valid in itself, but not a trusted key
    sign_bundle(bundle, other)
    forged = verify_bundle(bundle)
    assert forged["status"] == "valid" and forged["fingerprint"] == other.fingerprint != info["fingerprint"]
    strict = verify_bundle(bundle, [Path(info["public"])])
    assert strict["status"] == "invalid" and strict["trusted"] is False and "not one of your trusted" in strict["reason"]
    # 3. signer.json's fingerprint does not fit its key
    meta = json.loads((bundle / SIGNER).read_text(encoding="utf-8"))
    meta["fingerprint_sha256"] = info["fingerprint"]
    (bundle / SIGNER).write_text(json.dumps(meta), encoding="utf-8")
    assert "does not fit its key" in verify_bundle(bundle)["reason"]


def test_an_unsigned_bundle_is_unsigned_not_failed(tmp_path, key):
    out = write(tmp_path)
    bundle = Path(out["path"])
    assert out["signed_by"] is None and {p.name for p in bundle.iterdir()} == BUNDLE_FILES  # the old file list
    checked = proof.check_with_kavach(bundle, [Path(key[0]["public"])])
    assert checked["holds"] and checked["signature"]["status"] == "unsigned"
    assert "signature: unsigned" in proof.report(checked, bundle)
    assert proof_signing.main(["verify", str(bundle)]) == 0
    (bundle / SIG).write_bytes(b"x" * 64)  # half a signature is not "unsigned"
    assert verify_bundle(bundle)["status"] == "invalid"


def test_rewriting_a_bundle_drops_an_old_signature(tmp_path, key):
    write(tmp_path, key[1])
    bundle = Path(write(tmp_path)["path"])  # the same incident folder, written again without a signer
    assert not (bundle / SIG).exists() and not (bundle / SIGNER).exists()


def test_keygen_protects_the_private_key(tmp_path, key):
    info, _ = key
    priv = Path(info["private"])
    assert priv.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert Path(info["public"]).name == "proof-signing.pub.pem"
    if os.name != "nt":
        assert priv.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        keygen(priv)  # never overwrites a key
    assert proof_signing.signer_from_env({"KAVACH_PROOF_KEY": str(priv), "KAVACH_PROOF_KEY_ID": "ci-2026"}).key_id == "ci-2026"
    assert proof_signing.signer_from_env({}) is None


def test_command_line_signs_only_bundles_that_hold(tmp_path, key, capsys):
    info, _ = key
    good = Path(write(tmp_path, incident="good")["path"])
    bad = Path(write(tmp_path, incident="bad")["path"])
    (bad / "policies_after.json").write_bytes(b"[]")  # changed after the fix
    rc = proof_signing.main(["sign", str(tmp_path / "proofs"), "--key", info["private"], "--key-id", "lab"])
    out = capsys.readouterr().out
    assert rc == 1 and "NOT signed" in out and f"signed by {info['fingerprint']} (key id lab)" in out
    assert (good / SIG).exists() and not (bad / SIG).exists()
    assert proof_signing.main(["verify", str(good), "--pubkey", info["public"]]) == 0
    assert "a trusted key" in capsys.readouterr().out
    assert proof_signing.main(["fingerprint", info["public"]]) == 0
    assert capsys.readouterr().out.strip() == info["fingerprint"]


# ------------------------------------------------------------------------------------ without Kavach: OpenSSL
def _openssl():
    """An OpenSSL 3 binary (Ed25519 with -rawin needs 3.0+), also Git for Windows' copy."""
    cands = [shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe",
             r"C:\Program Files\Git\mingw64\bin\openssl.exe"]
    for c in cands:
        if c and Path(c).exists():
            try:
                v = subprocess.run([c, "version"], capture_output=True, text=True, timeout=20).stdout
            except OSError:
                continue
            m = re.match(r"OpenSSL (\d+)\.", v)
            if m and int(m.group(1)) >= 3:
                return c
    return None


OPENSSL = _openssl()


@pytest.mark.skipif(OPENSSL is None, reason="needs OpenSSL 3 (Ed25519 with pkeyutl -rawin)")
def test_openssl_verifies_without_kavach(tmp_path, key):
    info, signer = key
    bundle = Path(write(tmp_path, signer)["path"])

    def verify(pub):
        return subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin",
                               "-in", "manifest.json", "-sigfile", "manifest.sig"], cwd=str(bundle),
                              capture_output=True, text=True, timeout=30)

    run = verify(info["public"])
    assert run.returncode == 0 and "Signature Verified Successfully" in run.stdout, run.stdout + run.stderr
    # the fingerprint is what OpenSSL computes from the public key
    der = subprocess.run([OPENSSL, "pkey", "-pubin", "-in", info["public"], "-outform", "DER"], capture_output=True,
                         timeout=30, check=True).stdout
    assert hashlib.sha256(der).hexdigest() == info["fingerprint"]
    # another key, and a changed manifest, both fail
    other = keygen(tmp_path / "other.pem")
    assert verify(other["public"]).returncode != 0
    m = bundle / "manifest.json"
    m.write_bytes(m.read_bytes() + b" ")
    assert verify(info["public"]).returncode != 0
