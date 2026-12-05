"""Signed proof bundles: WHO wrote a bundle, on top of WHAT it holds (kavach/proof.py).

manifest.json holds the sha256 of every other file in a bundle, so one signature over the EXACT bytes of
manifest.json covers the whole bundle. Signing adds two files next to manifest.json:

  manifest.sig   the Ed25519 signature (RFC 8032) of the bytes of manifest.json: 64 RAW bytes (not base64,
                 no newline), so OpenSSL reads it as it is
  signer.json    {"algorithm": "Ed25519", "key_id": ..., "fingerprint_sha256": ..., "public_key_pem": ...,
                 "signed_file": "manifest.json", "signature_file": "manifest.sig", "signature_encoding": "raw"}

The two files are NOT in manifest.json's list and verify.py does not read them: an unsigned bundle stays
valid, a signed bundle still passes `python -I verify.py`, and an older Kavach ignores them.

The fingerprint is the sha256 of the public key in DER (SubjectPublicKeyInfo) form, so OpenSSL gives the same:

    openssl pkey -pubin -in kavach-proof.pub.pem -outform DER | openssl dgst -sha256

Check a signature WITHOUT Kavach (OpenSSL 3.0 or later), with the public key you trust - not with the copy
in signer.json, which anyone who changes the bundle can also change:

    openssl pkeyutl -verify -pubin -inkey kavach-proof.pub.pem -rawin -in manifest.json -sigfile manifest.sig
    -> "Signature Verified Successfully" (exit code 0)

Keys and commands:

    python -m kavach.proof_signing keygen ~/.kavach/proof-signing.pem   # also writes proof-signing.pub.pem
    python -m kavach.proof_signing sign <bundle or proofs folder> [--key PATH] [--key-id ID]
    python -m kavach.proof_signing verify <bundle or proofs folder> [--pubkey PEM ...]

The private key path comes from --key or KAVACH_PROOF_KEY; an optional label from --key-id or
KAVACH_PROOF_KEY_ID (default: "kavach-" + the first 16 hex digits of the fingerprint). The private key is a
PKCS#8 PEM without a passphrase, created with mode 0600 (on Windows the folder's ACLs apply instead).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SIG = "manifest.sig"
SIGNER = "signer.json"
MANIFEST = "manifest.json"
KEY_ENV = "KAVACH_PROOF_KEY"
KEY_ID_ENV = "KAVACH_PROOF_KEY_ID"
SIG_BYTES = 64

PublicKeyLike = Union[Ed25519PublicKey, str, Path, bytes]


def fingerprint(public_key: Ed25519PublicKey) -> str:
    """sha256 (hex) of the public key in DER SubjectPublicKeyInfo form (what `openssl pkey -outform DER` writes)."""
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def public_pem(public_key: Ed25519PublicKey) -> str:
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def load_public_key(key: PublicKeyLike) -> Ed25519PublicKey:
    """A public key from a key object, PEM bytes or text, or a path to a PEM file."""
    if isinstance(key, Ed25519PublicKey):
        return key
    if isinstance(key, Path) or (isinstance(key, str) and "-----BEGIN" not in key):
        data = Path(key).read_bytes()
    else:
        data = key.encode("ascii") if isinstance(key, str) else key
    pub = serialization.load_pem_public_key(data)
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    return pub


class Signer:
    def __init__(self, private_key: Ed25519PrivateKey, key_id: Optional[str] = None):
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("proof bundles are signed with an Ed25519 key")
        self._key = private_key
        self.public_key = private_key.public_key()
        self.fingerprint = fingerprint(self.public_key)
        self.key_id = (key_id or "").strip() or f"kavach-{self.fingerprint[:16]}"

    @classmethod
    def from_file(cls, path: Union[str, Path], key_id: Optional[str] = None) -> "Signer":
        key = serialization.load_pem_private_key(Path(path).expanduser().read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return cls(key, key_id)

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


def signer_from_env(env: Optional[Mapping[str, str]] = None) -> Optional[Signer]:
    """The signer named by KAVACH_PROOF_KEY (and KAVACH_PROOF_KEY_ID), or None when it is not set."""
    env = os.environ if env is None else env
    path = env.get(KEY_ENV, "").strip()
    return Signer.from_file(path, env.get(KEY_ID_ENV)) if path else None


def _write_private(path: Path, data: bytes) -> None:
    """Create the file with mode 0600 from the start (never readable by others, not even for a moment)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, 0o600)  # in case a umask or an odd filesystem changed it
    except OSError:  # Windows: ACLs, not mode bits
        pass


def keygen(private_path: Union[str, Path], public_path: Union[str, Path, None] = None,
           key_id: Optional[str] = None) -> Dict[str, str]:
    """Make a new Ed25519 key pair. Refuses to overwrite a key that exists."""
    private_path = Path(private_path).expanduser()
    public_path = Path(public_path).expanduser() if public_path else private_path.with_name(private_path.stem + ".pub.pem")
    for p in (private_path, public_path):
        if p.exists():
            raise FileExistsError(f"{p} exists: Kavach does not overwrite a key")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    _write_private(private_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
    public_path.write_bytes(public_pem(key.public_key()).encode("ascii"))
    s = Signer(key, key_id)
    return {"private": str(private_path), "public": str(public_path), "fingerprint": s.fingerprint, "key_id": s.key_id}


def _dump(path: Path, data: Any) -> None:
    # The same form as kavach/proof.py: "\n" only, on every OS, so the bytes are the same everywhere.
    path.write_bytes(json.dumps(data, indent=1, sort_keys=True).encode("utf-8"))


def sign_bundle(bundle: Union[str, Path], signer: Signer) -> Dict[str, str]:
    """Sign the bundle's manifest.json as it is on disk. Writes manifest.sig and signer.json."""
    bundle = Path(bundle)
    signature = signer.sign((bundle / MANIFEST).read_bytes())
    (bundle / SIG).write_bytes(signature)
    _dump(bundle / SIGNER, {"algorithm": "Ed25519", "key_id": signer.key_id, "fingerprint_sha256": signer.fingerprint,
                            "public_key_pem": public_pem(signer.public_key), "signed_file": MANIFEST,
                            "signature_file": SIG, "signature_encoding": "raw"})
    return {"fingerprint": signer.fingerprint, "key_id": signer.key_id}


def remove_signature(bundle: Union[str, Path]) -> None:
    for name in (SIG, SIGNER):
        p = Path(bundle) / name
        if p.exists():
            p.unlink()


def verify_bundle(bundle: Union[str, Path], trusted: Iterable[PublicKeyLike] = ()) -> Dict[str, Any]:
    """{"status": "unsigned" | "valid" | "invalid", "fingerprint", "key_id", "trusted", "reason"}.

    Without `trusted` keys, the signature is checked with the public key in signer.json: that shows that
    manifest.json was not changed after signing, and by which key; compare the fingerprint with your own.
    With `trusted` keys, the signer must be one of them ("trusted": True), else the result is invalid."""
    bundle = Path(bundle)
    out: Dict[str, Any] = {"status": "invalid", "fingerprint": None, "key_id": None, "trusted": None, "reason": ""}
    has_sig, has_signer = (bundle / SIG).exists(), (bundle / SIGNER).exists()
    if not has_sig and not has_signer:
        out.update(status="unsigned", reason="no manifest.sig")
        return out
    if not (has_sig and has_signer):
        out["reason"] = f"{SIGNER if has_sig else SIG} is missing"
        return out
    try:
        meta = json.loads((bundle / SIGNER).read_text(encoding="utf-8"))
        pub = load_public_key(str(meta["public_key_pem"]))
    except (ValueError, KeyError, TypeError) as e:
        out["reason"] = f"signer.json cannot be read: {e}"
        return out
    fp = fingerprint(pub)
    out.update(fingerprint=fp, key_id=meta.get("key_id"))
    if meta.get("algorithm") != "Ed25519" or meta.get("fingerprint_sha256") != fp:
        out["reason"] = "signer.json's fingerprint or algorithm does not fit its key"
        return out
    trusted_keys = [load_public_key(k) for k in trusted]
    if trusted_keys:
        match = [k for k in trusted_keys if fingerprint(k) == fp]
        if not match:
            out.update(trusted=False, reason="signed by a key that is not one of your trusted keys")
            return out
        pub, out["trusted"] = match[0], True
    signature = (bundle / SIG).read_bytes()
    if len(signature) != SIG_BYTES:
        out["reason"] = f"manifest.sig has {len(signature)} bytes, not {SIG_BYTES}"
        return out
    try:
        pub.verify(signature, (bundle / MANIFEST).read_bytes())
    except InvalidSignature:
        out["reason"] = "the signature does not fit manifest.json (changed after signing, or signed by another key)"
        return out
    out["status"] = "valid"
    return out


def signature_line(sig: Dict[str, Any]) -> str:
    """One line for `kavach proof`: signed by <fingerprint>: valid | INVALID (...) | unsigned."""
    if sig["status"] == "unsigned":
        return "signature: unsigned (no manifest.sig; the proof above does not depend on it)"
    who = f"signed by {sig['fingerprint'] or 'an unknown key'}"
    if sig["key_id"]:
        who += f" (key id {sig['key_id']})"
    if sig["status"] == "valid":
        trust = ("a trusted key" if sig["trusted"]
                 else "compare this fingerprint with your key's, or pass --pubkey")
        return f"{who}: valid - {trust}"
    return f"{who}: INVALID - {sig['reason']}"


# ---------------------------------------------------------------------------------------------- command line
def find_bundles(paths: Iterable[Union[str, Path]]) -> List[Path]:
    """Bundle folders (with manifest.json), or every bundle one level below (a proofs/ folder)."""
    out: List[Path] = []
    for b in map(Path, paths):
        if b.name == MANIFEST:
            b = b.parent
        out += [b] if (b / MANIFEST).exists() else [m.parent for m in sorted(b.glob(f"*/{MANIFEST}"))]
    return out


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="kavach proof", description="sign proof bundles and check their signatures")
    sub = p.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen", help="make an Ed25519 key pair for signing proof bundles")
    kg.add_argument("private", help="where to write the private key (PEM, mode 0600)")
    kg.add_argument("--public", default=None, help="where to write the public key (default <private>.pub.pem)")
    sg = sub.add_parser("sign", help="sign bundles that hold (writes manifest.sig and signer.json)")
    sg.add_argument("bundle", nargs="+")
    sg.add_argument("--key", default=None, help=f"private key PEM (default ${KEY_ENV})")
    sg.add_argument("--key-id", default=None, help=f"a label for the key (default ${KEY_ID_ENV} or from the fingerprint)")
    vf = sub.add_parser("verify", help="check bundle signatures only")
    vf.add_argument("bundle", nargs="+")
    vf.add_argument("--pubkey", action="append", default=[], help="a trusted public key PEM (repeat for more)")
    fp = sub.add_parser("fingerprint", help="print the fingerprint of a public key PEM")
    fp.add_argument("pem")
    a = p.parse_args(argv)

    if a.cmd == "keygen":
        try:
            r = keygen(a.private, a.public)
        except FileExistsError as e:
            print(e)
            return 2
        print(f"private key: {r['private']}\npublic key:  {r['public']}\nfingerprint: {r['fingerprint']}")
        return 0
    if a.cmd == "fingerprint":
        print(fingerprint(load_public_key(Path(a.pem))))
        return 0
    bundles = find_bundles(a.bundle)
    if not bundles:
        print("no proof bundle found (a bundle is a folder with manifest.json)")
        return 2
    if a.cmd == "sign":
        from kavach.proof import check_with_kavach  # here, not at the top: kavach.proof imports this module

        key = a.key or os.environ.get(KEY_ENV, "")
        if not key:
            print(f"no private key: pass --key or set {KEY_ENV}")
            return 2
        signer = Signer.from_file(key, a.key_id or os.environ.get(KEY_ID_ENV))
        bad = 0
        for b in bundles:
            out = check_with_kavach(b)
            if not out["holds"]:  # a signature says "Kavach stands behind this": never for a broken proof
                print(f"{b}: NOT signed, the proof does not hold: {'; '.join(out['problems'])}")
                bad += 1
                continue
            r = sign_bundle(b, signer)
            print(f"{b}: signed by {r['fingerprint']} (key id {r['key_id']})")
        return 1 if bad else 0
    bad = 0
    for b in bundles:
        sig = verify_bundle(b, [Path(k) for k in a.pubkey])
        print(f"{b}: {signature_line(sig)}")
        bad += sig["status"] == "invalid"
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
