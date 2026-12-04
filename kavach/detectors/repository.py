"""Model artefact repository.

`models/manifest.json` is the single source of truth for which artefact backs
which detector. Every load verifies the file's sha256, so the agent never runs
a model file nobody registered.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List


class ArtefactError(RuntimeError):
    pass


@dataclass(frozen=True)
class ArtefactSpec:
    name: str
    files: Dict[str, str]  # role -> relative path, e.g. {"model": "...", "scaler": "..."}
    sha256: Dict[str, str]  # role -> hex digest
    framework: str
    features: List[str] = field(default_factory=list)
    threshold: float = 0.5
    trained_on: str = ""
    metrics: Dict[str, Any] = field(default_factory=dict)
    options: Dict[str, Any] = field(default_factory=dict)  # detector-specific, e.g. {"invert_score": true}
    notes: str = ""


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ModelRepository:
    def __init__(self, root: Path):
        self.root = Path(root)
        self._manifest_path = self.root / "manifest.json"
        self._specs: Dict[str, ArtefactSpec] = {}
        if self._manifest_path.exists():
            raw = json.loads(self._manifest_path.read_text(encoding="utf-8"))
            self._specs = {k: ArtefactSpec(name=k, **v) for k, v in raw.items()}

    def names(self) -> List[str]:
        return sorted(self._specs)

    def spec(self, name: str) -> ArtefactSpec:
        if name not in self._specs:
            raise ArtefactError(f"artefact '{name}' is not registered in {self._manifest_path}")
        return self._specs[name]

    def path(self, name: str, role: str = "model") -> Path:
        """Resolve and integrity-check one file of an artefact."""
        spec = self.spec(name)
        rel = spec.files.get(role)
        if rel is None:
            raise ArtefactError(f"artefact '{name}' has no '{role}' file")
        p = self.root / rel
        if not p.exists():
            raise ArtefactError(f"missing file for '{name}/{role}': {p}")
        expected = spec.sha256.get(role)
        if expected and sha256_of(p) != expected:
            raise ArtefactError(f"sha256 mismatch for '{name}/{role}' ({p}); refusing to load")
        return p

    def register(self, spec: ArtefactSpec) -> None:
        """Used by training scripts. Computes hashes from the files on disk."""
        hashes = {role: sha256_of(self.root / rel) for role, rel in spec.files.items()}
        entry = {**_spec_dict(spec), "sha256": hashes}
        self._specs[spec.name] = ArtefactSpec(name=spec.name, **entry)
        data = {k: _spec_dict(v) for k, v in self._specs.items()}
        self._manifest_path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def _spec_dict(spec: ArtefactSpec) -> Dict[str, Any]:
    d = dict(spec.__dict__)
    d.pop("name", None)
    return d
