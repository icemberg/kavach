from __future__ import annotations

import pytest

from kavach.detectors.repository import ArtefactError, ArtefactSpec, ModelRepository


def test_register_then_load_verifies_hash(tmp_path):
    (tmp_path / "m.bin").write_bytes(b"weights-v1")
    repo = ModelRepository(tmp_path)
    repo.register(ArtefactSpec(name="m", files={"model": "m.bin"}, sha256={}, framework="x"))
    assert ModelRepository(tmp_path).path("m") == tmp_path / "m.bin"


def test_tampered_artefact_is_refused(tmp_path):
    (tmp_path / "m.bin").write_bytes(b"weights-v1")
    ModelRepository(tmp_path).register(ArtefactSpec(name="m", files={"model": "m.bin"}, sha256={}, framework="x"))
    (tmp_path / "m.bin").write_bytes(b"weights-EVIL")
    with pytest.raises(ArtefactError, match="sha256 mismatch"):
        ModelRepository(tmp_path).path("m")


def test_unregistered_artefact_is_refused(tmp_path):
    with pytest.raises(ArtefactError, match="not registered"):
        ModelRepository(tmp_path).path("ghost")
