"""A .keras file saved on Windows must load on Linux (the container image), with the same predictions."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

import h5py

from kavach.detectors import keras_compat

ROOT = Path(__file__).resolve().parents[1]


def test_backslash_groups_get_slash_links_and_the_data_is_shared():
    z = zipfile.ZipFile(ROOT / "models" / "network" / "flow_ann.keras")
    fixed = keras_compat._link_slash_names(z.read(keras_compat.WEIGHTS))
    with h5py.File(io.BytesIO(fixed), "r") as f:
        back = [k for k in f.keys() if "\\" in k]
        assert back, "this model was saved on Windows"
        for k in back:
            slash = k.replace("\\", "/")
            assert slash in f
            a, b = f[k], f[slash]
            assert a.id == b.id  # the same object: a link, not a copy


def test_the_model_files_themselves_are_not_changed():
    import hashlib
    import json

    manifest = json.loads((ROOT / "models" / "manifest.json").read_text())
    text = json.dumps(manifest)
    for rel in ("network/flow_ann.keras", "workload/pod_failure_lstm.keras"):
        digest = hashlib.sha256((ROOT / "models" / rel).read_bytes()).hexdigest()
        assert digest in text, rel
