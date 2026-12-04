"""Load a `.keras` file that was saved on Windows, on Linux (in the container image).

Found 2026-12-03 when Kavach first ran in its container: Keras 2.13 names the weight groups inside
`model.weights.h5` with the operating system's path separator, so a file saved on Windows holds
`_layer_checkpoint_dependencies\\dense/vars`, and Keras on Linux looks for `.../dense/vars`, finds nothing and
fails with "expected 2 variables, but received 0". Two of the seven ML models did not load in the image.

The model files are not changed (their sha256 in models/manifest.json stays valid). At load time, when
the archive has backslash names and this system uses "/", a temporary copy is written where each such
group also has a hard link under its "/" name, and that copy is loaded. Same weights, same predictions.
"""
from __future__ import annotations

import io
import os
import tempfile
import zipfile
from pathlib import Path

WEIGHTS = "model.weights.h5"


def _needs_fix(zf: zipfile.ZipFile) -> bool:
    import h5py

    if os.sep != "/" or WEIGHTS not in zf.namelist():
        return False
    with h5py.File(io.BytesIO(zf.read(WEIGHTS)), "r") as f:
        return any("\\" in k for k in f.keys())


def _link_slash_names(src: bytes) -> bytes:
    import h5py

    buf = io.BytesIO(src)
    with h5py.File(buf, "r+") as f:
        for key in [k for k in f.keys() if "\\" in k]:
            target = key.replace("\\", "/")
            if target not in f:
                f[target] = f[key]  # a hard link: no copy of the data
    return buf.getvalue()


def load_keras(path) -> object:
    """tf.keras load_model that also works for a Windows-saved `.keras` file on Linux."""
    from tensorflow.keras.models import load_model

    path = Path(path)
    if path.suffix != ".keras":
        return load_model(path)
    with zipfile.ZipFile(path) as zf:
        if not _needs_fix(zf):
            return load_model(path)
        members = {n: zf.read(n) for n in zf.namelist()}
    members[WEIGHTS] = _link_slash_names(members[WEIGHTS])
    with tempfile.TemporaryDirectory() as tmp:
        fixed = Path(tmp) / path.name
        with zipfile.ZipFile(fixed, "w", zipfile.ZIP_STORED) as out:
            for name, data in members.items():
                out.writestr(name, data)
        return load_model(fixed)
