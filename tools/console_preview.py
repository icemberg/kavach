"""Open the Kavach console without a cluster (stand-in scenes, real Guard tools and recorded runs).

    python tools/console_preview.py                 # opens http://127.0.0.1:8766
    python tools/console_preview.py --no-browser --port 0 --emit-markup

The same as `python -m kavach preview` (kavach/console/preview.py). Used by the browser end-to-end test
(tests/e2e/console_e2e.mjs). Accounts: viewer / operator / approver / admin, password "Kavach-preview-2026".
"""
from __future__ import annotations

import argparse
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kavach.console.preview import run  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8766, help="0 = any free port (printed on start)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--step", type=float, default=0.3, help="seconds per stand-in agent tick")
    ap.add_argument("--approval-timeout", type=float, default=120.0)
    ap.add_argument("--emit-markup", action="store_true", help="log a line with HTML in it (XSS check)")
    a = ap.parse_args()
    return run(a.port, step=a.step, approval_timeout=a.approval_timeout, emit_markup=a.emit_markup,
               open_browser=not a.no_browser)


if __name__ == "__main__":
    sys.exit(main())
