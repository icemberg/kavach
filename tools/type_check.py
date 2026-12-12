"""Type check the kavach package with mypy, as a ratchet: the number of errors may only go down.

    python tools/type_check.py            fail (exit 1) if mypy finds more errors than MAX_ERRORS
    python tools/type_check.py --list     also print every error

Kavach was typed loosely at first; strict typing arrives module by module. When a change removes errors, lower
MAX_ERRORS to the new count in the same change, so the gain cannot be lost later.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

MAX_ERRORS = 131  # 2026-12-11: 211 at the start; mixins declare their contract, contract stats are typed
ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    run = subprocess.run([sys.executable, "-m", "mypy", "kavach"], capture_output=True, text=True, cwd=ROOT)
    errors = [line for line in run.stdout.splitlines() if re.search(r": error: ", line)]
    if "--list" in sys.argv:
        print("\n".join(errors))
    print(f"mypy: {len(errors)} errors (the limit is {MAX_ERRORS})")
    if len(errors) > MAX_ERRORS:
        print("New type errors: fix them (python tools/type_check.py --list shows all).")
        return 1
    if len(errors) < MAX_ERRORS:
        print(f"Fewer errors than the limit: set MAX_ERRORS = {len(errors)} in tools/type_check.py.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
