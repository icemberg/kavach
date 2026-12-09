"""Read-only search in the source code of the workloads, for faults that only the code shows (found on the public
benchmark, 2026-12-09: a code defect left no error at all; the frontend logged "order placed" while checkout skipped a
parameter). The operator points Kavach at a checkout of each service (`source_roots`: service -> folder); Kavach only
reads it: no build, no run, no write.

  files(service)                      the files, with their size and the functions or methods they define
  search(service, query)              lines that contain any of the words, with the file and line number
  read(service, path, start, lines)   a window of one file
  changes(service)                    what changed since the previous release: a diff against a folder with that
                                      release (`previous_roots`), or against the last commit when the folder is a git
                                      checkout. Most incidents follow a change, and a diff shows the new code only
                                      (found on the public benchmark, 2026-12-09: the investigator read the source,
                                      blamed an old slow function, and missed the new file read in a loop).

Source code is written by the team, but a comment can still carry an instruction: the investigator screens it like any
other text, and every answer is capped.
"""
from __future__ import annotations

import difflib
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

CODE = {".go", ".py", ".js", ".ts", ".java", ".cs", ".rb", ".kt", ".rs", ".cpp", ".c", ".h", ".php", ".scala"}
DEFINES = re.compile(r"^\s*(?:func\s+(?:\([^)]*\)\s*)?(\w+)|def\s+(\w+)|(?:public|private|protected|static|async|\s)*"
                     r"(?:[\w<>\[\],.]+\s+)+(\w+)\s*\([^;]*\)\s*\{|function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\()")


class SourceIndex:
    def __init__(self, roots: Dict[str, str], max_lines: int = 80, previous_roots: Optional[Dict[str, str]] = None,
                 max_diff_lines: int = 120):
        self.roots = {k: Path(v) for k, v in roots.items()}
        self.previous = {k: Path(v) for k, v in (previous_roots or {}).items()}
        self.max_lines, self.max_diff_lines = max_lines, max_diff_lines

    def has_changes(self) -> bool:
        return bool(self.previous) or any((r / ".git").exists() for r in self.roots.values())

    def _root(self, service: str) -> Path:
        if service not in self.roots:
            raise KeyError(f"no source for {service!r}; known: {sorted(self.roots)}")
        return self.roots[service]

    def _files(self, service: str) -> List[Path]:
        root = self._root(service)
        return sorted(p for p in root.rglob("*") if p.is_file() and p.suffix in CODE and "vendor" not in p.parts
                      and "node_modules" not in p.parts)[:200]

    def files(self, service: str) -> Dict[str, Any]:
        root, out = self._root(service), []
        for p in self._files(service):
            text = p.read_text(encoding="utf-8", errors="replace")
            names = []
            for line in text.splitlines():
                m = DEFINES.match(line)
                if m:
                    names.append(next(g for g in m.groups() if g))
            out.append({"path": p.relative_to(root).as_posix(), "lines": text.count("\n") + 1,
                        "defines": list(dict.fromkeys(names))[:25]})
        return {"service": service, "files": out}

    def search(self, service: str, query: str, limit: int = 30) -> Dict[str, Any]:
        words = [w for w in re.findall(r"[A-Za-z_][\w.]{2,}", query or "")][:6]
        if not words:
            return {"service": service, "matches": [], "note": "give one or more words to search for"}
        rx = re.compile("|".join(re.escape(w) for w in words), re.I)
        root, hits = self._root(service), []
        for p in self._files(service):
            for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{p.relative_to(root).as_posix()}:{n}: {line.strip()[:160]}")
                    if len(hits) >= limit:
                        return {"service": service, "matches": hits, "note": f"first {limit} matches"}
        return {"service": service, "matches": hits}

    def read(self, service: str, path: str, start: int = 1, lines: Optional[int] = None) -> Dict[str, Any]:
        root = self._root(service).resolve()
        target = (root / path).resolve()
        if root not in target.parents or not target.is_file():
            raise KeyError(f"no file {path!r} in the source of {service!r}")
        all_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        n = min(int(lines or self.max_lines), self.max_lines)
        start = max(1, int(start or 1))
        window = all_lines[start - 1:start - 1 + n]
        return {"service": service, "path": path, "from": start, "to": start + len(window) - 1, "of": len(all_lines),
                "code": "\n".join(f"{start + i}: {line}" for i, line in enumerate(window))}

    def changes_all(self) -> Dict[str, Any]:
        """One call for every service: which ones changed, and the diff of the changed ones (capped)."""
        per = {s: self.changes(s) for s in sorted(self.roots)}
        changed = {s: d["changed_lines"] for s, d in per.items() if d.get("changed_lines")}
        diff: List[str] = []
        for s in changed:
            diff += [f"## {s}"] + per[s]["diff"]
        out = {"changed_services": changed, "unchanged": [s for s in per if s not in changed],
               "diff": diff[: self.max_diff_lines]}
        if not changed:
            out["note"] = "no service's source differs from the previous release"
        return out

    def changes(self, service: str) -> Dict[str, Any]:
        root = self._root(service)
        if service in self.previous:
            old_root, diff = self.previous[service], []
            new = {p.relative_to(root).as_posix(): p for p in self._files(service)}
            old = {p.relative_to(old_root).as_posix(): p for p in old_root.rglob("*")
                   if p.is_file() and p.suffix in CODE} if old_root.exists() else {}
            for rel in sorted(set(new) | set(old)):
                a = old[rel].read_text(encoding="utf-8", errors="replace").splitlines() if rel in old else []
                b = new[rel].read_text(encoding="utf-8", errors="replace").splitlines() if rel in new else []
                if a != b:
                    diff += list(difflib.unified_diff(a, b, f"previous/{rel}", f"running/{rel}", n=2, lineterm=""))
            base = "the previous release"
        elif (root / ".git").exists():
            r = subprocess.run(["git", "-C", str(root), "diff", "--unified=2", "HEAD~1", "HEAD", "--", "."],
                               capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                return {"service": service, "changes": [], "note": f"git diff failed: {r.stderr.strip()[:160]}"}
            diff, base = r.stdout.splitlines(), "the commit before HEAD"
        else:
            return {"service": service, "changes": [], "note": "no previous release is known for this service"}
        out = {"service": service, "compared_with": base, "changed_lines": sum(
            1 for x in diff if x[:1] in "+-" and not x.startswith(("+++", "---"))), "diff": diff[: self.max_diff_lines]}
        if len(diff) > self.max_diff_lines:
            out["note"] = f"first {self.max_diff_lines} of {len(diff)} diff lines"
        return out
