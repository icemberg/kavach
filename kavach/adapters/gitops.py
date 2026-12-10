"""GitOps cluster: Kavach proposes a change as a pull request instead of writing it to the cluster.

`GitOpsCluster` wraps a real ClusterPort (`live`):

* every read (get, pods, resolve_ip, list_network_policies, nodes, ...) goes to `live`;
* a server-side dry run (apply/patch with dry_run=True) goes to `live` too, so the guards still check
  the change against the real API server;
* a real change (dry_run=False) is NOT sent to the cluster. It becomes YAML in a git repository,
  committed on a new branch `kavach/<short-id>`, pushed, and a pull request is opened with the
  GitHub REST API. Argo CD or Flux applies it after a person merges the pull request.

Files (all under the configured folder, e.g. clusters/<context>/kavach/):

* `<kind>-<namespace>-<name>.yaml`       an object Kavach creates (for example a NetworkPolicy);
* `<kind>-<namespace>-<name>.patch.yaml` a change to an object that exists (for example replicas);
* `kustomization.yaml`                   regenerated on every change: lists the objects under
  `resources` (after the bases from `kustomize_resources`) and the patch files under `patches`.

Why strategic-merge patch files (and not JSON-patch): every Kavach remedy describes its change as an
RFC 7386 merge patch (a partial object; null deletes a key). A strategic-merge patch has the same
shape and the same "null deletes" rule, so the file is the remedy's patch as it is, and the person who
reviews the pull request reads exactly the change Kavach would have made. A JSON-patch (RFC 6902)
needs the current object to choose between add and replace, and its list indexes break silently when
the base manifest changes. One known difference: a strategic-merge patch merges lists that have a
merge key (containers, env) by name instead of replacing them. For Kavach's remedies the patch
carries whole container entries, so the result is the same except when an entry must disappear.

Safety: no file outside the configured folder, no change while the working copy has uncommitted
changes, no push to the base branch, never a force-push. The commit is built from the fetched base
branch in a private git index, so the checked-out files and branch of the working copy are never
touched. Commit messages are plain; they never carry an attribution trailer.

Undo: `remove_managed`, and a patch or apply that exactly reverses an earlier Kavach change, close the
pull request while it is still open, or open a revert pull request after it was merged.
"""
from __future__ import annotations

import copy
import logging
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import yaml

from kavach.adapters.httpjson import HttpError, request_json
from kavach.adapters.kubernetes import _API_VERSION
from kavach.ports import ClusterPort, PodInfo
from kavach.remedies.base import inverse_merge_patch, kubectl_command

log = logging.getLogger("kavach.gitops")

INCIDENT_ANNOTATION = "kavach.io/incident"
KUSTOMIZATION = "kustomization.yaml"
_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")  # Kubernetes object names (RFC 1123 subdomain)
_KIND = re.compile(r"^[A-Z][A-Za-z0-9]{0,62}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SERVER_FIELDS = ("resourceVersion", "uid", "creationTimestamp", "managedFields", "generation", "selfLink",
                  "deletionTimestamp", "deletionGracePeriodSeconds")
Key = Tuple[str, str, str]  # kind, namespace, name


class GitOpsError(RuntimeError):
    """A change could not be proposed. Nothing was applied to the cluster."""


@dataclass
class GitOpsConfig:
    repo_path: str  # a clone of the GitOps repository, used only by Kavach
    folder: str  # relative to the repository root, e.g. "clusters/prod/kavach"
    github_repo: str  # "owner/name"
    base_branch: str = "main"
    remote: str = "origin"
    github_api: str = "https://api.github.com"  # GitHub Enterprise: "https://<host>/api/v3"
    token_env: str = "GITHUB_TOKEN"
    # Written first under `resources:` of the folder's kustomization.yaml, so patch files find their
    # target (for example "../../../apps/shop"). Empty = the folder holds only Kavach's own objects.
    kustomize_resources: List[str] = field(default_factory=list)
    provider: str = "github"  # "github" or "gitlab" (merge requests)
    gitlab_project: str = ""  # "group/project" (nested groups allowed)
    gitlab_api: str = "https://gitlab.com/api/v4"
    author_name: str = "Kavach"
    author_email: str = "kavach@localhost"
    timeout_s: float = 60.0


# ------------------------------------------------------------------- git
class GitRepo:
    """The few `git` commands Kavach needs (subprocess, never a shell)."""

    def __init__(self, path: str, remote: str = "origin", author: Tuple[str, str] = ("Kavach", "kavach@localhost"),
                 timeout: float = 60.0):
        self.path = str(path)
        self.remote = remote
        self.author = author
        self.timeout = timeout

    def _git(self, args: List[str], data: Optional[bytes] = None, env: Optional[Dict[str, str]] = None) -> str:
        full_env = dict(os.environ)
        full_env.update(env or {})
        full_env["GIT_TERMINAL_PROMPT"] = "0"  # never wait for a password on a terminal
        try:
            p = subprocess.run(["git", "-C", self.path] + list(args), input=data, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=full_env, timeout=self.timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise GitOpsError(f"git {args[0]} failed: {e}") from None
        if p.returncode != 0:
            raise GitOpsError(f"git {args[0]} failed: {p.stderr.decode('utf-8', 'replace').strip()[:400]}")
        return p.stdout.decode("utf-8", "replace")

    def is_dirty(self) -> bool:
        if self._git(["rev-parse", "--is-inside-work-tree"]).strip() != "true":
            raise GitOpsError(f"{self.path} is not a git working copy")
        return bool(self._git(["status", "--porcelain", "--untracked-files=normal"]).strip())

    def fetch(self, branch: str) -> str:
        """Fetch the remote branch; return its commit."""
        self._git(["fetch", "--quiet", "--no-tags", self.remote, f"refs/heads/{branch}"])
        return self._git(["rev-parse", "--verify", "FETCH_HEAD^{commit}"]).strip()

    def read(self, commit: str, path: str) -> Optional[str]:
        if not self._git(["ls-tree", commit, "--", path]).strip():
            return None
        return self._git(["cat-file", "blob", f"{commit}:{path}"])

    def list_names(self, commit: str, folder: str) -> List[str]:
        """File names directly inside `folder` at `commit`."""
        out = self._git(["ls-tree", "--name-only", commit, "--", folder + "/"])
        return [posixpath.basename(p) for p in out.splitlines() if posixpath.dirname(p) == folder]

    def commit(self, parent: str, files: Dict[str, Optional[str]], message: str) -> str:
        """A commit on top of `parent` that writes (or, for None, deletes) `files`. Built in a private
        index: the working copy's files, index and branch are not touched."""
        name, email = self.author
        tmp = tempfile.mkdtemp(prefix="kavach-index-")
        env = {"GIT_INDEX_FILE": os.path.join(tmp, "index"), "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email,
               "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email}
        try:
            self._git(["read-tree", parent], env=env)
            for path, content in sorted(files.items()):
                if content is None:
                    self._git(["update-index", "--force-remove", "--", path], env=env)
                else:
                    blob = self._git(["hash-object", "-w", "--stdin"], data=content.encode("utf-8")).strip()
                    self._git(["update-index", "--add", "--cacheinfo", f"100644,{blob},{path}"], env=env)
            tree = self._git(["write-tree"], env=env).strip()
            if tree == self._git(["rev-parse", f"{parent}^{{tree}}"]).strip():
                raise GitOpsError("the change is already in the base branch: nothing to propose")
            return self._git(["commit-tree", tree, "-p", parent, "-F", "-"], data=message.encode("utf-8"),
                             env=env).strip()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def remote_has(self, branch: str) -> bool:
        return bool(self._git(["ls-remote", "--heads", self.remote, f"refs/heads/{branch}"]).strip())

    def push(self, commit: str, branch: str) -> None:
        """Create `branch` on the remote. Never forced: an existing branch makes git refuse."""
        self._git(["push", "--quiet", self.remote, f"{commit}:refs/heads/{branch}"])


# ----------------------------------------------------------------- GitHub
class GitHubClient:
    """Pull requests over the GitHub REST API (also GitHub Enterprise: set `api`)."""

    def __init__(self, repo: str, api: str = "https://api.github.com", token_env: str = "GITHUB_TOKEN",
                 timeout: float = 30.0):
        if not _REPO.match(repo or ""):
            raise GitOpsError(f"github_repo must be 'owner/name', not {repo!r}")
        self.repo = repo
        self.api = api.rstrip("/")
        self.token_env = token_env
        self.timeout = timeout

    def token(self) -> str:
        token = os.environ.get(self.token_env, "").strip()
        if not token:
            raise GitOpsError(f"{self.token_env} is not set: Kavach cannot open a pull request")
        return token

    def _call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.token()}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        try:
            return request_json(method, f"{self.api}/repos/{self.repo}{path}", body, headers, timeout=self.timeout)
        except HttpError as e:
            raise GitOpsError(f"GitHub {method} {path}: {e}") from None

    def open_pull(self, title: str, head: str, base: str, body: str) -> Dict[str, Any]:
        return self._call("POST", "/pulls", {"title": title, "head": head, "base": base, "body": body})

    def pull(self, number: int) -> Dict[str, Any]:
        return self._call("GET", f"/pulls/{int(number)}")

    def close_pull(self, number: int) -> Dict[str, Any]:
        return self._call("PATCH", f"/pulls/{int(number)}", {"state": "closed"})

    def comment(self, number: int, text: str) -> Dict[str, Any]:
        return self._call("POST", f"/issues/{int(number)}/comments", {"body": text})


class GitLabClient:
    """Merge requests over the GitLab REST API v4 (gitlab.com or a self-managed GitLab: set `api`), with the same four
    calls as GitHubClient. GitLab's answers are mapped to the fields GitOpsCluster reads: iid -> number,
    web_url -> html_url, state "opened" -> "open", and state "merged" -> merged."""

    _PROJECT = re.compile(r"^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$")  # group[/subgroup...]/project

    def __init__(self, project: str, api: str = "https://gitlab.com/api/v4", token_env: str = "GITLAB_TOKEN",
                 timeout: float = 30.0):
        if not self._PROJECT.match(project or ""):
            raise GitOpsError(f"gitlab_project must be 'group/project', not {project!r}")
        from urllib.parse import quote

        self.project, self.api, self.token_env, self.timeout = project, api.rstrip("/"), token_env, timeout
        self._id = quote(project, safe="")

    def token(self) -> str:
        token = os.environ.get(self.token_env, "").strip()
        if not token:
            raise GitOpsError(f"{self.token_env} is not set: Kavach cannot open a merge request")
        return token

    def _call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            return request_json(method, f"{self.api}/projects/{self._id}{path}", body,
                                {"PRIVATE-TOKEN": self.token()}, timeout=self.timeout)
        except HttpError as e:
            raise GitOpsError(f"GitLab {method} {path}: {e}") from None

    @staticmethod
    def _as_pull(mr: Dict[str, Any]) -> Dict[str, Any]:
        state = mr.get("state", "")
        return {"number": mr.get("iid"), "html_url": mr.get("web_url", ""), "merged": state == "merged",
                "merged_at": mr.get("merged_at"), "state": "open" if state == "opened" else state}

    def open_pull(self, title: str, head: str, base: str, body: str) -> Dict[str, Any]:
        return self._as_pull(self._call("POST", "/merge_requests", {"source_branch": head, "target_branch": base,
                                                                     "title": title, "description": body}))

    def pull(self, number: int) -> Dict[str, Any]:
        return self._as_pull(self._call("GET", f"/merge_requests/{int(number)}"))

    def close_pull(self, number: int) -> Dict[str, Any]:
        return self._as_pull(self._call("PUT", f"/merge_requests/{int(number)}", {"state_event": "close"}))

    def comment(self, number: int, text: str) -> Dict[str, Any]:
        return self._call("POST", f"/merge_requests/{int(number)}/notes", {"body": text})


# ---------------------------------------------------------------- cluster
class GitOpsCluster(ClusterPort):
    def __init__(self, live: ClusterPort, config: GitOpsConfig, git: Optional[GitRepo] = None,
                 github: Optional[GitHubClient] = None):
        self.live = live
        self.config = config
        self.folder = _check_folder(config.folder)
        if not _BRANCH.match(config.base_branch) or ".." in config.base_branch or config.base_branch.startswith("kavach/"):
            raise GitOpsError(f"bad base branch {config.base_branch!r}")
        self.git = git or GitRepo(config.repo_path, config.remote, (config.author_name, config.author_email),
                                  config.timeout_s)
        if github is None and config.provider == "gitlab":
            github = GitLabClient(config.gitlab_project, config.gitlab_api,
                                  config.token_env if config.token_env != "GITHUB_TOKEN" else "GITLAB_TOKEN",
                                  config.timeout_s)
        self.github = github or GitHubClient(config.github_repo, config.github_api, config.token_env, config.timeout_s)
        self.proposals: List[Dict[str, Any]] = []  # every pull request opened or closed, oldest first
        self.proposes_changes = True  # the controller: a real change is a proposal until a person merges it
        self._open: Dict[Key, Dict[str, Any]] = {}  # object -> last Kavach change to it that is not undone
        self._incident = ""
        self._lock = threading.Lock()

    def set_incident(self, incident_id: str) -> None:
        """Incident for the next changes (a created object carries its own in the kavach.io/incident annotation)."""
        self._incident = str(incident_id or "")

    @property
    def in_cluster(self) -> bool:
        return bool(getattr(self.live, "in_cluster", False))

    # ------------------------------------------------------- reads: live cluster
    def resolve_ip(self, ip: str) -> Optional[PodInfo]:
        return self.live.resolve_ip(ip)

    def pods(self, namespace: Optional[str] = None) -> List[PodInfo]:
        return self.live.pods(namespace)

    def get(self, kind: str, name: str, namespace: str) -> Optional[Dict[str, Any]]:
        return self.live.get(kind, name, namespace)

    def resolve_service_ip(self, ip: str):
        return self.live.resolve_service_ip(ip)

    def serves_traffic(self, pod: str, namespace: str) -> bool:
        return self.live.serves_traffic(pod, namespace)

    def list_network_policies(self, namespace: Optional[str] = None) -> List[Dict[str, Any]]:
        return self.live.list_network_policies(namespace)

    def nodes(self) -> List[Dict[str, Any]]:
        return self.live.nodes()

    def replica_sets(self, deployment: str, namespace: str) -> List[Dict[str, Any]]:
        return self.live.replica_sets(deployment, namespace)

    def ingresses_for_service(self, service: str, namespace: str) -> List[str]:
        return self.live.ingresses_for_service(service, namespace)

    def services_for_pod(self, pod: str, namespace: str) -> List[str]:
        return self.live.services_for_pod(pod, namespace)

    # ------------------------------------------------------- writes: pull requests
    def apply(self, obj: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            return self.live.apply(obj, dry_run=True)
        kind, meta = obj.get("kind", ""), obj.get("metadata") or {}
        name, ns = meta.get("name", ""), meta.get("namespace", "") or ""
        key = (kind, ns, name)
        path = self._path(kind, ns, name, ".yaml")
        with self._lock:
            rec = self._open.get(key)
            if rec and rec["action"] == "create" and rec["before"] is not None and _clean(obj) == _clean(rec["before"]):
                return self._undo(rec)  # Remedy.undo puts back the object the change replaced
            clean = _clean(obj)
            k, v = self.MANAGED_LABEL
            clean.setdefault("metadata", {}).setdefault("labels", {})[k] = v
            before = self.live.get(kind, name, ns)
            incident = ((clean["metadata"].get("annotations") or {}).get(INCIDENT_ANNOTATION) or self._incident)
            undo = ({"kind": kind, "name": name, "namespace": ns, "action": "remove"} if before is None else
                    {"kind": kind, "name": name, "namespace": ns, "action": "restore", "object": before})
            base = self._start()
            note = ("" if before is None else "\n\nNote: this object already exists in the cluster. If another Argo CD "
                    "application or Flux Kustomization manages it, both will try to own it.")
            rec = self._propose(base, key=key, action="create", path=path, incident=incident,
                                content=_header(incident, "an object Kavach creates") + _dump(clean),
                                verb="add", what=f"create {kind} {_where(ns, name)}", undo_step=undo, note=note)
            rec["before"] = before
            self._open[key] = rec
            return _public(rec)

    def patch(self, kind: str, name: str, namespace: str, patch: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            return self.live.patch(kind, name, namespace, patch, dry_run=True)
        ns = namespace or ""
        key = (kind, ns, name)
        path = self._path(kind, ns, name, ".patch.yaml")
        with self._lock:
            rec = self._open.get(key)
            if rec and rec["action"] == "patch" and rec["inverse"] == patch:
                return self._undo(rec)  # Remedy.undo sends the exact inverse of the earlier patch
            live_obj = self.live.get(kind, name, ns)
            inverse = inverse_merge_patch(live_obj or {}, patch)
            api_version = (live_obj or {}).get("apiVersion") or _API_VERSION.get(kind)
            if not api_version:
                raise GitOpsError(f"unknown apiVersion for kind {kind}")
            incident = self._incident or _incident_in(patch)
            base = self._start()
            previous = self.git.read(base, path)
            body = _compose(_patch_body(previous) if previous else {}, patch)
            content = _header(incident, f"a strategic-merge patch of {kind} {_where(ns, name)}") + \
                _dump(_patch_doc(api_version, kind, name, ns, body))
            rec = self._propose(base, key=key, action="patch", path=path, incident=incident, content=content,
                                verb="patch", what=f"patch {kind} {_where(ns, name)}",
                                undo_step={"kind": kind, "name": name, "namespace": ns, "action": "patch",
                                           "patch": inverse},
                                note="\n\nThe patch:\n\n```yaml\n" + _dump(patch) + "```")
            rec.update(inverse=inverse, api_version=api_version)
            self._open[key] = rec
            return _public(rec)

    def remove_managed(self, kind: str, name: str, namespace: str) -> None:
        ns = namespace or ""
        key = (kind, ns, name)
        path = self._path(kind, ns, name, ".yaml")
        with self._lock:
            rec = self._open.get(key)
            if rec and rec["action"] == "create":
                self._undo(rec)
                return None
            # Not proposed by this process (for example after a restart): remove the file if Kavach wrote it.
            base = self._start()
            current = self.git.read(base, path)
            if current is None:
                log.warning("remove %s %s: no file %s in %s; nothing to remove in git",
                            kind, _where(ns, name), path, self.config.base_branch)
                return None
            labels = ((yaml.safe_load(current) or {}).get("metadata") or {}).get("labels") or {}
            k, v = self.MANAGED_LABEL
            if labels.get(k) != v:
                raise PermissionError(f"refusing to remove {kind} {_where(ns, name)}: not created by Kavach")
            self._propose(base, key=key, action="remove", path=path, incident=self._incident, content=None,
                          verb="remove", what=f"remove {kind} {_where(ns, name)}", undo_step=None,
                          note="\n\nKavach removes an object it created earlier.")
            return None

    # ------------------------------------------------------------- internals
    def _path(self, kind: str, ns: str, name: str, suffix: str) -> str:
        if not _KIND.match(kind or ""):
            raise GitOpsError(f"refusing kind {kind!r}")
        if not _NAME.match(name or "") or (ns and not _NAME.match(ns)):
            raise GitOpsError(f"refusing object name {ns!r}/{name!r}: not a valid Kubernetes name")
        rel = posixpath.normpath(posixpath.join(self.folder, f"{kind.lower()}-{ns or 'cluster'}-{name}{suffix}"))
        if posixpath.dirname(rel) != self.folder:
            raise GitOpsError(f"refusing path {rel!r}: outside {self.folder!r}")
        return rel

    def _start(self) -> str:
        """Checks before any write; returns the fetched base commit."""
        if self.git.is_dirty():
            raise GitOpsError(f"the git working copy {self.config.repo_path} has uncommitted changes: refusing to "
                              "propose a change (commit or clean it first)")
        self.github.token()  # fail before a branch is pushed
        return self.git.fetch(self.config.base_branch)

    def _kustomization(self, base: str, files: Dict[str, Optional[str]]) -> Optional[str]:
        names = set(self.git.list_names(base, self.folder))
        for path, content in files.items():
            (names.add if content is not None else names.discard)(posixpath.basename(path))
        names.discard(KUSTOMIZATION)
        objects = sorted(n for n in names if n.endswith(".yaml") and not n.endswith(".patch.yaml"))
        patches = sorted(n for n in names if n.endswith(".patch.yaml"))
        if not objects and not patches:
            return None
        doc: Dict[str, Any] = {"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization",
                               "resources": list(self.config.kustomize_resources) + objects}
        if patches:
            doc["patches"] = [{"path": n} for n in patches]
        return "# Written by Kavach and rewritten on every Kavach change. Do not edit by hand.\n" + _dump(doc)

    def _new_branch(self, incident: str) -> str:
        tag = re.sub(r"[^a-z0-9]+", "-", (incident or "").lower()).strip("-")[:20]
        for _ in range(5):
            branch = f"kavach/{tag}-{uuid.uuid4().hex[:6]}" if tag else f"kavach/{uuid.uuid4().hex[:10]}"
            if not self.git.remote_has(branch):
                return branch
        raise GitOpsError("could not find a free branch name")

    def _propose(self, base: str, *, key: Key, action: str, path: str, incident: str, content: Optional[str],
                 verb: str, what: str, undo_step: Optional[Dict[str, Any]], note: str = "",
                 revert_of: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        previous = self.git.read(base, path)
        files: Dict[str, Optional[str]] = {path: content}
        files[posixpath.join(self.folder, KUSTOMIZATION)] = self._kustomization(base, files)
        branch = self._new_branch(incident)
        if branch == self.config.base_branch or not branch.startswith("kavach/"):
            raise GitOpsError(f"refusing to push to {branch!r}")
        kind, ns, name = key
        message = f"Kavach: {verb} {kind} {_where(ns, name)}\n" + (f"\nIncident: {incident}\n" if incident else "")
        commit = self.git.commit(base, files, message)
        self.git.push(commit, branch)
        title = f"Kavach: {what}" + (f" (incident {incident})" if incident else "")
        if revert_of is not None:
            title = f"Revert: {revert_of['title']}"
        body = _pr_body(what, path, incident, undo_step, note, revert_of)
        try:
            pr = self.github.open_pull(title, branch, self.config.base_branch, body)
        except GitOpsError as e:
            raise GitOpsError(f"branch {branch} was pushed but the pull request failed ({e}); open it by hand") from None
        rec = {"action": action, "key": key, "path": path, "branch": branch, "commit": commit,
               "number": pr.get("number"), "url": pr.get("html_url", ""), "title": title, "incident": incident,
               "content": content, "previous": previous, "before": None, "inverse": None}
        self.proposals.append(_public(rec))
        log.info("opened pull request %s for %s (%s)", rec["url"] or rec["number"], what, branch)
        return rec

    def _undo(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        number = rec["number"]
        pr = self.github.pull(number)
        if pr.get("merged") or pr.get("merged_at"):
            out = self._revert(rec)
        elif pr.get("state") == "open":
            self.github.comment(number, "Kavach undid this change before it was merged (its check failed or a person "
                                        "asked for the undo). Closing the pull request; nothing reached the cluster.")
            self.github.close_pull(number)
            out = {"action": "closed", "number": number, "url": rec["url"], "branch": rec["branch"],
                   "path": rec["path"], "incident": rec["incident"]}
            self.proposals.append(out)
            log.info("closed pull request %s (undo before merge)", rec["url"] or number)
        else:  # closed without a merge: nothing reached git or the cluster
            out = {"action": "none", "number": number, "url": rec["url"], "branch": rec["branch"],
                   "path": rec["path"], "incident": rec["incident"]}
        self._open.pop(rec["key"], None)
        return out

    def _revert(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        base = self._start()
        current = self.git.read(base, rec["path"])
        if current == rec["content"]:
            content = rec["previous"]  # the file as it was before the change
        elif rec["action"] == "patch" and current is not None:
            # the file changed since (another Kavach patch): undo only what this change did
            kind, ns, name = rec["key"]
            content = _header(rec["incident"], f"a strategic-merge patch of {kind} {_where(ns, name)}") + _dump(
                _patch_doc(rec["api_version"], kind, name, ns, _compose(_patch_body(current), rec["inverse"])))
        else:
            content = rec["previous"]
        kind, ns, name = rec["key"]
        new = self._propose(base, key=rec["key"], action="revert", path=rec["path"], incident=rec["incident"],
                            content=content, verb="revert", what=f"revert {kind} {_where(ns, name)}",
                            undo_step=None, revert_of=rec)
        return _public(new)


# ------------------------------------------------------------------ helpers
def _check_folder(folder: str) -> str:
    raw = (folder or "").replace("\\", "/")
    norm = posixpath.normpath(raw) if raw else ""
    if (not norm or norm in (".", "/") or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw)
            or ".." in norm.split("/") or norm.split("/")[0] == ".git"):
        raise GitOpsError(f"refusing folder {folder!r}: it must be a relative path inside the repository")
    return norm


def _where(ns: str, name: str) -> str:
    return f"{ns}/{name}" if ns else name


def _clean(obj: Dict[str, Any]) -> Dict[str, Any]:
    """The object as a manifest: no status and no fields the API server fills in."""
    out = copy.deepcopy(obj or {})
    out.pop("status", None)
    for k in [k for k in out if k.startswith("_")]:  # adapter-private keys (InMemoryCluster)
        out.pop(k)
    meta = out.get("metadata")
    if isinstance(meta, dict):
        for f in _SERVER_FIELDS:
            meta.pop(f, None)
        ann = meta.get("annotations")
        if isinstance(ann, dict):
            ann.pop("kubectl.kubernetes.io/last-applied-configuration", None)
            if not ann:
                meta.pop("annotations")
    return out


def _compose(first: Dict[str, Any], then: Dict[str, Any]) -> Dict[str, Any]:
    """Two merge patches as one. Unlike applying a patch, a null stays (it still deletes the key)."""
    out = copy.deepcopy(first) if isinstance(first, dict) else {}
    for k, v in then.items():
        out[k] = _compose(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else copy.deepcopy(v)
    return out


def _patch_doc(api_version: str, kind: str, name: str, ns: str, body: Dict[str, Any]) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"name": name}
    if ns:
        meta["namespace"] = ns
    return _compose({"apiVersion": api_version, "kind": kind, "metadata": meta}, body)


def _patch_body(text: str) -> Dict[str, Any]:
    """The patch part of a patch file (without the fields that name the target)."""
    doc = yaml.safe_load(text) or {}
    doc.pop("apiVersion", None)
    doc.pop("kind", None)
    meta = dict(doc.pop("metadata", None) or {})
    meta.pop("name", None)
    meta.pop("namespace", None)
    if meta:
        doc["metadata"] = meta
    return doc


def _incident_in(patch: Dict[str, Any]) -> str:
    """An incident id written into the patch itself (rollout_restart stamps one)."""
    found: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in (INCIDENT_ANNOTATION, "kavach.io/restartedFor") and isinstance(v, str):
                    found.append(v)
                walk(v)

    walk(patch)
    return found[0] if found else ""


def _dump(doc: Any) -> str:
    return yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, allow_unicode=True)


def _header(incident: str, what: str) -> str:
    return (f"# Written by Kavach: {what}.\n"
            f"# Incident: {incident or 'not given'}. To undo, revert the pull request that added this file.\n")


def _pr_body(what: str, path: str, incident: str, undo_step: Optional[Dict[str, Any]], note: str,
             revert_of: Optional[Dict[str, Any]]) -> str:
    lines = []
    if revert_of is not None:
        lines += [f"Reverts #{revert_of['number']} ({revert_of['url'] or revert_of['branch']}).",
                  "Kavach undoes its earlier change: its check failed after the merge, or a person asked for the undo.",
                  ""]
    else:
        lines += ["Kavach proposes this change. Nothing has been applied to the cluster: Argo CD or Flux applies it "
                  "after a person merges this pull request.", ""]
    lines += [f"- **Incident:** `{incident or 'not given'}`", f"- **Change:** {what}", f"- **File:** `{path}`"]
    body = "\n".join(lines) + note
    if revert_of is None:
        undo = ["", "", "### Undo",
                "- Before the merge: close this pull request.",
                "- After the merge: revert this pull request (when Kavach undoes the change itself, it opens the "
                "revert pull request)."]
        if undo_step is not None:
            undo += ["- Same change straight on the cluster (only if GitOps is down):", "",
                     "```", kubectl_command(undo_step), "```"]
        body += "\n".join(undo)
    return body + "\n"


def _public(rec: Dict[str, Any]) -> Dict[str, Any]:
    kind, ns, name = rec["key"]
    return {"action": rec["action"], "url": rec["url"], "number": rec["number"], "branch": rec["branch"],
            "path": rec["path"], "incident": rec["incident"], "kind": kind, "namespace": ns, "name": name}


# ---------------------------------------------------------------- routing by owner
class OwnerRoutingCluster:
    """Pull-request mode only where GitOps owns the object (kavach/safety/gitops_owner.py): a real change to an object
    that Argo CD or Flux manages becomes a pull request (a live change would be put back by the next sync); a change
    to any other object, and every object Kavach creates itself (a quarantine policy), goes to the cluster as before.
    Reads and server dry runs always go to the live cluster. `proposes_changes` tells the controller whether the LAST
    fix became a pull request (then there is nothing on the cluster to verify yet)."""

    def __init__(self, live: ClusterPort, gitops: "GitOpsCluster"):
        self.live, self.gitops = live, gitops
        self.proposes_changes = False
        self._routed: set = set()  # (kind, namespace, name) changed through git

    def __getattr__(self, name):  # every read goes to the live cluster
        return getattr(self.live, name)

    @property
    def proposals(self) -> List[Dict[str, Any]]:
        return self.gitops.proposals

    def set_incident(self, incident_id: str) -> None:
        self.gitops.set_incident(incident_id)
        self.proposes_changes = False  # a new fix starts

    def _owned(self, kind: str, name: str, namespace: str) -> bool:
        from kavach.safety.gitops_owner import owner

        return owner(self.live.get(kind, name, namespace)) is not None

    def apply(self, obj: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        meta = obj.get("metadata") or {}
        key = (obj.get("kind", ""), meta.get("namespace", "") or "", meta.get("name", ""))
        if not dry_run and self._owned(key[0], key[2], key[1]):
            self.proposes_changes = True
            self._routed.add(key)
            return self.gitops.apply(obj)
        return self.live.apply(obj, dry_run=dry_run)

    def patch(self, kind: str, name: str, namespace: str, patch: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        if not dry_run and self._owned(kind, name, namespace):
            self.proposes_changes = True
            self._routed.add((kind, namespace or "", name))
            return self.gitops.patch(kind, name, namespace, patch)
        return self.live.patch(kind, name, namespace, patch, dry_run=dry_run)

    def remove_managed(self, kind: str, name: str, namespace: str) -> None:
        if (kind, namespace or "", name) in self._routed:
            return self.gitops.remove_managed(kind, name, namespace)
        return self.live.remove_managed(kind, name, namespace)
