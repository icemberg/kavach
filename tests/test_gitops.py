"""GitOpsCluster against a local bare git remote and a fake GitHub API (no real accounts)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from _fake_http import FakeHttp
from kavach.adapters.gitops import GitOpsCluster, GitOpsConfig, GitOpsError
from kavach.adapters.memory import InMemoryCluster
from kavach.domain.models import RemedyPlan, Subject, SubjectKind
from kavach.remedies.catalog import RemedyCatalog

FOLDER = "clusters/kind-kavach/kavach"
INCIDENT = "inc0042abcd"
CATALOG = RemedyCatalog.default()


def git(*args: str, cwd=None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout.decode("utf-8")


def remote_git(remote: Path, *args: str) -> str:
    return git("--git-dir", str(remote), *args)


class FakeGitHub:
    """Just enough of the pulls API: open, read, close, comment."""

    def __init__(self):
        self.pulls = {}
        self.http = FakeHttp(self.route)
        self.api = self.http.url + "/api/v3"  # GitHub Enterprise style base URL

    def route(self, method, path, query, body, headers):
        if headers.get("authorization") != "Bearer test-token":
            return 401, {"message": "Bad credentials"}
        if method == "POST" and path == "/api/v3/repos/acme/infra/pulls":
            n = len(self.pulls) + 1
            self.pulls[n] = {**body, "number": n, "state": "open", "merged": False,
                             "html_url": f"https://github.example/acme/infra/pull/{n}"}
            return 201, self.pulls[n]
        m = re.match(r"^/api/v3/repos/acme/infra/(pulls|issues)/(\d+)(/comments)?$", path)
        if m and int(m.group(2)) in self.pulls:
            pr = self.pulls[int(m.group(2))]
            if m.group(3) and method == "POST":
                pr.setdefault("comments", []).append(body["body"])
                return 201, {}
            if method == "GET":
                return 200, pr
            if method == "PATCH":
                pr.update(body)
                return 200, pr
        return 404, {"message": "Not Found"}

    def opened(self):
        return [r for r in self.http.requests if r["method"] == "POST" and r["path"].endswith("/pulls")]

    def merge(self, remote: Path, number: int) -> None:
        """What a person does on GitHub: merge (here a fast-forward of main to the PR branch)."""
        pr = self.pulls[number]
        remote_git(remote, "update-ref", "refs/heads/main", f"refs/heads/{pr['head']}")
        pr.update(state="closed", merged=True)


@pytest.fixture
def remote_and_work(tmp_path):
    remote = tmp_path / "remote.git"
    git("init", "--quiet", "--bare", "--initial-branch=main", str(remote))
    seed = tmp_path / "seed"
    git("clone", "--quiet", str(remote), str(seed))
    app = seed / "apps" / "shop"
    app.mkdir(parents=True)
    (app / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: cart\n  namespace: shop\n"
        "spec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: cart\n  template:\n"
        "    metadata:\n      labels:\n        app: cart\n    spec:\n      containers:\n"
        "      - name: cart\n        image: cart:2\n", encoding="utf-8")
    (app / "kustomization.yaml").write_text("resources:\n- deployment.yaml\n", encoding="utf-8")
    (seed / "README.md").write_text("infra\n", encoding="utf-8")
    git("add", ".", cwd=seed)
    git("-c", "user.name=Seed", "-c", "user.email=seed@example.com", "commit", "--quiet", "-m", "seed", cwd=seed)
    git("push", "--quiet", "origin", "HEAD:refs/heads/main", cwd=seed)
    work = tmp_path / "work"
    git("clone", "--quiet", str(remote), str(work))
    return remote, work


@pytest.fixture
def github(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    gh = FakeGitHub()
    yield gh
    gh.http.close()


@pytest.fixture
def live(cluster) -> InMemoryCluster:  # the shop from conftest.py
    return cluster


def make(live, work, github, **kw) -> GitOpsCluster:
    cfg = GitOpsConfig(repo_path=str(work), folder=FOLDER, github_repo="acme/infra", github_api=github.api,
                       kustomize_resources=["../../../apps/shop"], **kw)
    return GitOpsCluster(live, cfg)


def block_plan() -> RemedyPlan:
    return RemedyPlan("block_source_ip", Subject(SubjectKind.IP, "203.0.113.9"),
                      {"source_ip": "203.0.113.9", "namespace": "shop", "target_labels": {"app": "frontend"},
                       "incident_id": INCIDENT}, "port scan from outside")


def scale_plan() -> RemedyPlan:
    return RemedyPlan("scale_deployment", Subject(SubjectKind.WORKLOAD, "cart", "shop"),
                      {"deployment": "cart", "namespace": "shop", "incident_id": INCIDENT}, "cpu saturation")


def branches(remote: Path):
    return sorted(remote_git(remote, "for-each-ref", "--format=%(refname:short)", "refs/heads").split())


def test_change_lands_on_a_new_branch_and_opens_a_pull_request(remote_and_work, github, live):
    remote, work = remote_and_work
    main_before = remote_git(remote, "rev-parse", "main").strip()
    gitops = make(live, work, github)

    record = CATALOG.get("block_source_ip").execute(gitops, block_plan(), dry_run=False)

    # nothing reached the cluster: no real write, the policy does not exist
    assert not [c for c in live.calls if not c[2]]
    assert live.get("NetworkPolicy", "kavach-block-203-0-113-9", "shop") is None
    # main is untouched; one new kavach/ branch holds the YAML
    assert remote_git(remote, "rev-parse", "main").strip() == main_before
    new = [b for b in branches(remote) if b != "main"]
    assert len(new) == 1 and new[0].startswith(f"kavach/{INCIDENT}-")
    path = f"{FOLDER}/networkpolicy-shop-kavach-block-203-0-113-9.yaml"
    obj = yaml.safe_load(remote_git(remote, "show", f"{new[0]}:{path}"))
    assert obj["kind"] == "NetworkPolicy" and obj["metadata"]["namespace"] == "shop"
    assert obj["metadata"]["labels"]["app.kubernetes.io/managed-by"] == "kavach"
    assert obj["spec"] == record.changes[0].spec["spec"]
    kust = yaml.safe_load(remote_git(remote, "show", f"{new[0]}:{FOLDER}/kustomization.yaml"))
    assert kust["resources"] == ["../../../apps/shop", "networkpolicy-shop-kavach-block-203-0-113-9.yaml"]
    # one plain commit on top of main, by Kavach, no attribution trailer
    assert remote_git(remote, "rev-parse", f"{new[0]}~1").strip() == main_before
    message = remote_git(remote, "log", "-1", "--format=%B", new[0])
    assert "Co-Authored-By" not in message and "Claude" not in message and INCIDENT in message
    assert remote_git(remote, "log", "-1", "--format=%an", new[0]).strip() == "Kavach"
    # the pull request: right head and base, incident and undo in the body, token sent
    (req,) = github.opened()
    assert req["body"]["head"] == new[0] and req["body"]["base"] == "main"
    assert req["headers"]["authorization"] == "Bearer test-token"
    body = req["body"]["body"]
    assert INCIDENT in body and "### Undo" in body
    assert "kubectl -n shop delete networkpolicy kavach-block-203-0-113-9" in body
    assert gitops.proposals[0]["url"] == "https://github.example/acme/infra/pull/1"
    assert gitops.proposals[0]["branch"] == new[0]
    # the working copy itself is untouched (still on main, clean)
    assert git("status", "--porcelain", cwd=work) == ""
    assert git("rev-parse", "--abbrev-ref", "HEAD", cwd=work).strip() == "main"


def test_dry_runs_go_to_the_live_cluster(remote_and_work, github, live):
    remote, work = remote_and_work
    gitops = make(live, work, github)
    CATALOG.get("block_source_ip").execute(gitops, block_plan(), dry_run=True)
    CATALOG.get("scale_deployment").execute(gitops, scale_plan(), dry_run=True)
    assert ("apply", ("NetworkPolicy", "shop", "kavach-block-203-0-113-9"), True) in live.calls
    assert ("patch", ("Deployment", "shop", "cart"), True) in live.calls
    assert branches(remote) == ["main"] and github.opened() == []


def test_patch_becomes_a_strategic_merge_patch_file(remote_and_work, github, live):
    remote, work = remote_and_work
    gitops = make(live, work, github)
    gitops.set_incident(INCIDENT)  # the controller names the incident (a patch does not carry it)
    CATALOG.get("scale_deployment").execute(gitops, scale_plan(), dry_run=False)

    (branch,) = [b for b in branches(remote) if b != "main"]
    doc = yaml.safe_load(remote_git(remote, "show", f"{branch}:{FOLDER}/deployment-shop-cart.patch.yaml"))
    assert doc == {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "cart", "namespace": "shop"},
                   "spec": {"replicas": 3}}
    kust = yaml.safe_load(remote_git(remote, "show", f"{branch}:{FOLDER}/kustomization.yaml"))
    assert kust["patches"] == [{"path": "deployment-shop-cart.patch.yaml"}]
    body = github.opened()[0]["body"]["body"]
    assert INCIDENT in github.opened()[0]["body"]["title"]
    assert "kubectl -n shop patch deployment cart --type merge -p '{\"spec\":{\"replicas\":2}}'" in body
    assert live.get("Deployment", "cart", "shop")["spec"]["replicas"] == 2  # unchanged until a merge


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl not installed")
def test_the_branch_builds_with_kustomize(remote_and_work, github, live, tmp_path):
    remote, work = remote_and_work
    gitops = make(live, work, github)
    CATALOG.get("block_source_ip").execute(gitops, block_plan(), dry_run=False)
    github.merge(remote, 1)
    CATALOG.get("scale_deployment").execute(gitops, scale_plan(), dry_run=False)
    branch = github.pulls[2]["head"]
    out = tmp_path / "checkout"
    git("clone", "--quiet", "--branch", branch, str(remote), str(out))
    built = list(yaml.safe_load_all(subprocess.run(
        ["kubectl", "kustomize", str(out / FOLDER)], check=True, stdout=subprocess.PIPE).stdout))
    by_kind = {d["kind"]: d for d in built}
    assert by_kind["Deployment"]["spec"]["replicas"] == 3  # the patch applied to the app's base manifest
    assert by_kind["Deployment"]["spec"]["template"]["spec"]["containers"][0]["image"] == "cart:2"
    assert by_kind["NetworkPolicy"]["metadata"]["name"] == "kavach-block-203-0-113-9"


def test_undo_after_the_merge_opens_a_revert_pull_request(remote_and_work, github, live):
    remote, work = remote_and_work
    gitops = make(live, work, github)
    remedy = CATALOG.get("block_source_ip")
    record = remedy.execute(gitops, block_plan(), dry_run=False)
    github.merge(remote, 1)
    path = f"{FOLDER}/networkpolicy-shop-kavach-block-203-0-113-9.yaml"
    assert path in remote_git(remote, "ls-tree", "-r", "--name-only", "main")

    remedy.undo(gitops, record)  # -> remove_managed

    assert len(github.pulls) == 2
    revert = github.pulls[2]
    assert revert["base"] == "main" and revert["head"].startswith("kavach/") and "Reverts #1" in revert["body"]
    files = remote_git(remote, "ls-tree", "-r", "--name-only", revert["head"]).split()
    assert path not in files and f"{FOLDER}/kustomization.yaml" not in files
    assert "apps/shop/deployment.yaml" in files
    assert gitops.proposals[-1]["action"] == "revert"
    assert not [c for c in live.calls if not c[2]]


def test_undo_before_the_merge_closes_the_pull_request(remote_and_work, github, live):
    remote, work = remote_and_work
    gitops = make(live, work, github)
    remedy = CATALOG.get("scale_deployment")
    record = remedy.execute(gitops, scale_plan(), dry_run=False)
    assert github.pulls[1]["state"] == "open"

    remedy.undo(gitops, record)  # sends the inverse patch: recognised as the undo of PR #1

    assert github.pulls[1]["state"] == "closed" and "undid" in github.pulls[1]["comments"][0]
    assert len(github.pulls) == 1  # no second pull request
    assert gitops.proposals[-1]["action"] == "closed"


def test_undo_of_a_merged_patch_opens_a_revert_pull_request(remote_and_work, github, live):
    remote, work = remote_and_work
    gitops = make(live, work, github)
    remedy = CATALOG.get("scale_deployment")
    record = remedy.execute(gitops, scale_plan(), dry_run=False)
    github.merge(remote, 1)
    remedy.undo(gitops, record)
    revert = github.pulls[2]
    assert "Reverts #1" in revert["body"]
    files = remote_git(remote, "ls-tree", "-r", "--name-only", revert["head"]).split()
    assert f"{FOLDER}/deployment-shop-cart.patch.yaml" not in files
    assert not [c for c in live.calls if not c[2]]


def test_remove_after_a_restart_finds_the_file_in_git(remote_and_work, github, live):
    remote, work = remote_and_work
    first = make(live, work, github)
    first.apply(CATALOG.get("block_source_ip").changes(first, block_plan())[0].spec)
    github.merge(remote, 1)
    second = make(live, work, github)  # a new process: no memory of PR #1
    second.remove_managed("NetworkPolicy", "kavach-block-203-0-113-9", "shop")
    files = remote_git(remote, "ls-tree", "-r", "--name-only", github.pulls[2]["head"]).split()
    assert f"{FOLDER}/networkpolicy-shop-kavach-block-203-0-113-9.yaml" not in files


def test_a_dirty_working_copy_is_refused(remote_and_work, github, live):
    remote, work = remote_and_work
    (work / "notes.txt").write_text("someone is editing by hand\n", encoding="utf-8")
    gitops = make(live, work, github)
    with pytest.raises(GitOpsError, match="uncommitted"):
        CATALOG.get("block_source_ip").execute(gitops, block_plan(), dry_run=False)
    assert branches(remote) == ["main"] and github.opened() == []


def test_paths_outside_the_folder_are_refused(remote_and_work, github, live):
    remote, work = remote_and_work
    gitops = make(live, work, github)
    for name, namespace in [("../../../etc/passwd", "shop"), ("x", "../.."), ("a/b", "shop"), ("..", "shop"),
                            ("ok", "Shop\\..")]:
        obj = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": namespace}}
        with pytest.raises(GitOpsError, match="refusing"):
            gitops.apply(obj)
        with pytest.raises(GitOpsError, match="refusing"):
            gitops.patch("Deployment", name, namespace, {"spec": {"replicas": 3}})
        with pytest.raises(GitOpsError, match="refusing"):
            gitops.remove_managed("NetworkPolicy", name, namespace)
    assert branches(remote) == ["main"] and github.opened() == []


@pytest.mark.parametrize("folder", ["../outside", "clusters/../../x", "/etc", "C:/x", ".", "", ".git/hooks"])
def test_a_folder_outside_the_repository_is_refused(tmp_path, live, folder):
    with pytest.raises(GitOpsError, match="refusing folder"):
        GitOpsCluster(live, GitOpsConfig(repo_path=str(tmp_path), folder=folder, github_repo="acme/infra"))


def test_no_token_means_nothing_is_pushed(remote_and_work, github, live, monkeypatch):
    remote, work = remote_and_work
    monkeypatch.delenv("GITHUB_TOKEN")
    gitops = make(live, work, github)
    with pytest.raises(GitOpsError, match="GITHUB_TOKEN"):
        CATALOG.get("block_source_ip").execute(gitops, block_plan(), dry_run=False)
    assert branches(remote) == ["main"]


def test_reads_come_from_the_live_cluster(remote_and_work, github, live):
    _, work = remote_and_work
    gitops = make(live, work, github)
    assert gitops.resolve_ip("10.0.0.20").name == "cart-1"
    assert {p.name for p in gitops.pods("shop")} == {p.name for p in live.pods("shop")}
    assert gitops.get("Deployment", "cart", "shop") == live.get("Deployment", "cart", "shop")
    assert gitops.services_for_pod("cart-1", "shop") == ["cart"]
    assert gitops.list_network_policies() == []


# ---------------------------------------------------------------- pull requests only where GitOps owns the object
def test_a_fix_to_an_object_argo_cd_owns_becomes_a_pull_request_and_other_fixes_go_live(remote_and_work, github, live):
    from kavach.adapters.gitops import OwnerRoutingCluster

    remote, work = remote_and_work
    dep = live.objects[("Deployment", "shop", "cart")]  # the stored object (get() returns a copy)
    dep.setdefault("metadata", {}).setdefault("annotations", {})["argocd.argoproj.io/tracking-id"] = \
        "shop:apps/Deployment:shop/cart"
    routing = OwnerRoutingCluster(live, make(live, work, github))
    routing.set_incident(INCIDENT)

    CATALOG.get("scale_deployment").execute(routing, scale_plan(), dry_run=False)
    assert routing.proposes_changes is True and len(github.opened()) == 1        # a pull request, not a live write
    assert not [c for c in live.calls if not c[2] and c[0] == "patch"]

    routing.set_incident("inc-2")
    CATALOG.get("block_source_ip").execute(routing, block_plan(), dry_run=False)  # Kavach's own new policy
    assert routing.proposes_changes is False and len(github.opened()) == 1       # went to the cluster
    assert live.get("NetworkPolicy", "kavach-block-203-0-113-9", "shop") is not None


def test_owned_routing_is_on_only_with_a_repository_and_the_guard_steps_aside():
    from kavach.bootstrap import Settings, _gitops_routing

    assert not _gitops_routing(Settings())                                          # no repository: guard denies
    assert _gitops_routing(Settings(gitops_repo_path="/r", gitops_github_repo="acme/infra"))
    assert not _gitops_routing(Settings(gitops_repo_path="/r", gitops_github_repo="acme/infra", gitops_route_owned=False))
    assert not _gitops_routing(Settings(gitops_enabled=True, gitops_repo_path="/r", gitops_github_repo="acme/infra"))


class FakeGitLab:
    """Just enough of the GitLab merge-request API: open, read, close (PUT state_event), notes."""

    def __init__(self):
        self.mrs = {}
        self.http = FakeHttp(self.route)
        self.api = self.http.url + "/api/v4"

    def route(self, method, path, query, body, headers):
        if headers.get("private-token") != "gl-token":
            return 401, {"message": "401 Unauthorized"}
        base = "/api/v4/projects/acme%2Fplatform%2Finfra/merge_requests"
        if method == "POST" and path == base:
            n = len(self.mrs) + 1
            self.mrs[n] = {**body, "iid": n, "state": "opened", "web_url": f"https://gitlab.example/acme/platform/infra/-/merge_requests/{n}"}
            return 201, self.mrs[n]
        m = re.match(rf"^{re.escape(base)}/(\d+)(/notes)?$", path)
        if m and int(m.group(1)) in self.mrs:
            mr = self.mrs[int(m.group(1))]
            if m.group(2) and method == "POST":
                mr.setdefault("notes", []).append(body["body"])
                return 201, {}
            if method == "GET":
                return 200, mr
            if method == "PUT" and body.get("state_event") == "close":
                mr["state"] = "closed"
                return 200, mr
        return 404, {"message": "404 Not Found"}


def test_gitlab_merge_request_is_opened_and_closed_on_undo(remote_and_work, live, monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", "gl-token")
    remote, work = remote_and_work
    gl = FakeGitLab()
    try:
        cfg = GitOpsConfig(repo_path=str(work), folder=FOLDER, github_repo="", provider="gitlab",
                           gitlab_project="acme/platform/infra", gitlab_api=gl.api,
                           kustomize_resources=["../../../apps/shop"])
        gitops = GitOpsCluster(live, cfg)
        record = CATALOG.get("block_source_ip").execute(gitops, block_plan(), dry_run=False)
        (mr,) = gl.mrs.values()
        assert mr["source_branch"].startswith(f"kavach/{INCIDENT}-") and mr["target_branch"] == "main"
        assert INCIDENT in mr["description"] and gitops.proposals[0]["url"].endswith("/merge_requests/1")
        CATALOG.get("block_source_ip").undo(gitops, record)       # undone before the merge: the MR is closed
        assert mr["state"] == "closed" and mr["notes"]
    finally:
        gl.http.close()


def test_a_bad_gitlab_project_path_is_refused():
    from kavach.adapters.gitops import GitLabClient

    with pytest.raises(GitOpsError):
        GitLabClient("no-slash")
