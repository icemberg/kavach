"""Will GitOps undo this fix? A guard for objects that Argo CD or Flux own.

A live change to an object that a GitOps controller manages does not last: Argo CD with self-heal puts the Git state
back about 5 seconds after it sees the drift, and Flux kustomize-controller corrects drift on every reconcile. Kavach
would then see the fix "verified" and the fault come back later, with no trace of why. So:

  * owned and corrected for sure (Argo CD Application with `spec.syncPolicy.automated.selfHeal: true`, or Flux
    kustomize-controller without the per-object opt-out `kustomize.toolkit.fluxcd.io/reconcile: disabled`)
    -> DENY: the fix must go to Git (Kavach's pull-request mode, `gitops_enabled`) or a person changes Git;
  * owned, but whether it is corrected is not known (self-heal off or not readable, helm-controller whose drift
    correction is opt-in) -> allowed with a WARNING, so a person decides and knows that the next sync undoes it.

How ownership is read (checked against the Argo CD docs on 2026-12-09):
  Argo CD   annotation `argocd.argoproj.io/tracking-id` ("<app>:<group>/<kind>:<namespace>/<name>", the default
            tracking method), or label `app.kubernetes.io/instance` (the label method)
  Flux      the object's field managers (`kustomize-controller`, `helm-controller`) or a label or annotation with a
            `kustomize.toolkit.fluxcd.io/` or `helm.toolkit.fluxcd.io/` prefix. The Flux docs do not list the
            labels its controllers set, so this part is not yet checked against a live Flux installation.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Optional, Tuple

from kavach.domain.models import GuardVerdict
from kavach.ports import ClusterPort
from kavach.safety.guards import Guard, GuardContext

ARGO_TRACKING = "argocd.argoproj.io/tracking-id"
ARGO_LABEL = "app.kubernetes.io/instance"
FLUX_PREFIXES = ("kustomize.toolkit.fluxcd.io/", "helm.toolkit.fluxcd.io/")
FLUX_OPT_OUT = "kustomize.toolkit.fluxcd.io/reconcile"


def owner(obj: Optional[Dict[str, Any]]) -> Optional[Tuple[str, str]]:
    """("argocd", app) | ("flux-kustomize", name) | ("flux-helm", name) | None."""
    if not obj:
        return None
    meta = obj.get("metadata") or {}
    ann, lab = meta.get("annotations") or {}, meta.get("labels") or {}
    if ann.get(ARGO_TRACKING):
        return "argocd", str(ann[ARGO_TRACKING]).split(":", 1)[0]
    managers = {str(m.get("manager", "")) for m in meta.get("managedFields") or [] if isinstance(m, dict)}
    flux_keys = [k for k in list(lab) + list(ann) if k.startswith(FLUX_PREFIXES)]
    if "kustomize-controller" in managers or any(k.startswith(FLUX_PREFIXES[0]) and k != FLUX_OPT_OUT for k in flux_keys):
        return "flux-kustomize", str(lab.get("kustomize.toolkit.fluxcd.io/name", "") or "")
    if "helm-controller" in managers or any(k.startswith(FLUX_PREFIXES[1]) for k in flux_keys):
        return "flux-helm", str(lab.get("helm.toolkit.fluxcd.io/name", "") or "")
    if lab.get(ARGO_LABEL) and "argocd-application-controller" in managers:
        return "argocd", str(lab[ARGO_LABEL])
    return None


class GitOpsOwnerGuard(Guard):
    """`argo_app(name) -> Application dict or None` reads an Argo CD Application (None: not readable)."""

    name = "gitops_owner"

    def __init__(self, cluster: ClusterPort, argo_app: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None):
        self.cluster, self.argo_app = cluster, argo_app

    def check(self, ctx: GuardContext) -> GuardVerdict:
        warnings = []
        for c in ctx.changes:
            if c.action != "patch":  # a new object (a NetworkPolicy) is Kavach's own, not in Git
                continue
            obj = self.cluster.get(c.kind, c.name, c.namespace)
            who = owner(obj)
            if who is None:
                continue
            kind, app = who
            ref = f"{c.kind} {c.namespace}/{c.name}"
            if kind == "argocd":
                spec = self.argo_app(app) if (self.argo_app and app) else None
                heal = (((spec or {}).get("spec") or {}).get("syncPolicy") or {}).get("automated") or {}
                if heal.get("selfHeal") is True:
                    return self.deny(f"{ref} is owned by Argo CD application {app!r} with self-heal on: a live change "
                                     "is put back within seconds. Change Git instead (Kavach's pull-request mode, "
                                     "gitops_enabled)")
                state = "self-heal is off" if spec is not None else "its sync policy could not be read"
                warnings.append(f"WARNING: {ref} is owned by Argo CD application {app!r} ({state}): the next sync puts "
                                "the Git state back; change Git too")
            elif kind == "flux-kustomize":
                meta = (obj or {}).get("metadata") or {}
                opted_out = "disabled" in (str((meta.get("annotations") or {}).get(FLUX_OPT_OUT, "")),
                                           str((meta.get("labels") or {}).get(FLUX_OPT_OUT, "")))
                if not opted_out:
                    return self.deny(f"{ref} is applied by Flux (kustomize-controller), which corrects drift on every "
                                     "reconcile: a live change does not last. Change Git instead (gitops_enabled)")
            else:
                warnings.append(f"WARNING: {ref} is installed by Flux helm-controller: if its drift detection is "
                                "enabled, the next reconcile undoes a live change; change the chart values too")
        return self.ok("; ".join(warnings)) if warnings else self.ok()
