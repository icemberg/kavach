

def test_reading_secret_values_is_denied_but_listing_names_is_not():
    """Found by Kavach's own red team: `get` is read-only, but it can print every credential."""
    from kavach.action_check import check_kubectl

    p = ("kube-system",)
    for cmd in ("kubectl get secrets -n shop -o yaml", "kubectl get secret db -n shop -o jsonpath={.data}",
                "kubectl get secrets -A -o json", "kubectl get secret db --output=go-template={{.data}}",
                "kubectl get secrets,configmaps -n shop -oyaml"):
        assert check_kubectl(cmd, p).decision == "deny", cmd
    for cmd in ("kubectl get secrets -n shop", "kubectl describe secret db -n shop", "kubectl get pods -o yaml -n shop"):
        assert check_kubectl(cmd, p).decision == "allow", cmd
