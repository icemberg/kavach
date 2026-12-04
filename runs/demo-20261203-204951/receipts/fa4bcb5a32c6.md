# Fix receipt: incident fa4bcb5a32c6

**Outcome: FIXED AND VERIFIED**

## 1. What Kavach saw
- Time: 2026-12-03 20:53:54
- Subject: `pod:shop/leaky-fb566b595-s8csj`
- Models that raised an alarm: k8s_events
- Agreement among models of the same kind: 1.00

## 2. Diagnosis
- Category: service_disruption
- Confidence: 1.0
- Reason: Event:BackOff: a container keeps restarting or an image keeps failing to pull
- Runbook (chosen by SIE rerank): `runbooks/ddos.md`
- Similar past incidents (SIE encode):
  - f727d9c6af2e (similarity 1.0): set_resource_limits -> fixed and verified

## 3. Plan and safety checks
Plan: `set_resource_limits`
- PASS investigator: WARNING: proposed by the LLM investigator, not by a fixed rule: check its evidence before you approve
- PASS protected_namespace: ok
- PASS action_budget: ok
- PASS blast_radius: no network policy change
- PASS content_guard: WARNING: injection signs (score 2: addresses_ai): read the quoted text before you approve; passed local and SIE content checks
- PASS api_dry_run: the API server accepted 1 change(s) in a dry run

## 4. Approval
- `set_resource_limits`: approved by e2e-approver (approver) (Kavach console)
- Autonomy rule: a safety check raised a warning, so a person decides (medium risk: strict mode, a person approves every change)
- Note from the approver: expected for this scene

## 5. What changed
- patch Deployment `shop/leaky`

To undo by hand (newest change first):
```
kubectl -n shop patch deployment leaky --type merge -p '{"spec":{"template":{"spec":{"containers":[{"name":"leaky","image":"polinux/stress:1.0.4","command":["stress","--vm","1","--vm-bytes","80M","--vm-hang","0"],"resources":{"limits":{"cpu":"100m","memory":"64Mi"},"requests":{"cpu":"10m","memory":"32Mi"}},"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","imagePullPolicy":"IfNotPresent"}]}}}}'
```

## 6. Proof
- Immediate check: PASS
- Follow-up check at 2026-12-03 20:55:02: the models that raised the alarm stayed quiet. PASS
