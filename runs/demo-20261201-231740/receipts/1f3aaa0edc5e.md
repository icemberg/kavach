# Fix receipt: incident 1f3aaa0edc5e

**Outcome: FIXED AND VERIFIED**

## 1. What Kavach saw
- Time: 2026-12-01 23:22:48
- Subject: `pod:shop/leaky-fb566b595-fb6hg`
- Models that raised an alarm: pod_status_rules
- Agreement among models of the same kind: 0.50

## 2. Diagnosis
- Category: pod_failure
- Confidence: 0.5
- Reason: pod-failure model flagged the pod; events say {'failure reason': 'OOMKilled', 'failure reason source': 'kubernetes', 'exit code': '1'}
- Facts read from Kubernetes events (SIE extract): failure reason = OOMKilled, failure reason source = kubernetes, exit code = 1
- Runbook (chosen by SIE rerank): `runbooks/crashloop.md`
- Similar past incidents (SIE encode):
  - c1be7f89adeb (similarity 1.0): set_resource_limits -> fixed and verified
  - b5dd59da14ae (similarity 1.0): set_resource_limits -> fixed and verified
  - 68779681c96d (similarity 1.0): set_resource_limits -> fixed and verified

## 3. Plan and safety checks
Plan: `set_resource_limits`
- PASS protected_namespace: ok
- PASS action_budget: ok
- PASS blast_radius: no network policy change
- PASS content_guard: passed content check

## 4. Approval
- `set_resource_limits`: approved by Live E2E reviewer (Kavach console)
- Autonomy rule: medium risk: strict mode, a person approves every change

## 5. What changed
- patch Deployment `shop/leaky`

To undo by hand (newest change first):
```
kubectl -n shop patch deployment leaky --type merge -p '{"spec":{"template":{"spec":{"containers":[{"name":"leaky","image":"polinux/stress:1.0.4","command":["stress","--vm","1","--vm-bytes","80M","--vm-hang","0"],"resources":{"limits":{"cpu":"100m","memory":"64Mi"},"requests":{"cpu":"10m","memory":"32Mi"}},"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","imagePullPolicy":"IfNotPresent"}]}}}}'
```

## 6. Proof
- Immediate check: PASS
- Follow-up check at 2026-12-01 23:23:19: the models that raised the alarm stayed quiet. PASS
