# Fix receipt: incident efe551a2fd3f

**Outcome: FIXED AND VERIFIED**

## 1. What Kavach saw
- Time: 2026-12-01 22:56:13
- Subject: `pod:shop/cart-78bddbfbdb-szwxv`
- Models that raised an alarm: pod_failure_lstm
- Agreement among models of the same kind: 1.00

## 2. Diagnosis
- Category: pod_failure
- Confidence: 1.0
- Reason: pod-failure model flagged the pod; events say {'failure reason': 'AppError', 'failure reason source': 'kubernetes', 'exit code': '2'}
- Facts read from Kubernetes events (SIE extract): failure reason = AppError, failure reason source = kubernetes, exit code = 2
- Runbook (chosen by SIE rerank): `runbooks/crashloop.md`
- Similar past incidents (SIE encode):
  - dafacb940932 (similarity 0.806): none -> sent to a person

## 3. Plan and safety checks
Plan: `rollout_restart`
- PASS protected_namespace: ok
- PASS action_budget: ok
- PASS blast_radius: no network policy change
- PASS content_guard: passed content check

## 4. Approval
- `rollout_restart`: approved by Live E2E reviewer (Kavach console)
- Autonomy rule: medium risk: strict mode, a person approves every change

## 5. What changed
- patch Deployment `shop/cart`

To undo by hand (newest change first):
```
kubectl -n shop patch deployment cart --type merge -p '{"spec":{"template":{"metadata":{"annotations":null}}}}'
```

## 6. Proof
- Immediate check: PASS
- Follow-up check at 2026-12-01 22:57:13: the models that raised the alarm stayed quiet. PASS
