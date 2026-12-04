# Fix receipt: incident b2bb1de6cf62

**Outcome: FIXED AND VERIFIED**

## 1. What Kavach saw
- Time: 2026-12-01 23:18:12
- Subject: `pod:shop/batch-768c68cd4-tswwv`
- Models that raised an alarm: attack_type_rules
- Agreement among models of the same kind: 0.20

## 2. Diagnosis
- Category: network_attack, attack type: PortScan
- Confidence: 0.8
- Reason: rule detector matched PortScan
- Runbook (chosen by SIE rerank): `runbooks/port-scan.md`
- Similar past incidents (SIE encode):
  - 0ffc81c81733 (similarity 1.0): isolate_pod -> fixed and verified
  - 4597d8af929a (similarity 1.0): isolate_pod -> fixed and verified
  - 0b8d23bb7700 (similarity 1.0): isolate_pod -> fixed and verified

## 3. Plan and safety checks
Plan: `isolate_pod`
- PASS protected_namespace: ok
- PASS action_budget: ok
- PASS blast_radius: 0 of 5 recent benign flows affected
- PASS content_guard: passed content check

## 4. Approval
- `isolate_pod`: approved by Live E2E reviewer (Kavach console)
- Autonomy rule: high risk: strict mode, a person approves every change

## 5. What changed
- create NetworkPolicy `shop/kavach-quarantine`
- patch Pod `shop/batch-768c68cd4-tswwv`

To undo by hand (newest change first):
```
kubectl -n shop patch pod batch-768c68cd4-tswwv --type merge -p '{"metadata":{"labels":{"kavach.io/quarantine":null}}}'
kubectl -n shop delete networkpolicy kavach-quarantine
```

## 6. Proof
- Immediate check: PASS (102 recorded attack flows, 0 still allowed)
- Follow-up check at 2026-12-01 23:18:56: the models that raised the alarm stayed quiet. PASS
