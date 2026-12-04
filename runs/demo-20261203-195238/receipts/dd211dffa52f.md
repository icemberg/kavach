# Fix receipt: incident dd211dffa52f

**Outcome: FIXED AND VERIFIED**

## 1. What Kavach saw
- Time: 2026-12-03 19:53:54
- Subject: `pod:shop/batch-5844cbd67-mfgsf`
- Models that raised an alarm: attack_type_rules, tcp_handshake
- Agreement among models of the same kind: 0.40

## 2. Diagnosis
- Category: network_attack, attack type: FailedConnectionFanout
- Confidence: 0.8
- Reason: rule detector matched FailedConnectionFanout
- Runbook (chosen by SIE rerank): `runbooks/port-scan.md`
- Similar past incidents (SIE encode):
  - 0ffc81c81733 (similarity 0.816): isolate_pod -> fixed and verified
  - 4597d8af929a (similarity 0.816): isolate_pod -> fixed and verified
  - 0b8d23bb7700 (similarity 0.816): isolate_pod -> fixed and verified

## 3. Plan and safety checks
Plan: `isolate_pod`
- PASS protected_namespace: ok
- PASS action_budget: ok
- PASS blast_radius: 0 of 5 recent benign flows affected
- PASS content_guard: passed content check
- PASS api_dry_run: the API server accepted 2 change(s) in a dry run

## 4. Approval
- `isolate_pod`: approved by e2e-approver (approver) (Kavach console)
- Autonomy rule: high risk: strict mode, a person approves every change
- Note from the approver: expected for this scene

## 5. What changed
- create NetworkPolicy `shop/kavach-quarantine`
- patch Pod `shop/batch-5844cbd67-mfgsf`

To undo by hand (newest change first):
```
kubectl -n shop patch pod batch-5844cbd67-mfgsf --type merge -p '{"metadata":{"labels":{"kavach.io/quarantine":null}}}'
kubectl -n shop delete networkpolicy kavach-quarantine
```

## 6. Proof
- Immediate check: PASS (102 recorded attack flows, 0 still allowed)
- Follow-up check at 2026-12-03 19:54:48: the models that raised the alarm stayed quiet. PASS
