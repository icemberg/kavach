# Fix receipt: incident c1b5eda1ebdf

**Outcome: SENT TO A PERSON**

## 1. What Kavach saw
- Time: 2026-12-01 04:14:42
- Subject: `workload:shop/redis`
- Models that raised an alarm: root_cause_localizer
- Agreement among models of the same kind: 1.00

## 2. Diagnosis
- Category: dependency_unreachable
- Confidence: 1.0
- Reason: 2 client(s) can no longer reach shop/redis on port(s) 6379: one cause, not 2 separate problems
- Runbook (chosen by SIE rerank): `runbooks/connectivity-loss.md`
- Root cause of 2 other alarm(s), handled here once: `pod:shop/cart-78bddbfbdb-szwxv`, `pod:shop/batch-768c68cd4-tswwv`
- Similar past incidents (SIE encode):
  - b415732712f2 (similarity 1.0): none -> sent to a person

## 3. Decision
Kavach did not act. It sent the incident to a person because: root cause: 2 client(s) can no longer reach shop/redis on port(s) 6379: one cause, not 2 separate problems; NetworkPolicies that select redis: ['someone-elses-mistake'] (check them with `kavach whatif`). A person decides the fix
