# Fix receipt: incident cbbe35eca0d5

**Outcome: SENT TO A PERSON**

## 1. What Kavach saw
- Time: 2026-12-05 23:34:44
- Subject: `workload:shop/redis`
- Models that raised an alarm: root_cause_localizer
- Agreement among models of the same kind: 1.00

## 2. Diagnosis
- Category: dependency_unreachable
- Confidence: 1.0
- Reason: 2 client(s) can no longer reach shop/redis on port(s) 6379: one cause, not 2 separate problems
- Runbook (chosen by SIE rerank): `runbooks/connectivity-loss.md`
- Root cause of 2 other alarm(s), handled here once: `pod:shop/cart-67bc96f47f-vvg5r`, `pod:shop/batch-79f6d7fc77-7bk4k`
- Similar past incidents (SIE encode):
  - b415732712f2 (similarity 1.0): none -> sent to a person
  - c1b5eda1ebdf (similarity 1.0): none -> sent to a person
  - 383e03934e32 (similarity 1.0): none -> sent to a person

## 3. Decision
Kavach did not act. It sent the incident to a person because: LLM investigator (Qwen/Qwen3.8-27B-FP8): The NetworkPolicy "someone-elses-mistake" in namespace shop selects the redis pod (app=redis) with policyTypes [Ingress] and zero ingress rules, which denies all inbound traffic to redis on port 6379, so both clients can no longer reach it. [culprit NetworkPolicy/someone-elses-mistake; 2/2 evidence quotes grounded; confidence 0.95]. Fix: a person: Delete the offending NetworkPolicy: kubectl -n shop delete networkpolicy someone-elses-mistake; Verify redis is reachable again from the two client pods (e.g. kubectl -n shop run tmp --rm -it --image=busybox -- nc -vz redis 6379); If a restrictive ingress policy for redis was intended, re-create it explicitly allowing only the required client pods/ports instead of relying on default-deny. | rule check: root cause: 2 client(s) can no longer reach shop/redis on port(s) 6379: one cause, not 2 separate problems; NetworkPolicies that select redis: ['someone-elses-mistake'] (check them with `kavach whatif`). A person decides the fix
