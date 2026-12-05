# Fix receipt: incident 60d1ec0ccda1

**Outcome: SENT TO A PERSON**

## 1. What Kavach saw
- Time: 2026-12-06 01:26:39
- Subject: `pod:shop/batch-79f6d7fc77-7bk4k`
- Models that raised an alarm: service_contract, tcp_handshake
- Agreement among models of the same kind: 0.33

## 2. Diagnosis
- Category: network_attack, attack type: SynFlood
- Confidence: 0.8
- Reason: rule detector matched SynFlood
- Runbook (chosen by SIE rerank): `runbooks/ddos.md`
- Similar past incidents (SIE encode):
  - 93c745fdace5 (similarity 0.86): none -> sent to a person
  - a2a08bd2b110 (similarity 0.86): none -> sent to a person
  - e6547f268fe7 (similarity 0.86): none -> sent to a person

## 3. Decision
Kavach did not act. It sent the incident to a person because: back again soon after isolate_pod (cooldown: same remedy on same subject 577s ago): a person must look at why the fix did not hold

## 3. Plan and safety checks
Plan: `isolate_pod`
- PASS protected_namespace: ok
- BLOCK action_budget: cooldown: same remedy on same subject 577s ago
