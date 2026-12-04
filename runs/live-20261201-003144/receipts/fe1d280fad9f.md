# Fix receipt: incident fe1d280fad9f

**Outcome: FIXED AND VERIFIED**

## 1. What Kavach saw
- Time: 2026-12-01 00:32:10
- Subject: `pod:shop/diskfill-7f76c88f8-mvstb`
- Models that raised an alarm: disk_forecast
- Agreement among models of the same kind: 1.00

## 2. Diagnosis
- Category: disk_pressure
- Confidence: 1.0
- Reason: disk 54.0/60.0 MiB (90%), not growing now
- Runbook (chosen by SIE rerank): `runbooks/disk-full.md`

## 3. Plan and safety checks
Plan: `set_resource_limits`
- PASS protected_namespace: ok
- PASS action_budget: ok
- PASS blast_radius: no network policy change
- PASS content_guard: passed local and SIE content checks

## 4. Approval
- `set_resource_limits`: approved by automatic demo approval (--approve)
- Autonomy rule: medium risk: strict mode, a person approves every change

## 5. What changed
- patch Deployment `shop/diskfill`

To undo by hand (newest change first):
```
kubectl -n shop patch deployment diskfill --type merge -p '{"spec":{"template":{"spec":{"containers":[{"name":"diskfill","image":"busybox:1.36","command":["sh","-c","for i in $(seq 1 54); do dd if=/dev/zero of=/data/f$i bs=1M count=1 2>/dev/null; done; sleep 36000"],"resources":{"limits":{"ephemeral-storage":"60Mi","memory":"32Mi"}},"volumeMounts":[{"name":"data","mountPath":"/data"}],"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","imagePullPolicy":"IfNotPresent"}]}}}}'
```

## 6. Proof
- Immediate check: PASS
- Follow-up check at 2026-12-01 00:33:22: the models that raised the alarm stayed quiet. PASS
