# Legacy model audit

Every model in `legacy/Guidewire_Hackathon` was loaded and measured on data it
did not train on. Reproduce with:

```
C:/Users/ASUS/anaconda3/envs/newenv38/python.exe tools/model_audit/audit.py
```
Raw numbers: [`results.json`](results.json). NetFlow sets are sampled to
300,000 rows each (seed 42). "May-2022" is a later capture than any training data.

## Verdict per model

| # | Model (legacy file) | Loads? | Measured | Verdict | In Kavach as |
|---|---|---|---|---|---|
| 1 | Flow ANN `src/models/trained_ann_model.keras` + scaler | ✅ | Feb-2022: **F1 0.755, AUC 0.928**. May-2022: F1 0.242, AUC 0.647 | Works on Feb-2022, weak on May-2022 (drift). Shuffling the IP features leaves F1 unchanged → it does **not** rely on raw IPs | `flow_ann` (weights as-is, threshold calibrated on Feb) |
| 2 | Flow ANN `trained_ann_model.h5` (older) | ✅ | May-2022 F1 0.0, AUC 0.55 | Its scaler was never saved → unusable | not used |
| 3 | RandomForest (`training.py::RandomForestTrainer`) | ❌ never saved | retrained: AUC **0.907** (with IPs) / 0.824 (without), but recall 0.06–0.08 at threshold 0.5 | Ranks well, threshold wrong | `flow_random_forest` (retrained, no IP features, threshold calibrated) |
| 4 | IsolationForest (`training.py::IsolationForestTrainer`) | ❌ never saved | retrained: AUC 0.53–0.56 | Barely better than chance on per-flow features | `flow_isolation_forest` (retrained on benign only; kept as the novelty detector, low weight) |
| 5 | Rule classifier `src/Anomalyclassifier.py` | ✅ | 24,542 malicious May-2022 flows → 100% "OtherMalicious" | Two bugs (below) + the dataset's attacks are not DDoS/scan/ICMP shaped | `attack_type_rules` (bugs fixed, tests) |
| 6 | GNN+LSTM hybrid `trained_hybrid_model_fixed_{gnn,lstm}.pth` | ✅ | raw: predicts "attack" for every window, **AUC 0.10** | Output is **inverted**. Polarity + threshold calibrated on Feb-2022, tested on May-2022: **AUC 0.90, precision 0.76, recall 0.44** | `traffic_gnn_lstm` (weights as-is, `invert_score`) |
| 6b | GNN+LSTM `trained_hybrid_model(1).pth_*` | ✅ | calibrated May-2022 AUC 0.886 | Same behaviour as 6 | not used (6 is slightly better) |
| 6c | GNN+LSTM `trained_hybrid_model.pth_*` | ❌ | `Missing key(s) bn1.weight` | Saved before LayerNorm was added | not used |
| 6d | GNN+LSTM `trained_hybrid_model_{gnn,lstm}.h5` | ❌ | TF custom class only in notebooks | not loadable standalone | not used |
| 7 | Pod-failure LSTM `src/models/lstm_pod_failure_model.h5` | ⚠️ needs Keras 3 (rebuilt + weights copied) | best-effort features: **AUC 0.516** (chance) | Its training CSV (1M rows, `target` column) is not on disk, so its 12 input features cannot be reproduced | `pod_failure_lstm` (same architecture, retrained on non-leaky features) |
| 8 | Resource CPU/memory (notebooks `finalcode.ipynb`) | ❌ never saved | retrained: CPU F1 0.80 / AUC 0.991; memory F1 0.85 / AUC 0.993 (notebook: 0.83 / 0.82) | Reproduces the notebook | `resource_cpu_anomaly`, `resource_memory_anomaly` |
| 9 | DQN `hybrid_model/RL.py` | ✅ | 2 actions = benign/malicious; output never used; no weights saved | Not a detector and not a remediation policy | parked (see DESIGN.md) |

## Bugs found

1. **Rule classifier writes labels to the wrong rows.** `classify_ddos` / `classify_port_scan` take `.index` from a `merge()` result, which is a fresh 0..n index, not the original rows.
2. **ICMP rule can never fire.** `protocol` is the string `'icmp'`, the rule compares it to integer `1`.
3. **DDoS rule needs only 2 sources**, so any shared service would be flagged.
4. **Rule classifier `__main__` maps `dst_port` from the *source* port column.**
5. **`hybrid_model/data_preprocessing.py` is not a preprocessor** — it is a broken copy of a TF tester; `main.py` imports a `DataPreprocessor` that does not exist there (the original is inside `hybrid_model.zip`).
6. **Paths are hard-coded** to `C:\Users\ASUS\...` across training/testing code.
7. **RF / IsolationForest / resource models were trained but never saved**; the `.h5` ANN's scaler was never saved.

## Data findings

- **Pod dataset label leakage.** In `k8s_raw_dataset.csv`, `label == 1` exactly when `status ∈ {CrashLoopBackOff, Failed}`, and `uptime_seconds` alone separates the classes (≤ 299 vs ≥ 600). Any model scores ~100% using those columns, which proves nothing. Kavach's pod model excludes both.
- **The pod dataset is synthetic** (uniform pod/node names, clean class-conditional distributions). Treat its metrics as plumbing checks; real numbers need a live cluster.
- **AssureMOSS attacks are application-level.** All May-2022 malicious flows hit only 6 destination:port pairs and no source touches more than 2 ports, so DDoS/port-scan rules correctly do not fire on this data. The rules are tested on synthetic scans instead (`tests/test_detectors.py`).
- **Drift between captures.** Models do well on Feb-2022 and much worse on May-2022. This is the strongest argument for the ensemble + verification design: no single model is trusted to act alone.

## Method notes

- Protocol encoding reproduces legacy `add_protocol_numeric` exactly (`tcp→0, udp→1, else −1`).
- Kavach's feature pipeline is checked against the legacy `DataPreprocessor` on 5,000 real rows (`tests/test_detectors.py::test_flow_features_match_legacy_pipeline_on_real_rows`).
- Thresholds are chosen on Feb-2022 only and reported on May-2022 — never tuned on the test set.
