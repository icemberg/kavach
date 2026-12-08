# Data: what each model was trained and tested on

This page lists every dataset that Kavach uses, where it comes from, which model uses it,
and how the data was split into training and test data. Most data is in this repository. The
four AssureMOSS network captures (about 760 MB) are too big for GitHub: download them from
the link below.

## In this repository

| Data | Size | Used by | Split |
|---|---|---|---|
| `legacy/Guidewire_Hackathon/datasets/k8s_raw_dataset.csv` (synthetic pod data from the 2025 project) | 13.8 MB | `pod_failure_lstm` | stratified 85 % train / 15 % test, fixed seed (`tools/train_models.py`). The columns `status` and `uptime_seconds` are removed, because they give the label away (`docs/model_audit/REPORT.md`) |
| `legacy/Guidewire_Hackathon/datasets/kubernetes_resource_allocation_dataset.csv` (and its `.xlsx` copy) | 2.8 MB | `resource_anomaly` (CPU and memory) | first 80 % of the rows train, last 20 % test; each part is labelled on its own, so no label crosses the cut |
| `legacy/Guidewire_Hackathon/datasets/kubernetes_performance_metrics_dataset.xlsx` | 2.3 MB | audit only (`tools/model_audit/`) | — |
| `runs/real_resource_20261202-012739.csv` (live cluster: CPU hog, memory high, hard negatives, healthy pods) | — | check of the CPU and memory models on real faults | leave one round out (`tools/real_resource_data.py`) |
| `runs/hb2/live.jsonl` (normal traffic recorded on the live cluster, one row per workload per minute) and `runs/hb2/attacks.jsonl` (6 attacks) | — | `host_behaviour` | train on the normal minutes, test on the attacks and on later normal minutes (`tools/host_behaviour_live.py`) |
| `runs/service_net_eval_*.json`, `runs/fault_injection_*.json` | — | live tests of all detectors | 20 normal ticks (false alarms), then each fault |
| `data/benchmarks/` and `data/external/` | 1.5 MB | prompt-injection screen | frozen held-out sets with SHA-256 files; licences in `NOTICE` |

## Download: AssureMOSS Kubernetes Run-time Monitoring Dataset

Labelled NetFlow data from a real Kubernetes cluster with real users and real attacks, by
Clinton Cao and Agathe Blaise (AssureMOSS project). Licence CC BY 4.0.

- Page: <https://data.4tu.nl/datasets/629887f7-f6aa-4d77-b0db-83822a92c582>
- DOI: [10.4121/20463687.v1](https://doi.org/10.4121/20463687.v1)
- Paper: [Learning State Machines to Monitor and Detect Anomalies on a Kubernetes Cluster](https://arxiv.org/abs/2207.12087)

Put the CSV files in `legacy/Guidewire_Hackathon/datasets/`. The copies we used:

| File | Bytes | MD5 of our copy | Used by |
|---|---|---|---|
| `elastic_may2021_benign_data.csv` | 268,238,686 | `1cbee59fce03d935196417c4c66a552e` | training (benign only) |
| `elastic_may2021_malicious_data.csv` | 298,157,047 | `62545829f571b160b5bbdb7534cbc5dc` | training of the legacy flow models |
| `elastic_february2022_data.csv` | 56,988,142 | `529c8a95032b3da356c98dd20542771c` | calibration and test |
| `elastic_may2022_data.csv` | 139,503,421 | `a7260354f5f849796deafb81135b0e8f` | test (not seen in training) |

`host_behaviour` was compared with other models on these captures with leave-one-capture-out:
train on the normal minutes of the other captures, test on the capture left out
(`tools/model_bakeoff.py`, `docs/DETECTION_EVAL.md` §24).

## Rebuild the models

```
# Python 3.8 with requirements-train-py38.txt: models -> models/ + models/manifest.json
python tools/train_models.py
# host_behaviour on your own cluster: record normal traffic, then train and test it on attacks
python tools/host_behaviour_live.py collect --minutes 120 --out runs/hb/normal.jsonl
python tools/host_behaviour_live.py run --data runs/hb/normal.jsonl,runs/hb/eval.jsonl --warm-minutes 115 --attacks runs/hb/attacks.jsonl
```

`host_behaviour` also trains itself inside the agent: it learns the first 60 minutes of your
cluster's traffic (`host_behaviour_warm_minutes`), then starts to score.
