"""AI inference workloads (kavach/detectors/inference.py)."""
from __future__ import annotations

from kavach.detectors.inference import InferenceBatch, InferenceHealthDetector, InferenceSample, parse_prometheus

TEXT = """# HELP vllm:num_requests_waiting waiting
vllm:num_requests_waiting{model_name="m"} 3
vllm:num_requests_running{model_name="m"} 2
vllm:gpu_cache_usage_perc{model_name="m"} 0.95
vllm:num_preemptions_total{model_name="m"} 10
"""


def run(det, *samples):
    out = []
    for m, logs in samples:
        out = det.detect(InferenceBatch([InferenceSample("ai", "vllm", m, tuple(logs))]))
    return sorted(s.label for s in out)


def test_prometheus_text_is_read():
    assert parse_prometheus(TEXT) == {"waiting": 3.0, "running": 2.0, "kv_cache": 0.95, "preemptions": 10.0}


def test_a_full_kv_cache_preemptions_and_a_growing_queue_are_found():
    d = InferenceHealthDetector()
    m = parse_prometheus(TEXT)
    labels = run(d, (m, []), ({**m, "waiting": 6, "preemptions": 14}, []), ({**m, "waiting": 9, "preemptions": 14}, []))
    assert labels == ["KVCacheSaturated", "QueueBacklog"]
    assert run(InferenceHealthDetector(), (m, []), ({**m, "preemptions": 12}, [])) == ["KVCacheSaturated", "Preempting"]


def test_gpu_out_of_memory_and_model_load_failures_come_from_the_log():
    d = InferenceHealthDetector()
    labels = run(d, ({"kv_cache": 0.2}, ["torch.OutOfMemoryError: CUDA out of memory. Tried to allocate 2.00 GiB",
                                         "ERROR: Failed to load model meta-llama/x"]))
    assert labels == ["GPUOutOfMemory", "ModelLoadFailure"]


def test_a_healthy_server_is_quiet():
    d = InferenceHealthDetector()
    m = {"waiting": 0, "running": 4, "kv_cache": 0.4, "preemptions": 3}
    assert run(d, (m, []), (m, []), (m, [])) == []
