"""PIGuard (Li et al., ACL 2025; MIT licence): a DeBERTa-v3 prompt-injection classifier trained to
avoid over-defence (false alarms on benign text that contains trigger words). Used by Kavach as ONE
extra score in its stacked injection screen, never alone.

Safety and memory:
  * the model's own code is NOT executed (no trust_remote_code). Its architecture is tiny and is
    re-implemented here: DeBERTa-v2 encoder -> first-token vector -> Linear(768, 2).
  * weights are read from a local folder (KAVACH_PIGUARD_DIR, default D:/kavach_cache/piguard_dl);
    nothing is downloaded at run time.
  * memory, measured on this machine: fp32 about 1.3 GB RAM, 0.16 s per text. int8 quantization (all
    Linear layers, or only the feed-forward ones) BROKE the model (an obvious injection fell from
    P=1.00 to 0.08); bfloat16 kept the scores but took 4 s per text. So fp32 is the only usable form,
    and Kavach loads it only when the validation run shows that it helps (see train_injection_r4.py).
  * loaded lazily on the first call; `available()` is False when the folder or torch is missing,
    and the screen then works without this score.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import List, Optional, Sequence

DEFAULT_DIR = Path(os.environ.get("KAVACH_PIGUARD_DIR", r"D:\kavach_cache\piguard_dl"))


class PIGuardScorer:
    def __init__(self, folder: Path = DEFAULT_DIR, max_len: int = 256, dtype: str = "fp32", threads: int = 2):
        self.folder, self.max_len, self.dtype, self.threads = Path(folder), max_len, dtype, threads
        self._model = None
        self._tok = None
        self._lock = threading.Lock()

    def available(self) -> bool:
        return (self.folder / "model.safetensors").exists() and (self.folder / "tokenizer.json").exists()

    def _load(self):
        import torch
        from safetensors.torch import load_file
        from transformers import DebertaV2Config, DebertaV2Model, PreTrainedTokenizerFast

        cfg = json.loads((self.folder / "config.json").read_text(encoding="utf-8"))
        cfg.pop("auto_map", None)
        cfg.pop("architectures", None)
        cfg["model_type"] = "deberta-v2"
        config = DebertaV2Config(**{k: v for k, v in cfg.items() if k != "model_type"})

        class Net(torch.nn.Module):
            def __init__(self):
                super().__init__()
                self.deberta = DebertaV2Model(config)
                self.classifier = torch.nn.Linear(config.hidden_size, 2)

            def forward(self, input_ids, attention_mask):
                h = self.deberta(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
                return self.classifier(h[:, 0, :])

        net = Net()
        state = load_file(str(self.folder / "model.safetensors"))
        keep = {k: v for k, v in state.items() if k.startswith(("deberta.", "classifier."))}
        missing, unexpected = net.load_state_dict(keep, strict=False)
        real_missing = [m for m in missing if not m.endswith("position_ids")]
        if real_missing:
            raise RuntimeError(f"PIGuard weights do not match the architecture: missing {real_missing[:5]}")
        del state, keep
        import gc

        gc.collect()
        net.eval()
        if self.dtype == "bf16":  # same scores, about half the RAM, but 4 s per text on this CPU
            net = net.to(torch.bfloat16)
        torch.set_num_threads(self.threads)
        tok = PreTrainedTokenizerFast(tokenizer_file=str(self.folder / "tokenizer.json"))
        special = json.loads((self.folder / "special_tokens_map.json").read_text(encoding="utf-8"))
        for k, v in special.items():
            setattr(tok, k, v["content"] if isinstance(v, dict) else v)
        self._model, self._tok = net, tok

    def scores(self, texts: Sequence[str], batch: int = 16) -> List[float]:
        """-> P(injection) for each text."""
        import torch

        with self._lock:
            if self._model is None:
                self._load()
        out: List[float] = []
        for i in range(0, len(texts), batch):
            enc = self._tok(list(texts[i:i + batch]), truncation=True, max_length=self.max_len, padding=True,
                            return_tensors="pt")
            with torch.no_grad():
                logits = self._model(enc["input_ids"], enc["attention_mask"]).float()
            out += torch.softmax(logits, dim=-1)[:, 1].tolist()
        return out

    def score(self, text: str) -> Optional[float]:
        return self.scores([text or "(empty)"])[0]
