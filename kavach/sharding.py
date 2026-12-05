"""Split the watched namespaces over N shards.

Assignment is rendezvous (highest-random-weight) hashing on the namespace name: each namespace goes to
the shard with the highest sha256(shard, namespace) score. It is stable across processes and Python
versions (no PYTHONHASHSEED), every replica computes the same answer without talking to the others,
and going from N to N+1 shards moves only the namespaces the new shard wins (about 1/(N+1) of them).

Configuration (environment):
    KAVACH_SHARDS        number of shards (default 1 = no sharding)
    KAVACH_SHARD_INDEX   this replica's shard; if unset, the StatefulSet ordinal of the pod name
                         (POD_NAME, else HOSTNAME: "kavach-3" -> 3) modulo KAVACH_SHARDS
So a StatefulSet with replicas = shards x copies runs `copies` replicas per shard (pods i, i+N, i+2N ...
serve shard i), and each shard elects its own leader on Lease "kavach-shard-<i>".
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from typing import Iterable, List, Mapping, Optional

_ORDINAL = re.compile(r"-(\d+)$")


def _score(shard: int, namespace: str) -> int:
    return int.from_bytes(hashlib.sha256(f"{shard}\x00{namespace}".encode("utf-8")).digest()[:8], "big")


def shard_of(namespace: str, shards: int) -> int:
    """Shard (0..shards-1) that owns this namespace."""
    if shards < 1:
        raise ValueError("shards must be >= 1")
    return max(range(shards), key=lambda i: (_score(i, namespace), -i))


def parse_ordinal(pod_name: str) -> Optional[int]:
    """StatefulSet ordinal from a pod name ('kavach-12' -> 12); None if the name has no numeric suffix."""
    m = _ORDINAL.search(pod_name or "")
    return int(m.group(1)) if m else None


@dataclass(frozen=True)
class Shard:
    index: int = 0
    count: int = 1

    def __post_init__(self):
        if self.count < 1 or not 0 <= self.index < self.count:
            raise ValueError(f"shard index {self.index} is not in 0..{self.count - 1}")

    @property
    def lease_name(self) -> str:
        return f"kavach-shard-{self.index}"

    def owns(self, namespace: str) -> bool:
        return shard_of(namespace, self.count) == self.index

    def filter(self, namespaces: Iterable[str]) -> List[str]:
        """This shard's part of the list, in the given order."""
        return [n for n in namespaces if self.owns(n)]

    def elector(self, lease_namespace: str, identity: str, api, **kwargs):
        """The LeaderElector of this shard (Lease kavach-shard-<i> in the agent's own namespace)."""
        from kavach.leader import LeaderElector

        return LeaderElector(self.lease_name, lease_namespace, identity, api, **kwargs)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None, pod_name: Optional[str] = None) -> "Shard":
        env = os.environ if env is None else env
        count = int(env.get("KAVACH_SHARDS") or 1)
        if count < 1:
            raise ValueError("KAVACH_SHARDS must be >= 1")
        raw = (env.get("KAVACH_SHARD_INDEX") or "").strip()
        if raw:
            return cls(int(raw), count)
        if count == 1:
            return cls(0, 1)
        name = pod_name if pod_name is not None else (env.get("POD_NAME") or env.get("HOSTNAME") or "")
        ordinal = parse_ordinal(name)
        if ordinal is None:
            raise ValueError(f"KAVACH_SHARDS={count} but no KAVACH_SHARD_INDEX and no ordinal in pod name {name!r}")
        return cls(ordinal % count, count)
