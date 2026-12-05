"""Namespace sharding (kavach/sharding.py)."""
from __future__ import annotations

import pytest

from kavach.sharding import Shard, parse_ordinal, shard_of

NAMESPACES = [f"team-{i}" for i in range(400)] + ["default", "shop", "payments", "kube-system"]


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8])
def test_every_namespace_in_exactly_one_shard(n):
    shards = [Shard(i, n) for i in range(n)]
    for ns in NAMESPACES:
        assert sum(s.owns(ns) for s in shards) == 1
    parts = [s.filter(NAMESPACES) for s in shards]
    assert sorted(x for p in parts for x in p) == sorted(NAMESPACES)
    if n > 1:  # roughly even: no shard empty or holding more than twice its share
        assert all(0 < len(p) < 2 * len(NAMESPACES) / n for p in parts)


@pytest.mark.parametrize("n", [1, 2, 4, 7])
def test_adding_a_shard_moves_only_namespaces_to_the_new_shard(n):
    before = {ns: shard_of(ns, n) for ns in NAMESPACES}
    after = {ns: shard_of(ns, n + 1) for ns in NAMESPACES}
    moved = [ns for ns in NAMESPACES if before[ns] != after[ns]]
    assert all(after[ns] == n for ns in moved)  # nothing moves between old shards
    assert len(moved) < 2 * len(NAMESPACES) / (n + 1)  # about 1/(n+1) of them


def test_assignment_is_stable_across_processes():
    """sha256 based: every replica computes the same answer, whatever its PYTHONHASHSEED."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    names = ("default", "shop", "payments", "a", "b")
    code = f"from kavach.sharding import shard_of; print([shard_of(n, 5) for n in {names!r}])"
    outs = {subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                           env=dict(os.environ, PYTHONHASHSEED=str(seed)), cwd=str(Path(__file__).parents[1])).stdout.strip()
            for seed in (1, 2)}
    assert outs == {str([shard_of(n, 5) for n in names])}


def test_ordinal_parsing():
    assert parse_ordinal("kavach-0") == 0
    assert parse_ordinal("kavach-agent-12") == 12
    assert parse_ordinal("kavach-7f9c8d-abcde") is None
    assert parse_ordinal("kavach") is None
    assert parse_ordinal("") is None


def test_from_env():
    assert Shard.from_env({}) == Shard(0, 1)
    assert Shard.from_env({"KAVACH_SHARDS": "3", "KAVACH_SHARD_INDEX": "2"}) == Shard(2, 3)
    assert Shard.from_env({"KAVACH_SHARDS": "3", "POD_NAME": "kavach-4"}) == Shard(1, 3)  # 4 % 3: standby of shard 1
    assert Shard.from_env({"KAVACH_SHARDS": "2", "HOSTNAME": "kavach-1"}) == Shard(1, 2)
    assert Shard.from_env({"KAVACH_SHARDS": "2"}, pod_name="kavach-2") == Shard(0, 2)
    assert Shard(1, 3).lease_name == "kavach-shard-1"
    e = Shard(1, 3).elector("kavach", "kavach-4", api=None)
    assert (e.lease_name, e.namespace, e.identity) == ("kavach-shard-1", "kavach", "kavach-4")
    with pytest.raises(ValueError):
        Shard.from_env({"KAVACH_SHARDS": "2", "HOSTNAME": "laptop"})
    with pytest.raises(ValueError):
        Shard.from_env({"KAVACH_SHARDS": "2", "KAVACH_SHARD_INDEX": "2"})
    with pytest.raises(ValueError):
        Shard.from_env({"KAVACH_SHARDS": "0"})
