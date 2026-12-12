"""Unit tests for tools/prewarm_cache.py helper policies."""

from __future__ import annotations

import importlib.util
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


def _load_prewarm_module():
    path = Path(__file__).resolve().parents[1] / "tools" / "prewarm_cache.py"
    spec = importlib.util.spec_from_file_location("prewarm_cache_tool", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_compute_module_timeout() -> None:
    mod = _load_prewarm_module()
    assert mod.compute_module_timeout(100_000, 600) == 600
    assert mod.compute_module_timeout(2 * 1024 * 1024, 600) == 1800
    assert mod.compute_module_timeout(100_000, 3600) == 3600
    assert mod.compute_module_timeout(2 * 1024 * 1024, 3600) == 3600
    assert mod.compute_module_timeout(100, 10) == 60


def test_interrupted_and_retryable_classification() -> None:
    mod = _load_prewarm_module()
    assert mod.is_interrupted_returncode(-15) is True
    assert mod.is_interrupted_returncode(-2) is True
    assert mod.is_interrupted_returncode(143) is True
    assert mod.is_interrupted_returncode(130) is True
    assert mod.is_interrupted_returncode(1) is False
    assert mod.is_interrupted_returncode(0) is False

    assert mod.is_retryable_failure_reason("timeout: ") is True
    assert mod.is_retryable_failure_reason("rc=-15: ") is True
    assert mod.is_retryable_failure_reason("rc=255: failed to create thread") is True
    assert mod.is_retryable_failure_reason("rc=1: ") is True
    assert mod.is_retryable_failure_reason("rc=1: type mismatch") is False


def test_desired_concurrency_scales_with_mem_max_mb(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_prewarm_module()
    db_path = tmp_path / "master.sqlite"
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE jobs (tier TEXT, status TEXT)")
    con.commit()
    con.close()

    monkeypatch.setattr(mod.shutil, "disk_usage", lambda _: SimpleNamespace(free=500 * 1024**3))
    monkeypatch.setattr(mod.psutil, "virtual_memory", lambda: SimpleNamespace(available=184 * 1024**3))

    # Available headroom above 64 GiB = 120 GiB:
    # - 24 GiB MemoryMax -> lane_ram_gb = 12 GiB -> 10 lanes (capped by max_lanes=12 -> 10)
    # - 48 GiB MemoryMax -> lane_ram_gb = 24 GiB -> 5 lanes (capped by max_lanes=12 -> 5)
    lanes_std, _ = mod.desired_concurrency(db_path, tmp_path, max_lanes=12, mem_max_mb=24576)
    lanes_heavy, _ = mod.desired_concurrency(db_path, tmp_path, max_lanes=12, mem_max_mb=49152)
    assert lanes_std == 10
    assert lanes_heavy == 5


def test_prewarm_priority_schedules_shared_foundations_before_leaf_cuts() -> None:
    mod = _load_prewarm_module()
    p_odd_base = mod.prewarm_priority_key(
        "Conjectures.OddPerfect.RedBOneOutsideHighValuation.Base", depth=0, reach=127, size_bytes=111_937
    )
    p_ember_pre = mod.prewarm_priority_key(
        "Conjectures.EmberEdisonNumberTheory.PrimeGap186Conditional.Preliminaries", depth=0, reach=11, size_bytes=606_688
    )
    p_cut_leaf = mod.prewarm_priority_key(
        "Conjectures.Cuts.Task85ed6f8b6e2169f99c82f19b", depth=0, reach=0, size_bytes=50_000
    )
    assert p_odd_base < p_ember_pre < p_cut_leaf
