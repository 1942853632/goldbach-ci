"""Unit tests for Leck independent-kernel shadow replay pinning and j/t configuration."""

from __future__ import annotations

import asyncio
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from goldbach_ci.shared.config import WorkerConfig
from goldbach_ci.shared.hashing import sha256_file
from goldbach_ci.shared.protocol import ResourceLimits
from goldbach_ci.worker import leck_shadow as shadow_mod
from goldbach_ci.worker.sandbox import ExecResult


def test_verified_bin_dir_accepts_custom_native_pins(tmp_path: Path) -> None:
    rel = tmp_path / "leck-v0.5.4-native"
    bin_dir = rel / "bin"
    bin_dir.mkdir(parents=True)
    leck_bin = bin_dir / "leck"
    worker_bin = bin_dir / "leck-worker"
    leck_bin.write_bytes(b"native-leck-binary")
    worker_bin.write_bytes(b"native-leck-worker-binary")

    pins = {
        "leck": sha256_file(leck_bin),
        "leck-worker": sha256_file(worker_bin),
    }
    assert shadow_mod._verified_bin_dir(rel, pins) == bin_dir.resolve()

    # Default official pins must reject custom native binaries
    with pytest.raises(ValueError, match="hash mismatch"):
        shadow_mod._verified_bin_dir(rel)

    # Incomplete or malformed custom pins must fail fast
    with pytest.raises(ValueError, match="Invalid leck_kernel_shadow_pins"):
        shadow_mod._verified_bin_dir(rel, {"leck": pins["leck"]})
    with pytest.raises(ValueError, match="Invalid leck_kernel_shadow_pins"):
        shadow_mod._verified_bin_dir(rel, {"leck": "not-a-sha", "leck-worker": pins["leck-worker"]})


@pytest.mark.asyncio
async def test_observe_kernel_shadow_applies_j4t4_and_custom_pins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    rel = tmp_path / "leck-v0.5.4-native"
    bin_dir = rel / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "leck").write_bytes(b"native-leck")
    (bin_dir / "leck-worker").write_bytes(b"native-worker")

    lean_bin = tmp_path / "lean" / "bin" / "lean"
    lean_bin.parent.mkdir(parents=True)
    lean_bin.write_bytes(b"fake-lean")

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / "prepared.json").write_text("{}", encoding="utf-8")
    base_dir = tmp_path / "base"
    base_dir.mkdir()

    captured: dict[str, Any] = {}

    class _FakeSandbox:
        def __init__(self, **kwargs: Any) -> None:
            captured["init"] = kwargs

        async def run(self, cmd: list[str], **kwargs: Any) -> ExecResult:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            report = {
                "targets": ["Conjectures.Test.Demo"],
                "outcome": "verified",
                "modules": [{"name": "Conjectures.Test.Demo", "state": "replayed", "replay_count": 1}],
            }
            return ExecResult(returncode=0, stdout=json.dumps(report), stderr="", wall_s=1.25, peak_mem_mb=512.0)

    fake_fcntl = types.SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=lambda _fd, _op: None)
    monkeypatch.setitem(sys.modules, "fcntl", fake_fcntl)
    monkeypatch.setattr(shadow_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(shadow_mod.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(shadow_mod.os, "open", lambda *_a, **_kw: 42)
    monkeypatch.setattr(shadow_mod.os, "close", lambda _fd: None)
    monkeypatch.setattr(shadow_mod.os, "O_NOFOLLOW", 0, raising=False)
    monkeypatch.setattr(shadow_mod, "SandboxRunner", _FakeSandbox)

    cfg = WorkerConfig(
        work_dir=str(work_dir),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(base_dir),
        sandbox="systemd",
        sandbox_user="goldbach-sandbox",
        sandbox_slice="goldbach-ci-workers.slice",
        lean_bin=str(lean_bin),
        leck_kernel_shadow_dir=str(rel),
        leck_kernel_shadow_pins={
            "leck": sha256_file(bin_dir / "leck"),
            "leck-worker": sha256_file(bin_dir / "leck-worker"),
        },
        leck_kernel_shadow_jobs=4,
        leck_kernel_shadow_threads=4,
        leck_kernel_shadow_max_cpus=16.0,
        leck_kernel_shadow_memory_mb=16384,
        leck_kernel_shadow_timeout_s=120,
    )
    limits = ResourceLimits(cpus=8.0, memory_mb=65536, compile_timeout_s=600, replay_timeout_s=600)

    with caplog.at_level("INFO", logger=shadow_mod.LOG.name):
        await shadow_mod.observe_kernel_shadow(
            cfg=cfg,
            work_dir=work_dir,
            base_dir=base_dir,
            limits=limits,
            module="Conjectures.Test.Demo",
            job_id="job_shadow_test",
            stop_event=asyncio.Event(),
            formal_replay_ms=9876,
        )

    assert "-j4" in captured["cmd"]
    assert "-t4" in captured["cmd"]
    assert captured["kwargs"]["env"]["LECK_KERNEL"] == "independent"
    assert captured["kwargs"]["env"]["LEAN_NUM_THREADS"] == "4"
    assert captured["kwargs"]["cpus_override"] == 16.0
    assert captured["kwargs"]["memory_mb_override"] == 16384
    assert captured["kwargs"]["timeout_s"] == 120
    assert any(
        "profile=4j4t" in rec.message and "formal_replay_ms=9876" in rec.message and "replay=verified" in rec.message
        for rec in caplog.records
    )
