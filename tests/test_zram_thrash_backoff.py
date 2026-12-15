"""Unit tests for cgroup v2 PSI + Swap ZRAM thrash backoff and 1j thrash abort."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from goldbach_ci.shared.config import WorkerConfig
from goldbach_ci.shared.protocol import ResourceLimits
from goldbach_ci.worker import sandbox as sandbox_mod
from goldbach_ci.worker.compiler import DagCompiler
from goldbach_ci.worker.sandbox import ExecResult, PoolMemoryPressure, SandboxRunner, _parse_cgroup_psi


class _ThrashFakeSandbox:
    """Controllable async sandbox double supporting cooperative step_cancel abort."""

    def __init__(self, handler: Any, *, sandbox_swap_mb: int = 32768) -> None:
        self.handler = handler
        self.sandbox_swap_mb = sandbox_swap_mb
        self.calls: list[dict[str, Any]] = []
        self.active: int = 0

    async def run(
        self,
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        limits: ResourceLimits,
        timeout_s: float,
        readonly_paths: list[Path] | None = None,
        readwrite_paths: list[Path] | None = None,
        cancel_event: asyncio.Event | None = None,
        cpus_override: float | None = None,
        memory_mb_override: int | None = None,
    ) -> ExecResult:
        olean_path = Path(cmd[cmd.index("-o") + 1])
        src_path = Path(cmd[-1])
        threads = int(env.get("LEAN_NUM_THREADS", "1"))
        self.active += 1
        rec = {
            "src": src_path.stem,
            "olean": olean_path,
            "threads": threads,
            "active_concurrency": self.active,
        }
        self.calls.append(rec)
        try:
            return await self.handler(rec, cancel_event)
        finally:
            self.active -= 1


def _setup_sources(tmp_path: Path, modules: list[str]) -> tuple[Path, Path]:
    src_root = tmp_path / "src"
    out_root = tmp_path / "out"
    for mod in modules:
        p = src_root / Path(*mod.split(".")).with_suffix(".lean")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"-- {mod}\n", encoding="utf-8")
    out_root.mkdir(parents=True, exist_ok=True)
    return src_root, out_root


async def _sleep_or_cancel(seconds: float, cancel_event: asyncio.Event | None) -> bool:
    """Sleep up to `seconds`; returns True if cancelled early."""
    if cancel_event is None:
        await asyncio.sleep(seconds)
        return False
    if cancel_event.is_set():
        return True
    try:
        await asyncio.wait_for(cancel_event.wait(), timeout=seconds)
        return True
    except TimeoutError:
        return False


def test_parse_cgroup_psi_and_sample_pool_pressure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample_text = (
        "some avg10=12.50 avg60=24.75 avg300=11.10 total=3930631987\n"
        "full avg10=8.00 avg60=18.25 avg300=9.40 total=3930049389\n"
    )
    assert _parse_cgroup_psi(sample_text) == (12.5, 24.75, 18.25)
    assert _parse_cgroup_psi("") is None
    assert _parse_cgroup_psi("garbage line\n") is None

    # Mock per-worker pool cgroup v2 directory
    cg_dir = tmp_path / "goldbach-ci-workers-grh_2.slice"
    cg_dir.mkdir()
    (cg_dir / "memory.current").write_text(str(32 * 1024 * 1024 * 1024) + "\n", encoding="ascii")
    (cg_dir / "memory.swap.current").write_text(str(20 * 1024 * 1024 * 1024) + "\n", encoding="ascii")
    (cg_dir / "memory.pressure").write_text(sample_text, encoding="ascii")

    monkeypatch.setattr(sandbox_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(sandbox_mod, "_slice_cgroup_dir", lambda name: cg_dir if "grh_2" in name else tmp_path / "missing")

    # Isolated per-worker pool_slice reads exact metrics
    runner = SandboxRunner(
        mode="systemd",
        sandbox_slice="goldbach-ci-workers.slice",
        sandbox_swap_mb=32768,
        worker_id="grh-2",
    )
    p = runner.sample_pool_pressure()
    assert p is not None
    assert p.ram_mb == 32768.0
    assert p.swap_mb == 20480.0
    assert p.psi_some_avg10 == 12.5
    assert p.psi_some_avg60 == 24.75
    assert p.psi_full_avg60 == 18.25

    # Without worker_id (no isolated pool_slice), must NEVER read shared host slice
    shared_only = SandboxRunner(
        mode="systemd",
        sandbox_slice="goldbach-ci-workers.slice",
        sandbox_swap_mb=32768,
        worker_id="",
    )
    assert shared_only.sample_pool_pressure() is None


def test_worker_config_thrash_defaults_and_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = WorkerConfig()
    assert cfg.thrash_watch_enabled is True
    assert cfg.thrash_swap_mb == 16384
    assert cfg.thrash_psi_some_avg60 == 15.0
    assert cfg.thrash_backoff_sustain_s == 120.0
    assert cfg.thrash_abort_sustain_s == 300.0

    monkeypatch.setenv("CI_WORKER_THRASH_WATCH_ENABLED", "false")
    monkeypatch.setenv("CI_WORKER_THRASH_SWAP_MB", "12288")
    monkeypatch.setenv("CI_WORKER_THRASH_PSI_SOME_AVG60", "22.5")
    monkeypatch.setenv("CI_WORKER_THRASH_BACKOFF_SUSTAIN_S", "90")
    monkeypatch.setenv("CI_WORKER_THRASH_ABORT_SUSTAIN_S", "240")
    loaded = WorkerConfig.load()
    assert loaded.thrash_watch_enabled is False
    assert loaded.thrash_swap_mb == 12288
    assert loaded.thrash_psi_some_avg60 == 22.5
    assert loaded.thrash_backoff_sustain_s == 90.0
    assert loaded.thrash_abort_sustain_s == 240.0


@pytest.mark.asyncio
async def test_cold_swap_residue_with_low_psi_never_triggers_backoff_or_abort(tmp_path: Path) -> None:
    """High static ZRAM occupancy (~28 GiB) with ~0.2% PSI is harmless cold pages and must NEVER trigger."""
    dag = {"Conjectures.Test.A": [], "Conjectures.Test.B": []}
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        cancelled = await _sleep_or_cancel(0.12, cancel_event)
        assert not cancelled, "cold swap residue must not cancel healthy compile"
        rec["olean"].write_bytes(b"ok")
        return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.12, peak_mem_mb=2048.0)

    sandbox = _ThrashFakeSandbox(handler, sandbox_swap_mb=32768)
    compiler = DagCompiler(
        sandbox=sandbox,  # type: ignore[arg-type]
        lean_bin="lean",
        max_parallel=4,
        thrash_poll_interval_s=0.01,
        thrash_swap_mb=16384,
        thrash_psi_some_avg60=15.0,
        thrash_backoff_sustain_s=0.04,
        thrash_abort_sustain_s=0.06,
        thrash_sampler=lambda: PoolMemoryPressure(ram_mb=12000.0, swap_mb=28000.0, psi_some_avg60=0.2),
    )
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=logs.append,
    )
    assert res.ok is True
    assert res.backoff_steps == 0
    assert not any("ZRAM-THRASH" in line for line in logs)


@pytest.mark.asyncio
async def test_brief_memory_spike_resets_timer_without_false_trigger(tmp_path: Path) -> None:
    """Short ZRAM+PSI spikes shorter than sustain window reset cleanly so ZRAM remains a spike airbag."""
    dag = {"Conjectures.Test.A": [], "Conjectures.Test.B": []}
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []
    tick = 0

    def sampler() -> PoolMemoryPressure:
        nonlocal tick
        tick += 1
        # Spike for 2 ticks (~20ms), then drop PSI to 0.5% for 2 ticks — never sustains 80ms!
        if tick % 4 in (1, 2):
            return PoolMemoryPressure(ram_mb=46000.0, swap_mb=24000.0, psi_some_avg60=42.0)
        return PoolMemoryPressure(ram_mb=32000.0, swap_mb=24000.0, psi_some_avg60=0.5)

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        cancelled = await _sleep_or_cancel(0.14, cancel_event)
        assert not cancelled, "transient spike must not trigger thrash backoff"
        rec["olean"].write_bytes(b"ok")
        return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.14, peak_mem_mb=4096.0)

    sandbox = _ThrashFakeSandbox(handler, sandbox_swap_mb=32768)
    compiler = DagCompiler(
        sandbox=sandbox,  # type: ignore[arg-type]
        lean_bin="lean",
        max_parallel=4,
        thrash_poll_interval_s=0.01,
        thrash_swap_mb=16384,
        thrash_psi_some_avg60=15.0,
        thrash_backoff_sustain_s=0.08,
        thrash_abort_sustain_s=0.12,
        thrash_sampler=sampler,
    )
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=logs.append,
    )
    assert res.ok is True
    assert res.backoff_steps == 0
    assert not any("ZRAM-THRASH" in line for line in logs)


@pytest.mark.asyncio
async def test_sustained_multi_job_thrash_triggers_backoff_and_preserves_progress(tmp_path: Path) -> None:
    """Sustained ZRAM thrashing at 4j steps down to 2j, preserves already-compiled M1, and succeeds."""
    dag = {
        "Conjectures.Test.M1": [],
        "Conjectures.Test.M2": [],
        "Conjectures.Test.M3": [],
        "Conjectures.Test.M4": [],
    }
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []
    compile_counts: dict[str, int] = {}

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        name = rec["src"]
        compile_counts[name] = compile_counts.get(name, 0) + 1
        # M1 finishes immediately so we verify its .olean progress is preserved across ZRAM-THRASH-BACKOFF!
        if name == "M1":
            rec["olean"].write_bytes(b"olean-M1")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.005, peak_mem_mb=1024.0)
        # Let sibling tasks enter handler concurrently before checking concurrency
        await asyncio.sleep(0.015)
        # Remaining 3 modules thrash together when active > 2, but succeed quickly once stepped down to <= 2!
        if sandbox.active > 2:
            cancelled = await _sleep_or_cancel(1.0, cancel_event)
            if cancelled:
                return ExecResult(returncode=137, stdout="", stderr="", wall_s=0.06, peak_mem_mb=18000.0, cancelled=True)
        await asyncio.sleep(0.01)
        rec["olean"].write_bytes(f"olean-{name}".encode())
        return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=12000.0)

    sandbox = _ThrashFakeSandbox(handler, sandbox_swap_mb=32768)

    def sampler() -> PoolMemoryPressure:
        if sandbox.active > 2:
            return PoolMemoryPressure(ram_mb=47000.0, swap_mb=22528.0, psi_some_avg60=38.4)
        return PoolMemoryPressure(ram_mb=24000.0, swap_mb=1024.0, psi_some_avg60=0.1)

    compiler = DagCompiler(
        sandbox=sandbox,  # type: ignore[arg-type]
        lean_bin="lean",
        max_parallel=4,
        thrash_poll_interval_s=0.01,
        thrash_swap_mb=16384,
        thrash_psi_some_avg60=15.0,
        thrash_backoff_sustain_s=0.04,
        thrash_abort_sustain_s=0.20,
        thrash_sampler=sampler,
    )
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=logs.append,
    )
    assert res.ok is True
    assert set(res.compiled.keys()) == set(dag.keys())
    assert compile_counts["M1"] == 1
    assert res.backoff_steps >= 1
    assert any("[ZRAM-THRASH-BACKOFF]" in line for line in logs)
    assert res.peak_swap_mb >= 22528.0


@pytest.mark.asyncio
async def test_sustained_1j_thrash_aborts_with_actionable_diagnostic(tmp_path: Path) -> None:
    """When a single module thrashes ZRAM continuously with 0 completions, abort cleanly after abort_sustain_s."""
    dag = {
        "Conjectures.Test.Ok": [],
        "Conjectures.Test.Monster": ["Conjectures.Test.Ok"],
        "Conjectures.Test.Tail1": ["Conjectures.Test.Monster"],
        "Conjectures.Test.Tail2": ["Conjectures.Test.Monster"],
    }
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []
    monster_runs = 0

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        nonlocal monster_runs
        if rec["src"] == "Ok":
            rec["olean"].write_bytes(b"ok")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.005, peak_mem_mb=512.0)
        monster_runs += 1
        cancelled = await _sleep_or_cancel(2.0, cancel_event)
        return ExecResult(
            returncode=137 if cancelled else 0,
            stdout="",
            stderr="",
            wall_s=0.1,
            peak_mem_mb=50000.0,
            cancelled=cancelled,
        )

    sandbox = _ThrashFakeSandbox(handler, sandbox_swap_mb=32768)

    def sampler() -> PoolMemoryPressure:
        return PoolMemoryPressure(ram_mb=48128.0, swap_mb=26624.0, psi_some_avg60=28.5)

    compiler = DagCompiler(
        sandbox=sandbox,  # type: ignore[arg-type]
        lean_bin="lean",
        max_parallel=4,
        thrash_poll_interval_s=0.01,
        thrash_swap_mb=16384,
        thrash_psi_some_avg60=15.0,
        thrash_backoff_sustain_s=0.02,
        thrash_abort_sustain_s=0.06,
        thrash_sampler=sampler,
    )
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=logs.append,
    )
    assert res.ok is False
    assert res.error_code == "oom_killed"
    assert "Conjectures.Test.Monster" in res.diagnostic
    assert "PSI some avg60=28.5%" in res.diagnostic
    assert "ZRAM" in res.diagnostic
    # Monster runs alone (active=1) even though Tail1/Tail2 wait on it -> must NOT pointlessly restart at 4j/2j/1j!
    assert monster_runs == 1
    assert "Conjectures.Test.Ok" in res.compiled
    assert any("[FAIL] ZRAM-THRASH" in line for line in logs)

    # Dependency phase must report dep_compile_oom (so Master marks error, not rejected!)
    dep_res = await compiler.compile_dag(
        dag={"Conjectures.Test.Monster": []},
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=lambda _: None,
        is_dependency_phase=True,
    )
    assert dep_res.ok is False
    assert dep_res.error_code == "dep_compile_oom"


@pytest.mark.asyncio
async def test_1j_steady_module_progress_resets_thrash_abort_timer(tmp_path: Path) -> None:
    """Even under high swap+PSI at 1j/1t, steady module completions reset the abort timer and finish cleanly."""
    dag = {
        "Conjectures.Test.S1": [],
        "Conjectures.Test.S2": ["Conjectures.Test.S1"],
        "Conjectures.Test.S3": ["Conjectures.Test.S2"],
    }
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        # Each module takes 0.035s (< abort_sustain_s=0.08s), total 0.105s (> 0.08s)
        cancelled = await _sleep_or_cancel(0.035, cancel_event)
        assert not cancelled, "steady module progress should reset thrash abort timer"
        rec["olean"].write_bytes(b"ok")
        return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.035, peak_mem_mb=30000.0)

    sandbox = _ThrashFakeSandbox(handler, sandbox_swap_mb=32768)
    compiler = DagCompiler(
        sandbox=sandbox,  # type: ignore[arg-type]
        lean_bin="lean",
        max_parallel=1,
        thrash_poll_interval_s=0.01,
        thrash_swap_mb=16384,
        thrash_psi_some_avg60=15.0,
        thrash_backoff_sustain_s=0.02,
        thrash_abort_sustain_s=0.08,
        thrash_sampler=lambda: PoolMemoryPressure(ram_mb=48000.0, swap_mb=24000.0, psi_some_avg60=25.0),
    )
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=lambda _: None,
    )
    assert res.ok is True
    assert set(res.compiled.keys()) == set(dag.keys())
