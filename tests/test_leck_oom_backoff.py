"""Unit tests for LeckRunner module-parallel replay and OOM backoff ladder."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from goldbach_ci.shared.protocol import ResourceLimits, Verdict
from goldbach_ci.worker.leck_runner import LeckRunner, build_leck_ladder
from goldbach_ci.worker.sandbox import ExecResult


class FakeLeckSandbox:
    """Controllable sandbox double for `leck match` invocations."""

    def __init__(self, handler: Any, *, mode: str = "systemd") -> None:
        self.handler = handler
        self.mode = mode
        self.calls: list[dict[str, Any]] = []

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
        j_flag = [a for a in cmd if a.startswith("-j")][0]
        t_flag = [a for a in cmd if a.startswith("-t")][0]
        rec = {
            "cmd": list(cmd),
            "j": int(j_flag[2:]),
            "t": int(t_flag[2:]),
            "lean_num_threads": int(env.get("LEAN_NUM_THREADS", "1")),
            "timeout_s": timeout_s,
        }
        self.calls.append(rec)
        return await self.handler(rec)


def _setup_fake_submission(tmp_path: Path, modules: list[str]) -> tuple[Path, Path, Path, Path, Path]:
    work_dir = tmp_path / "work"
    out_root = tmp_path / "out"
    base_dir = tmp_path / "base"
    store_dir = tmp_path / "leck_store"
    for d in (work_dir, out_root, base_dir, store_dir):
        d.mkdir(parents=True, exist_ok=True)
    for mod in modules:
        olean = out_root / Path(*mod.split(".")).with_suffix(".olean")
        olean.parent.mkdir(parents=True, exist_ok=True)
        olean.write_bytes(b"fake-olean")
    entry = work_dir / Path(*modules[-1].split(".")).with_suffix(".lean")
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text("import Mathlib\ntheorem T : True := trivial\n", encoding="utf-8")
    return work_dir, out_root, base_dir, store_dir, entry


def test_build_leck_ladder_clamps_and_adapts_to_compile_pressure() -> None:
    # Balanced 63-module tree with moderate compile peak -> full 4j1t -> 2j1t -> 1j1t
    assert build_leck_ladder(module_count=63, max_cpus=16.0, memory_mb=65536, compile_peak_mem_mb=20000.0) == [
        (4, 1),
        (2, 1),
        (1, 1),
    ]
    # Single-module proof -> never spawns idle workers
    assert build_leck_ladder(module_count=1, max_cpus=16.0, memory_mb=65536) == [(1, 1)]
    # Two-module proof -> starts at 2j1t
    assert build_leck_ladder(module_count=2, max_cpus=16.0, memory_mb=65536) == [(2, 1), (1, 1)]
    # Heavy compile peak (>= 55% RAM, e.g. 40 GiB / 64 GiB) -> skips 4j1t, starts at 2j1t
    assert build_leck_ladder(module_count=63, max_cpus=16.0, memory_mb=65536, compile_peak_mem_mb=41000.0) == [
        (2, 1),
        (1, 1),
    ]
    # Compilation already had OOM backoffs -> skips top rung
    assert build_leck_ladder(module_count=63, max_cpus=16.0, memory_mb=65536, compile_backoff_steps=1) == [
        (2, 1),
        (1, 1),
    ]
    # Extreme compile peak (>= 80% RAM) -> directly 1j1t
    assert build_leck_ladder(module_count=63, max_cpus=16.0, memory_mb=65536, compile_peak_mem_mb=55000.0) == [
        (1, 1),
    ]


def test_leck_runner_backs_off_on_oom_and_succeeds(tmp_path: Path) -> None:
    mods = [f"Conjectures.Cuts.TaskDemo.Part{i}" for i in range(1, 6)] + ["Conjectures.Cuts.TaskDemo"]
    work_dir, out_root, base_dir, store_dir, entry = _setup_fake_submission(tmp_path, mods)

    async def handler(rec: dict[str, Any]) -> ExecResult:
        if rec["j"] == 4:
            return ExecResult(
                returncode=137,
                stdout="",
                stderr="killed",
                wall_s=12.5,
                peak_mem_mb=64000.0,
                peak_ram_mb=48000.0,
                peak_swap_mb=16000.0,
                oom_killed=True,
            )
        if rec["j"] == 2:
            # Simulate Lean allocator OOM diagnostic even when cgroup oom_killed=False
            return ExecResult(
                returncode=2,
                stdout="",
                stderr="terminate called after throwing an instance of 'std::bad_alloc'",
                wall_s=8.0,
                peak_mem_mb=61000.0,
                oom_killed=False,
            )
        return ExecResult(
            returncode=0,
            stdout=json.dumps({
                "module_outcome": "verified",
                "matches_goal": True,
                "code": "matched",
                "axioms": ["propext", "Classical.choice", "Quot.sound"],
                "rests_on": [],
            }),
            stderr="",
            wall_s=5.0,
            peak_mem_mb=32000.0,
        )

    sb = FakeLeckSandbox(handler)
    runner = LeckRunner(sandbox=sb, lean_bin="lean", leck_bin="leck", leck_worker_bin="leck-worker")  # type: ignore[arg-type]
    logs: list[str] = []
    stages: list[str] = []

    out = asyncio.run(
        runner.verify_submission(
            kind="verify_proof",
            module=mods[-1],
            entry_file=entry,
            statement_text="True",
            work_dir=work_dir,
            out_root=out_root,
            base_dir=base_dir,
            leck_store_dir=store_dir,
            files_sha256={f"lean/{mods[-1].replace('.', '/')}.lean": "a" * 64},
            limits=ResourceLimits(cpus=16.0, memory_mb=65536, compile_timeout_s=600, replay_timeout_s=600),
            log_fn=logs.append,
            compiled_modules=mods,
            submission_module_count=len(mods),
            stage_fn=stages.append,
        )
    )

    assert out.verdict == Verdict.ACCEPTED
    assert out.backoff_steps == 2
    assert out.final_profile == (1, 1)
    assert out.peak_mem_mb == 64000.0
    assert [(c["j"], c["t"], c["lean_num_threads"]) for c in sb.calls] == [(4, 1, 1), (2, 1, 1), (1, 1, 1)]
    assert stages == [
        "hashing 6 modules for leck",
        "leck kernel replay (4j/1t)",
        "leck kernel replay (2j/1t, backoff #1)",
        "leck kernel replay (1j/1t, backoff #2)",
    ]


def test_leck_runner_rejects_oom_on_final_rung(tmp_path: Path) -> None:
    mods = ["Conjectures.Cuts.TaskSingle"]
    work_dir, out_root, base_dir, store_dir, entry = _setup_fake_submission(tmp_path, mods)

    async def handler(_rec: dict[str, Any]) -> ExecResult:
        return ExecResult(returncode=137, stdout="", stderr="", wall_s=3.0, peak_mem_mb=65000.0, oom_killed=True)

    sb = FakeLeckSandbox(handler)
    runner = LeckRunner(sandbox=sb, lean_bin="lean", leck_bin="leck", leck_worker_bin="leck-worker")  # type: ignore[arg-type]
    out = asyncio.run(
        runner.verify_submission(
            kind="verify_proof",
            module=mods[0],
            entry_file=entry,
            statement_text="True",
            work_dir=work_dir,
            out_root=out_root,
            base_dir=base_dir,
            leck_store_dir=store_dir,
            files_sha256={"lean/Conjectures/Cuts/TaskSingle.lean": "b" * 64},
            limits=ResourceLimits(cpus=16.0, memory_mb=65536, compile_timeout_s=600, replay_timeout_s=600),
            log_fn=lambda _: None,
            compiled_modules=mods,
            submission_module_count=1,
        )
    )
    assert out.verdict == Verdict.REJECTED
    assert out.error_code == "oom_killed"
    assert out.backoff_steps == 0
    assert len(sb.calls) == 1


def test_leck_progress_tracker_formats_per_module_logs_and_in_flight() -> None:
    """Progress tracker folds cached reused deps, logs per-module breakdown + RSS/mem, and tracks in-flight modules."""
    from goldbach_ci.worker.leck_runner import (
        LECK_PROGRESS_PREFIX,
        _LeckProgressTracker,
        strip_leck_progress_lines,
    )
    from goldbach_ci.worker.sandbox import LiveSandboxUsage

    class _FakeLiveSandbox:
        def get_live_usage_detail(self) -> LiveSandboxUsage:
            return LiveSandboxUsage(
                cpu_cores=2.0,
                mem_mb=18.4 * 1024,
                ram_mb=14.2 * 1024,
                swap_mb=4.2 * 1024,
                peak_mem_mb=20.0 * 1024,
                active_count=1,
            )

    logs: list[str] = []
    stages: list[str] = []
    tracker = _LeckProgressTracker(
        eff_j=4,
        eff_t=1,
        expected_replay_total=2,
        log_fn=logs.append,
        stage_fn=stages.append,
        sandbox=_FakeLiveSandbox(),  # type: ignore[arg-type]
    )

    # 3 cached deps reused -> folded silently until first real replay starts
    for idx in range(3):
        tracker.handle_stderr_line(
            LECK_PROGRESS_PREFIX
            + json.dumps({"event": "module_done", "module": f"Conjectures.Dep{idx}", "state": "reused", "duration_ms": 1})
        )
    assert logs == []

    # First submission module starts & finishes
    tracker.handle_stderr_line(
        LECK_PROGRESS_PREFIX
        + json.dumps(
            {
                "event": "module_start",
                "lane": 0,
                "module": "Conjectures.Cuts.Orb01",
                "target": False,
                "olean_bytes": 18 * 1024 * 1024,
            }
        )
    )
    assert len(logs) == 1 and "Reused 3 cached dependency modules" in logs[0]
    assert "Conjectures.Cuts.Orb01" in tracker.format_in_flight()

    tracker.handle_stderr_line(
        LECK_PROGRESS_PREFIX
        + json.dumps(
            {
                "event": "module_done",
                "lane": 0,
                "module": "Conjectures.Cuts.Orb01",
                "target": False,
                "state": "replayed",
                "duration_ms": 14820,
                "restore_ms": 310,
                "read_ms": 40,
                "replay_ms": 14350,
                "save_ms": 160,
                "declarations": 42,
                "olean_bytes": 18 * 1024 * 1024,
                "worker_rss_bytes": int(6.82 * 1024**3),
            }
        )
    )
    assert len(logs) == 2
    assert "[LECK 1/2] OK   Conjectures.Cuts.Orb01  (4j/1t)" in logs[1]
    assert "wall=14.82s (imp=0.31s kernel=14.35s save=0.16s)" in logs[1]
    assert "decls=42" in logs[1]
    assert "olean=18.00MiB" in logs[1]
    assert "rss=6.82GiB" in logs[1]
    assert "ram=14.20+zram=4.20" in logs[1]
    assert stages[-1] == "replaying 1/2 (4j/1t) · Orb01"
    assert tracker.format_in_flight() == ""

    # Second module starts and stays in-flight (simulating timeout/OOM)
    tracker.handle_stderr_line(
        LECK_PROGRESS_PREFIX
        + json.dumps(
            {
                "event": "module_start",
                "lane": 1,
                "module": "Conjectures.Cuts.Orb02",
                "target": True,
                "olean_bytes": 120 * 1024 * 1024,
            }
        )
    )
    assert "Conjectures.Cuts.Orb02" in tracker.format_in_flight()
    assert "120.0MiB" in tracker.format_in_flight()

    # strip_leck_progress_lines preserves real stderr while dropping progress lines
    cleaned = strip_leck_progress_lines(f"{LECK_PROGRESS_PREFIX}{{\"event\":\"plan\"}}\nactual error line\n")
    assert cleaned == "actual error line"


def test_sandbox_streams_stderr_lines_and_large_stdout(tmp_path: Path) -> None:
    """SandboxRunner.run() streams stderr line-by-line without failing on >64 KiB single-line stdout."""
    import sys

    from goldbach_ci.worker.sandbox import SandboxRunner

    sb = SandboxRunner(mode="subprocess")
    seen: list[str] = []
    script = (
        "import sys; "
        "sys.stderr.write('@leck-progress {\"event\":\"plan\"}\\n'); sys.stderr.flush(); "
        "sys.stderr.write('@leck-progress {\"event\":\"module_done\"}\\n'); sys.stderr.flush(); "
        "sys.stdout.write('{\"big\":\"' + ('x' * 150000) + '\"}\\n'); sys.stdout.flush()"
    )
    res = asyncio.run(
        sb.run(
            [sys.executable, "-c", script],
            cwd=tmp_path,
            env={},
            limits=ResourceLimits(cpus=1.0, memory_mb=1024, compile_timeout_s=60, replay_timeout_s=60),
            timeout_s=10.0,
            on_stderr_line=seen.append,
        )
    )
    assert res.returncode == 0
    assert len(seen) == 2
    assert seen[0].startswith("@leck-progress ")
    assert len(res.stdout) > 150000


@pytest.mark.parametrize(
    ("returncode", "stderr", "expected_verdict", "expected_code"),
    [
        (
            1,
            "Failed to start transient service unit: Unit gbci-job-1.service already exists.",
            Verdict.ERROR,
            "sandbox_launch_failed",
        ),
        (226, "Failed at step NAMESPACE", Verdict.ERROR, "sandbox_launch_failed"),
        (1, "leck: replay failed", Verdict.REJECTED, "leck_failed"),
    ],
)
def test_leck_runner_launch_failure_is_error(
    tmp_path: Path,
    returncode: int,
    stderr: str,
    expected_verdict: Verdict,
    expected_code: str,
) -> None:
    mods = ["Conjectures.Cuts.TaskSingle"]
    work_dir, out_root, base_dir, store_dir, entry = _setup_fake_submission(tmp_path, mods)

    async def handler(_rec: dict[str, Any]) -> ExecResult:
        return ExecResult(returncode=returncode, stdout="", stderr=stderr, wall_s=0.1, peak_mem_mb=100.0)

    runner = LeckRunner(
        sandbox=FakeLeckSandbox(handler, mode="systemd"),  # type: ignore[arg-type]
        lean_bin="lean",
        leck_bin="leck",
        leck_worker_bin="leck-worker",
    )
    out = asyncio.run(
        runner.verify_submission(
            kind="verify_proof",
            module=mods[0],
            entry_file=entry,
            statement_text="True",
            work_dir=work_dir,
            out_root=out_root,
            base_dir=base_dir,
            leck_store_dir=store_dir,
            files_sha256={"lean/Conjectures/Cuts/TaskSingle.lean": "b" * 64},
            limits=ResourceLimits(cpus=16.0, memory_mb=65536, compile_timeout_s=600, replay_timeout_s=600),
            log_fn=lambda _: None,
            compiled_modules=mods,
            submission_module_count=1,
        )
    )
    assert out.verdict == expected_verdict
    assert out.error_code == expected_code
