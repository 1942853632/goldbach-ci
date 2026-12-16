"""Unit tests for DagCompiler adaptive OOM concurrency backoff (8j1t -> 4j1t -> 2j1t -> 1j1t)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from goldbach_ci.shared.protocol import ResourceLimits
from goldbach_ci.worker.compiler import DagCompiler, build_effective_ladder
from goldbach_ci.worker.sandbox import ExecResult


class FakeSandbox:
    """Controllable sandbox double that records (cmd, env, cpus, mem, active_count) and simulates OOM/errors."""

    def __init__(self, handler: Any, *, sandbox_swap_mb: int = 0, mode: str = "systemd") -> None:
        self.handler = handler
        self.sandbox_swap_mb = sandbox_swap_mb
        self.mode = mode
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
            "j_flag": [a for a in cmd if a.startswith("-j")][0],
            "cpus_override": cpus_override,
            "memory_mb_override": memory_mb_override,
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


def test_build_effective_ladder_clamps_and_deduplicates() -> None:
    # 8C GRH -> 8j/1t -> 4j/1t -> 2j/1t -> 1j/1t
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0) == [
        (8, 1),
        (4, 1),
        (2, 1),
        (1, 1),
    ]
    assert build_effective_ladder(max_parallel=8, max_cpus=16.0) == [
        (8, 1),
        (4, 1),
        (2, 1),
        (1, 1),
    ]
    assert build_effective_ladder(max_parallel=4, max_cpus=4.0) == [
        (4, 1),
        (2, 1),
        (1, 1),
    ]
    assert build_effective_ladder(max_parallel=4, max_cpus=12.0) == [
        (4, 1),
        (2, 1),
        (1, 1),
    ]
    assert build_effective_ladder(max_parallel=4, max_cpus=2.0) == [
        (2, 1),
        (1, 1),
    ]
    assert build_effective_ladder(max_parallel=1, max_cpus=1.0) == [(1, 1)]

    # Explicit user compile_profile tiers cap both starting rung and AIMD step-up ceiling
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="8j1t") == [
        (8, 1), (4, 1), (2, 1), (1, 1),
    ]
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="4j1t") == [
        (4, 1), (2, 1), (1, 1),
    ]
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="2j1t") == [
        (2, 1), (1, 1),
    ]
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="1j1t") == [(1, 1)]
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="auto") == [
        (8, 1), (4, 1), (2, 1), (1, 1),
    ]
    # Legacy 2t profiles gracefully normalize onto the corresponding 1t job-level tier
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="8j2t") == [
        (8, 1), (4, 1), (2, 1), (1, 1),
    ]
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="4j2t") == [
        (4, 1), (2, 1), (1, 1),
    ]
    assert build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile="2j2t") == [
        (2, 1), (1, 1),
    ]
    # 4t / unknown profiles remain rejected
    for removed in ("8j4t", "4j4t", "6j1t"):
        with pytest.raises(ValueError, match="invalid compile_profile"):
            build_effective_ladder(max_parallel=8, max_cpus=8.0, compile_profile=removed)


@pytest.mark.asyncio
async def test_adaptive_oom_backoff_preserves_progress_across_all_rungs(tmp_path: Path) -> None:
    # 4 independent helpers + 1 root module => exercises full 4j4t -> 2j4t -> 2j2t -> 1j2t -> 1j1t ladder!
    dag = {
        "Conjectures.Test.M1": [],
        "Conjectures.Test.M2": [],
        "Conjectures.Test.M3": [],
        "Conjectures.Test.M4": [],
        "Conjectures.Test.Root": [
            "Conjectures.Test.M1",
            "Conjectures.Test.M2",
            "Conjectures.Test.M3",
            "Conjectures.Test.M4",
        ],
    }
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=16384, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []
    compile_counts: dict[str, int] = {}

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        name = rec["src"]
        threads = rec["threads"]
        # Shared pool: every process gets full limits.memory_mb (16384), while active concurrency competes for the pool!
        assert rec["memory_mb_override"] == 16384
        compile_counts[name] = compile_counts.get(name, 0) + 1

        # M1 succeeds immediately on 4j 1t -> MUST NEVER be recompiled!
        if name == "M1":
            await asyncio.sleep(0.005)
            rec["olean"].write_bytes(b"olean-M1")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=1024.0, peak_ram_mb=1024.0)

        # M2 + siblings blow shared pool at 4j 1t (active >= 3), succeeds on 2j 1t (active <= 2)
        if name == "M2":
            await asyncio.sleep(0.015)
            if rec["active_concurrency"] > 2:
                rec["olean"].write_bytes(b"corrupt-partial")
                return ExecResult(
                    returncode=137,
                    stdout="",
                    stderr="",
                    wall_s=0.02,
                    peak_mem_mb=18432.0,
                    peak_ram_mb=12288.0,
                    peak_swap_mb=6144.0,
                    oom_killed=True,
                )
            rec["olean"].write_bytes(b"olean-M2")
            return ExecResult(
                returncode=0,
                stdout="",
                stderr="",
                wall_s=0.01,
                peak_mem_mb=10240.0,
                peak_ram_mb=8192.0,
                peak_swap_mb=2048.0,
            )

        # M3 succeeds on 2j 1t (active <= 2)
        if name == "M3":
            await asyncio.sleep(0.03)
            if rec["active_concurrency"] > 2:
                return ExecResult(returncode=137, stdout="", stderr="", wall_s=0.02, peak_mem_mb=16384.0, oom_killed=True)
            rec["olean"].write_bytes(b"olean-M3")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=6000.0)

        # M4 + sibling blow shared pool at 2j 1t (active >= 2), succeeds alone on 1j 1t
        if name == "M4":
            await asyncio.sleep(0.02)
            if rec["active_concurrency"] > 1:
                return ExecResult(returncode=137, stdout="", stderr="", wall_s=0.02, peak_mem_mb=16384.0, oom_killed=True)
            rec["olean"].write_bytes(b"olean-M4")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=10000.0)

        # Root needs 1j 1t
        if name == "Root":
            if threads > 1:
                return ExecResult(returncode=137, stdout="", stderr="", wall_s=0.02, peak_mem_mb=16384.0, oom_killed=True)
            rec["olean"].write_bytes(b"olean-Root")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=12000.0)

        raise AssertionError(f"Unexpected module {name}")

    sandbox = FakeSandbox(handler, sandbox_swap_mb=16384)
    compiler = DagCompiler(sandbox=sandbox, lean_bin="lean", max_parallel=4)  # type: ignore[arg-type]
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
    # M1 compiled once on 4j 1t and NEVER recompiled across 2 backoff steps (4j1t -> 2j1t -> 1j1t)!
    assert compile_counts["M1"] == 1
    assert res.backoff_steps == 2
    assert res.final_profile == (1, 1)
    assert any("[OOM-BACKOFF]" in line for line in logs)
    assert any("ram=8.00+zram=2.00" in line for line in logs)
    assert any("shared pool=16384MiB+16384MiB zram" in line for line in logs)
    assert all(c["j_flag"] == f"-j{c['threads']}" for c in sandbox.calls)


@pytest.mark.asyncio
async def test_oom_at_final_1j1t_rejects_with_oom_killed(tmp_path: Path) -> None:
    dag = {
        "Conjectures.Test.Ok": [],
        "Conjectures.Test.Huge": ["Conjectures.Test.Ok"],
    }
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=16384, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        if rec["src"] == "Ok":
            rec["olean"].write_bytes(b"ok")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=500.0)
        return ExecResult(returncode=137, stdout="", stderr="", wall_s=0.01, peak_mem_mb=16384.0, oom_killed=True)

    sandbox = FakeSandbox(handler)
    compiler = DagCompiler(sandbox=sandbox, lean_bin="lean", max_parallel=4)  # type: ignore[arg-type]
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
    assert "1j 1t" in res.diagnostic
    # Already-compiled Ok module is preserved in result!
    assert "Conjectures.Test.Ok" in res.compiled
    assert "Conjectures.Test.Huge" not in res.compiled
    # Huge is single remaining module on a pure-1t ladder => jumps straight to 1j/1t without duplicate retries!
    huge_calls = [(c["threads"], c["memory_mb_override"]) for c in sandbox.calls if c["src"] == "Huge"]
    assert huge_calls == [(1, 16384)]


@pytest.mark.asyncio
async def test_compile_error_fails_fast_without_oom_backoff(tmp_path: Path) -> None:
    dag = {"Conjectures.Test.Broken": []}
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=16384, compile_timeout_s=300, replay_timeout_s=300)

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        return ExecResult(returncode=1, stdout="", stderr="type mismatch", wall_s=0.01, peak_mem_mb=400.0)

    sandbox = FakeSandbox(handler)
    compiler = DagCompiler(sandbox=sandbox, lean_bin="lean", max_parallel=4)  # type: ignore[arg-type]
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=lambda _: None,
    )

    assert res.ok is False
    assert res.error_code == "compile_error"
    assert res.backoff_steps == 0
    assert len(sandbox.calls) == 1


@pytest.mark.asyncio
async def test_adaptive_oom_stepup_recovers_concurrency_after_heavy_module(tmp_path: Path) -> None:
    """After a heavy wave forces OOM backoff to 1j/1t, subsequent light modules step back up to 4j/1t."""
    dag = {
        "Conjectures.Test.HeavyA": [],
        "Conjectures.Test.HeavyB": [],
        "Conjectures.Test.L1": ["Conjectures.Test.HeavyA", "Conjectures.Test.HeavyB"],
        "Conjectures.Test.L2": ["Conjectures.Test.HeavyA", "Conjectures.Test.HeavyB"],
        "Conjectures.Test.L3": ["Conjectures.Test.L1"],
        "Conjectures.Test.L4": ["Conjectures.Test.L1"],
        "Conjectures.Test.L5": ["Conjectures.Test.L2"],
        "Conjectures.Test.L6": ["Conjectures.Test.L2"],
        "Conjectures.Test.T1": ["Conjectures.Test.L3", "Conjectures.Test.L4", "Conjectures.Test.L5", "Conjectures.Test.L6"],
        "Conjectures.Test.T2": ["Conjectures.Test.L3", "Conjectures.Test.L4", "Conjectures.Test.L5", "Conjectures.Test.L6"],
        "Conjectures.Test.T3": ["Conjectures.Test.L3", "Conjectures.Test.L4", "Conjectures.Test.L5", "Conjectures.Test.L6"],
        "Conjectures.Test.T4": ["Conjectures.Test.L3", "Conjectures.Test.L4", "Conjectures.Test.L5", "Conjectures.Test.L6"],
    }
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        name = rec["src"]
        if name in ("HeavyA", "HeavyB"):
            await asyncio.sleep(0.02)
            # HeavyA + HeavyB blow shared pool when running concurrently (active > 1); succeed at 1j/1t
            if rec["active_concurrency"] > 1:
                return ExecResult(returncode=137, stdout="", stderr="", wall_s=0.01, peak_mem_mb=49152.0, oom_killed=True)
            rec["olean"].write_bytes(f"olean-{name}".encode())
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=26000.0)
        # All subsequent light modules succeed cleanly at any rung with low RAM
        rec["olean"].write_bytes(f"olean-{name}".encode())
        return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=800.0)

    sandbox = FakeSandbox(handler)
    compiler = DagCompiler(sandbox=sandbox, lean_bin="lean", max_parallel=4)  # type: ignore[arg-type]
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
    assert res.backoff_steps >= 1
    assert res.stepup_steps >= 1
    assert res.final_profile == (4, 1)
    assert any("[OOM-STEPUP]" in line for line in logs)
    # Final 4-module wave T1..T4 must all compile at full 4j/1t with shared pool memory limit (49152)
    tail_calls = [c for c in sandbox.calls if c["src"] in ("T1", "T2", "T3", "T4")]
    assert len(tail_calls) == 4
    assert all(c["threads"] == 1 and c["memory_mb_override"] == 49152 for c in tail_calls)


@pytest.mark.asyncio
async def test_user_compile_profile_enforces_ceiling_without_stepup_overshoot(tmp_path: Path) -> None:
    """User-declared compile_profile='2j1t' starts at 2j/1t, backs off to 1j/1t on OOM, and never exceeds 2j/1t."""
    dag = {
        "Conjectures.Test.H": [],
        "Conjectures.Test.A": ["Conjectures.Test.H"],
        "Conjectures.Test.B": ["Conjectures.Test.H"],
        "Conjectures.Test.C": ["Conjectures.Test.A", "Conjectures.Test.B"],
        "Conjectures.Test.D": ["Conjectures.Test.A", "Conjectures.Test.B"],
        "Conjectures.Test.E": ["Conjectures.Test.A", "Conjectures.Test.B"],
        "Conjectures.Test.F": ["Conjectures.Test.A", "Conjectures.Test.B"],
    }
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=16.0, memory_mb=65536, compile_timeout_s=300, replay_timeout_s=300)
    logs: list[str] = []

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        assert rec["threads"] == 1
        assert rec["active_concurrency"] <= 2
        rec["olean"].write_bytes(b"ok")
        return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=1000.0)

    sandbox = FakeSandbox(handler)
    compiler = DagCompiler(sandbox=sandbox, lean_bin="lean", max_parallel=8)  # type: ignore[arg-type]
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=logs.append,
        compile_profile="2j1t",
    )
    assert res.ok is True
    assert res.final_profile == (2, 1)
    assert any("[PROFILE] user compile_profile=2j1t" in line for line in logs)


def test_streaming_leck_bundle_export_and_combined_hash(tmp_path: Path) -> None:
    import hashlib
    import json

    from goldbach_ci.shared.hashing import md5_b64_file, sha256_and_md5_b64_file, sha256_file
    from goldbach_ci.worker.leck_runner import export_module_leck_bundle_to_file, install_leck_bundle

    store = tmp_path / "store"
    (store / "records").mkdir(parents=True)
    (store / "objects").mkdir(parents=True)
    obj_data = b"leck-object-payload-" * 5000
    obj_sha = hashlib.sha256(obj_data).hexdigest()
    (store / "objects" / obj_sha).write_bytes(obj_data)
    rec_key = hashlib.sha256(b"rec-1").hexdigest()
    (store / "records" / f"{rec_key}.leck").write_text(
        json.dumps({"module": "Conjectures.Test.Big", "object": obj_sha}),
        encoding="utf-8",
    )

    dst = tmp_path / "out" / "big.leck.tar.gz"
    size = export_module_leck_bundle_to_file(store, "Conjectures.Test.Big", dst, compresslevel=1)
    assert size is not None and size > 0 and dst.stat().st_size == size

    sha_both, md5_both = sha256_and_md5_b64_file(dst)
    assert sha_both == sha256_file(dst)
    assert md5_both == md5_b64_file(dst)

    target_store = tmp_path / "target_store"
    assert install_leck_bundle(target_store, dst.read_bytes()) is True
    assert (target_store / "objects" / obj_sha).read_bytes() == obj_data
    assert (target_store / "records" / f"{rec_key}.leck").is_file()


@pytest.mark.asyncio
async def test_512m_stack_limits_in_sandbox_and_compiler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sandbox must raise LimitSTACK to 512 MiB and Lean uses --tstack=400000."""
    from goldbach_ci.worker import sandbox as sandbox_mod

    monkeypatch.setattr(sandbox_mod.platform, "system", lambda: "Linux")
    runner = sandbox_mod.SandboxRunner(mode="systemd", sandbox_user="goldbach-sandbox")
    limits = ResourceLimits(cpus=16.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    cmd, _ = runner.build_command(
        ["lean", "--tstack=400000", "Foo.lean"],
        cwd=tmp_path,
        env={"RUST_MIN_STACK": "134217728"},
        limits=limits,
        readonly_paths=[],
        readwrite_paths=[tmp_path],
    )
    assert f"--property=LimitSTACK={512 * 1024 * 1024}" in cmd
    assert "--property=TasksMax=4096" in cmd
    assert "--property=LimitCORE=0" in cmd
    assert "--setenv=RUST_MIN_STACK=134217728" in cmd

    captured_cmds: list[list[str]] = []

    class CaptureSandbox:
        async def run(self, cmd: list[str], **kwargs: Any) -> ExecResult:
            captured_cmds.append(list(cmd))
            olean = Path(cmd[cmd.index("-o") + 1])
            olean.write_bytes(b"ok")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=100.0)

    dag = {"Conjectures.Test.StackOk": []}
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    compiler = DagCompiler(sandbox=CaptureSandbox(), lean_bin="lean", max_parallel=1)  # type: ignore[arg-type]
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=lambda _: None,
    )
    assert res.ok is True
    assert captured_cmds and "--tstack=400000" in captured_cmds[0]
    assert "-DautoImplicit=false" in captured_cmds[0]
    assert "-DrelaxedAutoImplicit=false" in captured_cmds[0]

    # Official historical dependency cold-compile matches lakefile.toml Conjectures defaults
    captured_cmds.clear()
    res_dep = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=lambda _: None,
        is_dependency_phase=True,
    )
    assert res_dep.ok is True
    assert captured_cmds and "--tstack=400000" in captured_cmds[0]
    assert "-DautoImplicit=false" not in captured_cmds[0]
    assert "-DrelaxedAutoImplicit=false" not in captured_cmds[0]


def test_extract_lean_error_diag_preserves_errors_over_trailing_warnings() -> None:
    from goldbach_ci.worker.compiler import _extract_lean_error_diag

    warnings = "\n".join(
        f"/work/Foo.lean:{20000 + i}:10: warning: `if_pos` has been deprecated: Use `ite_eq_left` instead"
        for i in range(120)
    )
    combined = (
        "/work/Foo.lean:100:5: warning: unused variable\n"
        "/work/Foo.lean:4321:12: error: unknown identifier `n`\n"
        "  in theorem bar\n"
        + warnings
    )
    diag = _extract_lean_error_diag(combined, returncode=1, limit=2000)
    assert "error: unknown identifier `n`" in diag
    assert "in theorem bar" in diag
    assert len(diag) <= 2000


def test_sandbox_slice_and_swap_cushion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Optional sandbox_slice and sandbox_swap_mb wire systemd-run into host guardrail slice."""
    from goldbach_ci.worker import sandbox as sandbox_mod

    monkeypatch.setattr(sandbox_mod.platform, "system", lambda: "Linux")
    runner = sandbox_mod.SandboxRunner(
        mode="systemd",
        sandbox_user="goldbach-sandbox",
        sandbox_slice="goldbach-ci-workers.slice",
        sandbox_swap_mb=4096,
    )
    limits = ResourceLimits(cpus=16.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    cmd, _ = runner.build_command(
        ["lean", "Foo.lean"],
        cwd=tmp_path,
        env={},
        limits=limits,
        readonly_paths=[],
        readwrite_paths=[tmp_path],
    )
    assert "--slice=goldbach-ci-workers.slice" in cmd
    assert "--property=MemorySwapMax=4096M" in cmd
    assert sandbox_mod._slice_cgroup_dir("goldbach-ci-workers.slice") == Path(
        "/sys/fs/cgroup/goldbach.slice/goldbach-ci.slice/goldbach-ci-workers.slice"
    )
    assert sandbox_mod._slice_cgroup_dir("system.slice") == Path("/sys/fs/cgroup/system.slice")


def test_per_worker_shared_pool_slice_and_ram_zram_peak_formatting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Worker with worker_id gets a single-level nested shared pool slice enforcing total RAM+ZRAM."""
    from types import SimpleNamespace

    from goldbach_ci.worker import sandbox as sandbox_mod

    monkeypatch.setattr(sandbox_mod.platform, "system", lambda: "Linux")
    systemctl_cmds: list[list[str]] = []

    def fake_subproc_run(cmd: list[str], **kwargs: Any) -> Any:
        systemctl_cmds.append(list(cmd))
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(sandbox_mod.subprocess, "run", fake_subproc_run)
    runner = sandbox_mod.SandboxRunner(
        mode="systemd",
        sandbox_user="goldbach-sandbox",
        sandbox_slice="goldbach-ci-workers.slice",
        sandbox_swap_mb=65536,
        worker_id="grh-1",
    )
    assert runner.pool_slice == "goldbach-ci-workers-grh_1.slice"
    assert sandbox_mod._slice_cgroup_dir(runner.pool_slice) == Path(
        "/sys/fs/cgroup/goldbach.slice/goldbach-ci.slice/goldbach-ci-workers.slice/goldbach-ci-workers-grh_1.slice"
    )

    limits = ResourceLimits(cpus=16.0, memory_mb=65536, compile_timeout_s=300, replay_timeout_s=300)
    runner.ensure_pool_limits(limits)
    runner.ensure_pool_limits(limits)  # cached -> only called once!
    assert len(systemctl_cmds) == 1
    assert systemctl_cmds[0][:4] == ["systemctl", "set-property", "--runtime", "goldbach-ci-workers-grh_1.slice"]
    assert "MemoryMax=65536M" in systemctl_cmds[0]
    assert "MemorySwapMax=65536M" in systemctl_cmds[0]
    assert "CPUQuota=1600%" in systemctl_cmds[0]

    cmd, _ = runner.build_command(
        ["lean", "Foo.lean"],
        cwd=tmp_path,
        env={},
        limits=limits,
        readonly_paths=[],
        readwrite_paths=[tmp_path],
    )
    assert "--slice=goldbach-ci-workers-grh_1.slice" in cmd
    assert "--property=MemoryMax=65536M" in cmd
    assert "--property=MemorySwapMax=65536M" in cmd

    assert sandbox_mod.format_mem_peak(14848.0, 14848.0, 0.0) == "14.50GiB"
    assert sandbox_mod.format_mem_peak(27033.6, 16384.0, 10649.6) == "26.40GiB (ram=16.00+zram=10.40)"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "returncode", "stderr", "expected_code"),
    [
        ("systemd", 226, "Failed at step NAMESPACE\nadditional details", "sandbox_launch_failed"),
        (
            "systemd",
            1,
            "Failed to start transient service unit: Unit gbci-job-1.service already exists.\n",
            "sandbox_launch_failed",
        ),
        ("systemd", 1, "error: type mismatch", "compile_error"),
        ("subprocess", 226, "Failed at step NAMESPACE", "compile_error"),
    ],
)
async def test_sandbox_launch_failure_vs_lean_error(
    tmp_path: Path, mode: str, returncode: int, stderr: str, expected_code: str
) -> None:
    dag = {"Conjectures.Test.Broken": []}
    src_root, out_root = _setup_sources(tmp_path, list(dag.keys()))
    limits = ResourceLimits(cpus=8.0, memory_mb=16384, compile_timeout_s=300, replay_timeout_s=300)

    async def handler(rec: dict[str, Any], cancel_event: asyncio.Event | None) -> ExecResult:
        return ExecResult(returncode=returncode, stdout="", stderr=stderr, wall_s=0.01, peak_mem_mb=400.0)

    logs: list[str] = []
    compiler = DagCompiler(sandbox=FakeSandbox(handler, mode=mode), lean_bin="lean", max_parallel=4)  # type: ignore[arg-type]
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=logs.append,
    )

    assert res.ok is False
    assert res.error_code == expected_code
    if expected_code == "sandbox_launch_failed":
        assert f"exit {returncode}" in res.diagnostic
        assert any("[FAIL] LAUNCH" in line for line in logs)
        if returncode == 226:
            assert "Failed at step NAMESPACE" in res.diagnostic
            assert "additional details" not in res.diagnostic
