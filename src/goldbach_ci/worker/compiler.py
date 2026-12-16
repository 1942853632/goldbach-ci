"""Dynamic in-degree DAG Lean 4 compiler with adaptive OOM backoff & progress preservation."""

from __future__ import annotations

import asyncio
import os
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ..shared.hashing import OleanPartDigest, hash_olean_parts
from ..shared.policy import relpath_from_module
from ..shared.protocol import COMPILE_PROFILES, ResourceLimits, normalize_compile_profile
from .sandbox import (
    SIG_XFSZ,
    ExecResult,
    PoolMemoryPressure,
    SandboxRunner,
    format_exec_failure,
    format_mem_peak,
    is_sandbox_launch_failure,
)

# Default adaptive OOM concurrency backoff ladder: (parallel_jobs, lean_threads_per_job).
# Defaults to pure 1t job-level parallelism (8j1t -> 4j1t -> 2j1t -> 1j1t) so each GRH 8C slot
# runs up to 8 Lean processes without per-file multi-thread heap bloat, backing off cleanly to 1j1t on OOM.
DEFAULT_OOM_LADDER: tuple[tuple[int, int], ...] = (
    (8, 1),
    (4, 1),
    (2, 1),
    (1, 1),
)


def build_effective_ladder(
    *,
    max_parallel: int,
    max_cpus: float,
    raw_ladder: Sequence[tuple[int, int]] | None = None,
    compile_profile: str | None = None,
) -> list[tuple[int, int]]:
    """Clamp & deduplicate the OOM backoff ladder for the active tier/host, always ending with (1, 1).

    When `compile_profile` is set (e.g. '8j1t', '4j1t', '2j1t', '1j1t'), it defines the starting ceiling:
    AIMD never steps up above the requested (j, t), `j * t <= cpu_cap` is always enforced to prevent
    CPU oversubscription, and OOM still backs off monotonically down to (1, 1).
    """
    cpu_cap = max(1, int(max_cpus) or 1)
    job_cap = max(1, min(max_parallel, cpu_cap))
    norm_profile = normalize_compile_profile(compile_profile)
    if norm_profile is not None:
        req_j, req_t = COMPILE_PROFILES[norm_profile]
        job_cap = max(1, min(job_cap, req_j))
        thread_cap = max(1, min(cpu_cap, req_t))
        source = [(j, 1) for j in (8, 4, 2, 1) if j <= req_j]
    else:
        thread_cap = cpu_cap
        source = list(raw_ladder) if raw_ladder else list(DEFAULT_OOM_LADDER)
    out: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for j, t in source:
        eff_t = max(1, min(int(t), thread_cap))
        # Always keep j * t <= cpu_cap to avoid thread oversubscription.
        per_rung_j_cap = max(1, min(job_cap, cpu_cap // eff_t))
        rung = (max(1, min(int(j), per_rung_j_cap)), eff_t)
        if rung not in seen:
            seen.add(rung)
            out.append(rung)
    if (1, 1) not in seen:
        out.append((1, 1))
    return out


@dataclass
class CompiledModule:
    module: str
    olean_path: Path
    wall_s: float
    peak_mem_mb: float
    olean_bytes: int
    peak_ram_mb: float = 0.0
    peak_swap_mb: float = 0.0
    olean_sha256: str | None = None
    olean_md5_b64: str | None = None
    olean_part_digests: dict[str, OleanPartDigest] = field(default_factory=dict)


@dataclass
class DagCompileResult:
    ok: bool
    compiled: dict[str, CompiledModule] = field(default_factory=dict)
    total_ms: int = 0
    peak_mem_mb: float = 0.0
    peak_ram_mb: float = 0.0
    peak_swap_mb: float = 0.0
    error_code: str | None = None
    diagnostic: str = ""
    backoff_steps: int = 0
    stepup_steps: int = 0
    final_profile: tuple[int, int] = (1, 1)


def _extract_lean_error_diag(
    combined: str,
    returncode: int,
    limit: int = 2000,
    *,
    res: ExecResult | None = None,
) -> str:
    """Extract high-signal error lines from Lean compiler output so trailing warnings cannot drown errors."""
    sig_prefix = ""
    if res is not None and (
        res.killed_signal is not None
        or (res.systemd_result and res.systemd_result not in ("success", "exit-code"))
    ):
        sig_prefix = format_exec_failure(res, "lean")
    if not combined:
        return sig_prefix or f"lean exited {returncode}"
    if sig_prefix:
        budget = max(0, limit - len(sig_prefix) - 1)
        if budget <= 0:
            return sig_prefix[:limit]
        tail = _extract_lean_error_diag(combined, returncode, limit=budget)
        return f"{sig_prefix}\n{tail}"
    if len(combined) <= limit:
        return combined
    lines = combined.splitlines()
    error_indices: list[int] = []
    for idx, line in enumerate(lines):
        low = line.lower()
        if (
            ": error:" in low
            or low.startswith("error:")
            or "deterministic timeout" in low
            or "maximum recursion depth" in low
            or "internal exception" in low
            or "panic" in low
        ):
            error_indices.append(idx)
    if not error_indices:
        return combined[-limit:]

    selected: list[str] = []
    seen: set[int] = set()
    used_len = 0
    for idx in error_indices:
        # Include the error line and up to 5 context lines (stop before next warning/error header)
        end = min(len(lines), idx + 6)
        for j in range(idx, end):
            if j in seen:
                continue
            if j > idx and (": warning:" in lines[j].lower() or ": info:" in lines[j].lower()):
                break
            line = lines[j]
            add_len = len(line) + (1 if selected else 0)
            if used_len + add_len > limit:
                if not selected:
                    return line[:limit]
                return "\n".join(selected)
            seen.add(j)
            selected.append(line)
            used_len += add_len
    return "\n".join(selected) if selected else combined[-limit:]


class DagCompiler:
    """Compiles a Lean module DAG using pure `lean` (zero `lake` overhead) inside SandboxRunner.

    Uses adaptive OOM-backoff concurrency over the ladder: 8j 2t -> 4j 2t -> 2j 2t -> 2j 1t -> 1j 1t.
    - On cgroup/kernel OOM: preserves every already-compiled module on disk, aborts sibling in-flight
      processes cleanly, and steps DOWN one rung. Only if 1j 1t still hits OOM does it report OOM.
    - On module success while below the top rung: lets already-in-flight siblings finish naturally
      without killing them, then steps UP one rung so subsequent light modules regain full speed.
    """

    def __init__(
        self,
        *,
        sandbox: SandboxRunner,
        lean_bin: str,
        max_parallel: int = 8,
        oom_ladder: Sequence[tuple[int, int]] | None = None,
        thrash_watch_enabled: bool = True,
        thrash_poll_interval_s: float = 5.0,
        thrash_swap_mb: int = 16384,
        thrash_psi_some_avg60: float = 15.0,
        thrash_backoff_sustain_s: float = 120.0,
        thrash_abort_sustain_s: float = 300.0,
        thrash_sampler: Callable[[], PoolMemoryPressure | None] | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.lean_bin = lean_bin
        self.max_parallel = max(1, max_parallel)
        self.oom_ladder: tuple[tuple[int, int], ...] = (
            tuple((int(j), int(t)) for j, t in oom_ladder) if oom_ladder else DEFAULT_OOM_LADDER
        )
        self.thrash_watch_enabled = bool(thrash_watch_enabled)
        self.thrash_poll_interval_s = max(0.005, float(thrash_poll_interval_s))
        self.thrash_swap_mb = max(1, int(thrash_swap_mb))
        self.thrash_psi_some_avg60 = max(0.1, float(thrash_psi_some_avg60))
        self.thrash_backoff_sustain_s = max(0.01, float(thrash_backoff_sustain_s))
        self.thrash_abort_sustain_s = max(0.01, float(thrash_abort_sustain_s))
        self._thrash_sampler = thrash_sampler

    async def compile_dag(
        self,
        *,
        dag: dict[str, list[str]],
        src_root: Path,
        out_root: Path,
        base_olean_dirs: list[Path],
        limits: ResourceLimits,
        log_fn: Callable[[str], None],
        progress_fn: Callable[[int, int, str], None] | None = None,
        profile_fn: Callable[[int, int], None] | None = None,
        cancel_event: asyncio.Event | None = None,
        skip_modules: set[str] | None = None,
        is_dependency_phase: bool = False,
        timeout_s: float | None = None,
        deadline_fn: Callable[[], float] | None = None,
        compile_profile: str | None = None,
    ) -> DagCompileResult:
        t_start = time.monotonic()
        default_budget = limits.dep_compile_timeout_s if is_dependency_phase else limits.compile_timeout_s
        effective_budget = default_budget if timeout_s is None else max(1.0, float(timeout_s))
        static_deadline = t_start + effective_budget

        def current_deadline() -> float:
            return deadline_fn() if deadline_fn is not None else static_deadline
        skipped = set(skip_modules or ())
        to_build = {m for m in dag if m not in skipped}
        if not to_build:
            return DagCompileResult(ok=True, total_ms=0)

        # Build dynamic in-degree table restricted to `to_build`
        in_degree: dict[str, int] = {}
        dependents: dict[str, list[str]] = {m: [] for m in to_build}
        for mod in to_build:
            deps = [d for d in dag.get(mod, []) if d in to_build]
            in_degree[mod] = len(deps)
            for d in deps:
                dependents[d].append(mod)

        ready: list[str] = sorted(m for m, deg in in_degree.items() if deg == 0)
        total = len(to_build)
        done_count = 0
        compiled: dict[str, CompiledModule] = {}
        peak_mem_mb = 0.0
        peak_ram_mb = 0.0
        peak_swap_mb = 0.0

        lean_path_parts = [str(out_root), *(str(d) for d in base_olean_dirs if d.exists())]
        base_env = dict(os.environ)
        base_env["LEAN_PATH"] = os.pathsep.join(lean_path_parts)

        ladder = build_effective_ladder(
            max_parallel=self.max_parallel,
            max_cpus=limits.cpus,
            raw_ladder=self.oom_ladder,
            compile_profile=compile_profile,
        )
        norm_profile = normalize_compile_profile(compile_profile)
        if norm_profile is not None:
            ladder_str = " -> ".join(f"{j}j/{t}t" for j, t in ladder)
            log_fn(f"[PROFILE] user compile_profile={norm_profile}; effective ladder: {ladder_str}")
        rung_idx = 0
        backoff_steps = 0
        stepup_steps = 0
        final_profile: tuple[int, int] = ladder[0]
        oom_counts_by_j: dict[int, int] = {}
        clean_since_oom = 0

        error_code: str | None = None
        diagnostic = ""

        while ready and error_code is None:
            if cancel_event is not None and cancel_event.is_set():
                error_code, diagnostic = "cancelled", "cancelled by master"
                break

            req_j, req_t = ladder[rung_idx]
            remaining_count = total - done_count
            eff_j = max(1, min(req_j, remaining_count))
            eff_t = max(1, req_t)
            final_profile = (eff_j, eff_t)
            if profile_fn is not None:
                profile_fn(eff_j, eff_t)
            shared_mem_mb = max(512, limits.memory_mb)
            per_proc_cpus = min(limits.cpus, max(1.0, float(eff_t)))

            step_env = dict(base_env)
            step_env["LEAN_NUM_THREADS"] = str(eff_t)

            step_cancel = asyncio.Event()
            fwd_task: asyncio.Task[None] | None = None
            if cancel_event is not None:
                if cancel_event.is_set():
                    error_code, diagnostic = "cancelled", "cancelled by master"
                    break

                async def _forward_cancel(src: asyncio.Event, dst: asyncio.Event) -> None:
                    await src.wait()
                    dst.set()

                fwd_task = asyncio.create_task(_forward_cancel(cancel_event, step_cancel))

            in_flight: dict[asyncio.Task[tuple[str, CompiledModule | None, str | None, str, float, float, float, int]], str] = {}
            oom_trigger: tuple[str, float, float, float, str, int] | None = None
            thrash_trigger: tuple[str, list[str], PoolMemoryPressure, float, int] | None = None
            requeue_mods: list[str] = []
            step_up_pending = False
            recent_peaks_mb: deque[float] = deque(maxlen=max(1, eff_j))

            def _find_next_lower_rung(current_slots: int) -> int | None:
                for cand in range(rung_idx + 1, len(ladder)):
                    cj = max(1, min(ladder[cand][0], current_slots))
                    ct = max(1, ladder[cand][1])
                    if (cj, ct) != (current_slots, eff_t):
                        return cand
                return None

            sandbox_swap_mb = int(getattr(self.sandbox, "sandbox_swap_mb", 0) or 0)
            active_sampler = (
                self._thrash_sampler
                if self._thrash_sampler is not None
                else getattr(self.sandbox, "sample_pool_pressure", None)
            )
            if self.thrash_watch_enabled and callable(active_sampler):
                if self._thrash_sampler is not None:
                    eff_swap_thresh_mb = (
                        min(self.thrash_swap_mb, max(1024, sandbox_swap_mb // 2))
                        if sandbox_swap_mb > 0
                        else self.thrash_swap_mb
                    )
                elif sandbox_swap_mb > 0:
                    eff_swap_thresh_mb = min(self.thrash_swap_mb, max(1024, sandbox_swap_mb // 2))
                else:
                    eff_swap_thresh_mb = 0
            else:
                eff_swap_thresh_mb = 0

            thrash_task: asyncio.Task[None] | None = None
            if eff_swap_thresh_mb > 0 and callable(active_sampler):

                async def _thrash_watchdog() -> None:
                    nonlocal thrash_trigger
                    thrash_since: float | None = None
                    last_done = done_count
                    while not step_cancel.is_set() and error_code is None and oom_trigger is None:
                        await asyncio.sleep(self.thrash_poll_interval_s)
                        if step_cancel.is_set() or error_code is not None or oom_trigger is not None:
                            return
                        if not in_flight:
                            thrash_since = None
                            continue
                        if done_count > last_done:
                            last_done = done_count
                            thrash_since = None
                        try:
                            sample = active_sampler()
                        except Exception:
                            sample = None
                        if sample is None:
                            thrash_since = None
                            continue
                        is_thrashing = (
                            sample.swap_mb >= eff_swap_thresh_mb
                            and sample.psi_some_avg60 >= self.thrash_psi_some_avg60
                        )
                        if not is_thrashing:
                            thrash_since = None
                            continue
                        now_mono = time.monotonic()
                        if thrash_since is None:
                            thrash_since = now_mono
                            continue
                        sustained_s = now_mono - thrash_since
                        active_slots = max(1, len(in_flight))
                        can_step_down = _find_next_lower_rung(active_slots) is not None
                        target_s = self.thrash_backoff_sustain_s if can_step_down else self.thrash_abort_sustain_s
                        if sustained_s >= target_s:
                            stuck_mods = sorted(in_flight.values())
                            action = "backoff" if can_step_down else "abort"
                            thrash_trigger = (action, stuck_mods, sample, sustained_s, active_slots)
                            step_cancel.set()
                            return

                thrash_task = asyncio.create_task(_thrash_watchdog())

            def _can_step_up() -> bool:
                if rung_idx <= 0:
                    return False
                target_j = max(1, min(ladder[rung_idx - 1][0], max(1, total - done_count)))
                prior_ooms = sum(cnt for j, cnt in oom_counts_by_j.items() if j <= target_j)
                required_clean = 1 if prior_ooms <= 1 else min(16, 2**prior_ooms)
                if clean_since_oom < required_clean:
                    return False
                if recent_peaks_mb:
                    est_next_mb = max(recent_peaks_mb) * target_j
                    if est_next_mb >= 0.75 * shared_mem_mb:
                        return False
                return True

            async def build_one(
                mod: str,
                *,
                _eff_t: int = eff_t,
                _step_env: dict[str, str] = step_env,
                _step_cancel: asyncio.Event = step_cancel,
                _per_proc_cpus: float = per_proc_cpus,
                _shared_mem_mb: int = shared_mem_mb,
            ) -> tuple[str, CompiledModule | None, str | None, str, float, float, float, int]:
                dyn_slots = max(1, min(eff_j, total - done_count))
                rel = relpath_from_module(mod).removeprefix("lean/")
                src_file = src_root / rel
                olean_file = out_root / Path(rel).with_suffix(".olean")
                olean_file.parent.mkdir(parents=True, exist_ok=True)
                cur = olean_file.parent
                while cur != out_root.parent:
                    try:
                        cur.chmod(0o777)
                    except OSError:
                        break
                    cur = cur.parent
                remaining = max(1.0, current_deadline() - time.monotonic())
                cmd = [
                    self.lean_bin,
                    f"-j{_eff_t}",
                    "--tstack=400000",
                    f"--root={src_root}",
                ]
                if not is_dependency_phase:
                    cmd.extend(
                        [
                            "-DautoImplicit=false",
                            "-DrelaxedAutoImplicit=false",
                        ]
                    )
                cmd.extend(
                    [
                        "-o",
                        str(olean_file),
                        str(src_file),
                    ]
                )
                run_kwargs: dict[str, object] = {
                    "cwd": src_root,
                    "env": _step_env,
                    "limits": limits,
                    "timeout_s": remaining,
                    "readonly_paths": base_olean_dirs,
                    "readwrite_paths": [out_root, src_root],
                    "cancel_event": _step_cancel,
                    "cpus_override": _per_proc_cpus,
                    "memory_mb_override": _shared_mem_mb,
                }
                if deadline_fn is not None:
                    run_kwargs["deadline_fn"] = current_deadline
                res = await self.sandbox.run(cmd, **run_kwargs)
                if cancel_event is not None and cancel_event.is_set():
                    olean_file.unlink(missing_ok=True)
                    return mod, None, "cancelled", "cancelled by master", res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb, dyn_slots
                if res.oom_killed and not (_step_cancel.is_set() and res.cancelled):
                    olean_file.unlink(missing_ok=True)
                    code = "dep_compile_oom" if is_dependency_phase else "oom_killed"
                    return (
                        mod,
                        None,
                        code,
                        f"OOM compiling {mod} at {dyn_slots}j {_eff_t}t (exit {res.returncode})",
                        res.peak_mem_mb,
                        res.peak_ram_mb,
                        res.peak_swap_mb,
                        dyn_slots,
                    )
                if res.cancelled or (_step_cancel.is_set() and res.returncode != 0):
                    # Aborted cleanly because a sibling hit OOM and triggered concurrency step-down
                    olean_file.unlink(missing_ok=True)
                    return mod, None, "step_aborted", "", res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb, dyn_slots
                if res.timed_out:
                    olean_file.unlink(missing_ok=True)
                    code = "dep_compile_timeout" if is_dependency_phase else "compile_timeout"
                    log_fn(f"[FAIL] TIME {mod}  wall={res.wall_s:.2f}s  timeout ({code})")
                    return (
                        mod,
                        None,
                        code,
                        f"{code} on {mod} (budget={effective_budget:.0f}s)",
                        res.peak_mem_mb,
                        res.peak_ram_mb,
                        res.peak_swap_mb,
                        dyn_slots,
                    )
                if res.returncode != 0 or not olean_file.is_file():
                    olean_file.unlink(missing_ok=True)
                    sandbox_mode = getattr(self.sandbox, "mode", None)
                    if is_sandbox_launch_failure(res, sandbox_mode=sandbox_mode):
                        stderr_line = (res.stderr or "").strip().partition("\n")[0]
                        detail = f": {stderr_line}" if stderr_line else ""
                        log_fn(f"[FAIL] LAUNCH {mod}  exit={res.returncode}  {stderr_line}".rstrip())
                        return (
                            mod,
                            None,
                            "sandbox_launch_failed",
                            f"sandbox launch failed on {mod} (exit {res.returncode}){detail}",
                            res.peak_mem_mb,
                            res.peak_ram_mb,
                            res.peak_swap_mb,
                            dyn_slots,
                        )
                    combined = "\n".join(s for s in (res.stdout.strip(), res.stderr.strip()) if s)
                    diag = _extract_lean_error_diag(combined, res.returncode, limit=2000, res=res)
                    sig_tag = f"  sig={res.killed_signal_name}" if res.killed_signal_name else ""
                    log_fn(
                        f"[FAIL] ERR  {mod}  wall={res.wall_s:.2f}s  "
                        f"peak={format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)}  "
                        f"exit={res.returncode}{sig_tag}\n{diag}"
                    )
                    if res.killed_signal == SIG_XFSZ:
                        err_code = "dep_fsize_limit_exceeded" if is_dependency_phase else "fsize_limit_exceeded"
                    else:
                        err_code = "dep_compile_error" if is_dependency_phase else "compile_error"
                    return (
                        mod,
                        None,
                        err_code,
                        f"lean compile failed on {mod}: {diag}",
                        res.peak_mem_mb,
                        res.peak_ram_mb,
                        res.peak_swap_mb,
                        dyn_slots,
                    )
                size = olean_file.stat().st_size
                part_digests = await asyncio.to_thread(
                    hash_olean_parts,
                    olean_file,
                    lock_readonly_posix=True,
                    include_md5=True,
                )
                primary_digest = part_digests.get(str(olean_file))
                cm = CompiledModule(
                    module=mod,
                    olean_path=olean_file,
                    wall_s=res.wall_s,
                    peak_mem_mb=res.peak_mem_mb,
                    peak_ram_mb=res.peak_ram_mb,
                    peak_swap_mb=res.peak_swap_mb,
                    olean_bytes=size,
                    olean_sha256=primary_digest.sha256 if primary_digest is not None else None,
                    olean_md5_b64=primary_digest.md5_b64 if primary_digest is not None else None,
                    olean_part_digests=part_digests,
                )
                return mod, cm, None, "", res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb, dyn_slots

            try:
                while (
                    ((ready and not step_up_pending) or in_flight)
                    and error_code is None
                    and oom_trigger is None
                    and thrash_trigger is None
                ):
                    if cancel_event is not None and cancel_event.is_set():
                        error_code, diagnostic = "cancelled", "cancelled by master"
                        step_cancel.set()
                        break
                    while (
                        ready
                        and not step_up_pending
                        and len(in_flight) < eff_j
                        and error_code is None
                        and oom_trigger is None
                        and thrash_trigger is None
                    ):
                        mod = ready.pop(0)
                        task = asyncio.create_task(build_one(mod))
                        in_flight[task] = mod
                    if not in_flight:
                        break
                    done_set, _ = await asyncio.wait(in_flight.keys(), return_when=asyncio.FIRST_COMPLETED)
                    for task in done_set:
                        in_flight.pop(task, None)
                        mod, cm, err_code, err_diag, task_peak, task_ram, task_swap, task_slots = task.result()
                        if task_peak > peak_mem_mb:
                            peak_mem_mb = task_peak
                        if task_ram > peak_ram_mb:
                            peak_ram_mb = task_ram
                        if task_swap > peak_swap_mb:
                            peak_swap_mb = task_swap
                        if err_code is None:
                            assert cm is not None
                            done_count += 1
                            compiled[mod] = cm
                            phase_tag = "DEP" if is_dependency_phase else f"{done_count}/{total}"
                            log_fn(
                                f"[{phase_tag}] OK   {mod}  ({task_slots}j/{eff_t}t)  wall={cm.wall_s:.2f}s  "
                                f"peak={format_mem_peak(cm.peak_mem_mb, cm.peak_ram_mb, cm.peak_swap_mb)}  "
                                f"olean={cm.olean_bytes / (1024 * 1024):.2f}MiB"
                            )
                            if progress_fn is not None:
                                progress_fn(done_count, total, mod)
                            for nxt in dependents.get(mod, []):
                                in_degree[nxt] -= 1
                                if in_degree[nxt] == 0:
                                    ready.append(nxt)
                            clean_since_oom += 1
                            recent_peaks_mb.append(cm.peak_mem_mb)
                            if _can_step_up():
                                step_up_pending = True
                        elif err_code in ("oom_killed", "dep_compile_oom"):
                            requeue_mods.append(mod)
                            if oom_trigger is None:
                                oom_trigger = (mod, task_peak, task_ram, task_swap, err_diag, task_slots)
                            step_cancel.set()
                        elif err_code == "step_aborted":
                            requeue_mods.append(mod)
                        else:
                            error_code, diagnostic = err_code, err_diag
                            step_cancel.set()

                # Drain any remaining in-flight tasks cleanly (preserving any that finished OK before kill!)
                if in_flight:
                    step_cancel.set()
                    drained = await asyncio.gather(*in_flight.keys(), return_exceptions=True)
                    for res_item in drained:
                        if isinstance(res_item, BaseException):
                            continue
                        mod, cm, err_code, err_diag, task_peak, task_ram, task_swap, task_slots = res_item
                        if task_peak > peak_mem_mb:
                            peak_mem_mb = task_peak
                        if task_ram > peak_ram_mb:
                            peak_ram_mb = task_ram
                        if task_swap > peak_swap_mb:
                            peak_swap_mb = task_swap
                        if err_code is None and cm is not None and mod not in compiled:
                            done_count += 1
                            compiled[mod] = cm
                            phase_tag = "DEP" if is_dependency_phase else f"{done_count}/{total}"
                            log_fn(
                                f"[{phase_tag}] OK   {mod}  ({task_slots}j/{eff_t}t)  wall={cm.wall_s:.2f}s  "
                                f"peak={format_mem_peak(cm.peak_mem_mb, cm.peak_ram_mb, cm.peak_swap_mb)}  "
                                f"olean={cm.olean_bytes / (1024 * 1024):.2f}MiB"
                            )
                            if progress_fn is not None:
                                progress_fn(done_count, total, mod)
                            for nxt in dependents.get(mod, []):
                                in_degree[nxt] -= 1
                                if in_degree[nxt] == 0:
                                    ready.append(nxt)
                        elif err_code in ("oom_killed", "dep_compile_oom", "step_aborted"):
                            requeue_mods.append(mod)
                        elif err_code is not None and error_code is None:
                            error_code, diagnostic = err_code, err_diag
            finally:
                if thrash_task is not None:
                    thrash_task.cancel()
                    try:
                        await thrash_task
                    except asyncio.CancelledError:
                        pass
                if fwd_task is not None:
                    fwd_task.cancel()
                    try:
                        await fwd_task
                    except asyncio.CancelledError:
                        pass

            if error_code is not None:
                break

            swap_mb = int(getattr(self.sandbox, "sandbox_swap_mb", 0) or 0)
            pool_desc = (
                f"shared pool={shared_mem_mb}MiB+{swap_mb}MiB zram"
                if swap_mb > 0
                else f"shared pool={shared_mem_mb}MiB"
            )

            if oom_trigger is not None:
                # Re-queue all OOM'd and aborted modules deterministically
                ready = sorted(set(ready) | {m for m in requeue_mods if m not in compiled})
                oom_mod, oom_peak, oom_ram, oom_swap, oom_diag, oom_actual_j = oom_trigger
                oom_counts_by_j[oom_actual_j] = oom_counts_by_j.get(oom_actual_j, 0) + 1
                clean_since_oom = 0
                new_remaining = total - done_count
                if new_remaining <= 0:
                    break

                # Advance to the next strictly distinct effective (jobs, threads) rung
                next_idx: int | None = None
                for cand in range(rung_idx + 1, len(ladder)):
                    cj = max(1, min(ladder[cand][0], new_remaining))
                    ct = max(1, ladder[cand][1])
                    if (cj, ct) != (oom_actual_j, eff_t):
                        next_idx = cand
                        break

                if next_idx is None:
                    code = "dep_compile_oom" if is_dependency_phase else "oom_killed"
                    final_profile = (oom_actual_j, eff_t)
                    log_fn(
                        f"[FAIL] OOM  {oom_mod}  ({oom_actual_j}j/{eff_t}t, final rung exhausted)  "
                        f"peak={format_mem_peak(oom_peak, oom_ram, oom_swap)}"
                    )
                    error_code = code
                    diagnostic = f"{oom_diag} (exhausted OOM backoff down to {oom_actual_j}j {eff_t}t)"
                    break

                rung_idx = next_idx
                backoff_steps += 1
                next_eff_j = max(1, min(ladder[rung_idx][0], new_remaining))
                next_eff_t = max(1, ladder[rung_idx][1])
                log_fn(
                    f"[OOM-BACKOFF] {oom_mod} hit OOM at {oom_actual_j}j {eff_t}t "
                    f"(peak={format_mem_peak(oom_peak, oom_ram, oom_swap)}); "
                    f"preserved {done_count}/{total} compiled modules, resuming with {next_eff_j}j {next_eff_t}t "
                    f"({pool_desc})"
                )
            elif thrash_trigger is not None:
                ready = sorted(set(ready) | {m for m in requeue_mods if m not in compiled})
                t_action, t_mods, t_sample, t_sustained_s, t_active_slots = thrash_trigger
                t_total_mb = t_sample.ram_mb + t_sample.swap_mb
                if t_total_mb > peak_mem_mb:
                    peak_mem_mb = t_total_mb
                if t_sample.ram_mb > peak_ram_mb:
                    peak_ram_mb = t_sample.ram_mb
                if t_sample.swap_mb > peak_swap_mb:
                    peak_swap_mb = t_sample.swap_mb
                mods_preview = ", ".join(t_mods[:4]) + (f" (+{len(t_mods) - 4} more)" if len(t_mods) > 4 else "")
                pressure_desc = (
                    f"{format_mem_peak(t_total_mb, t_sample.ram_mb, t_sample.swap_mb)}, "
                    f"PSI some avg60={t_sample.psi_some_avg60:.1f}% >= {self.thrash_psi_some_avg60:.1f}%, "
                    f"sustained {t_sustained_s:.0f}s with 0 module completions"
                )
                oom_counts_by_j[t_active_slots] = oom_counts_by_j.get(t_active_slots, 0) + 1
                clean_since_oom = 0
                new_remaining = total - done_count
                if new_remaining <= 0:
                    break

                next_idx = _find_next_lower_rung(t_active_slots) if t_action == "backoff" else None
                if next_idx is not None:
                    rung_idx = next_idx
                    backoff_steps += 1
                    next_eff_j = max(1, min(ladder[rung_idx][0], new_remaining))
                    next_eff_t = max(1, ladder[rung_idx][1])
                    log_fn(
                        f"[ZRAM-THRASH-BACKOFF] {mods_preview or 'in-flight modules'} thrashing ZRAM at "
                        f"{t_active_slots}j {eff_t}t ({pressure_desc}); "
                        f"preserved {done_count}/{total} compiled modules, resuming with {next_eff_j}j {next_eff_t}t "
                        f"({pool_desc})"
                    )
                else:
                    code = "dep_compile_oom" if is_dependency_phase else "oom_killed"
                    final_profile = (t_active_slots, eff_t)
                    log_fn(
                        f"[FAIL] ZRAM-THRASH {mods_preview or 'module'} ({t_active_slots}j/{eff_t}t, "
                        f"cannot step down further)  {pressure_desc}"
                    )
                    error_code = code
                    diagnostic = (
                        f"ZRAM thrashing abort on {mods_preview or 'module'} at {t_active_slots}j {eff_t}t: "
                        f"{pressure_desc} (RAM limit={shared_mem_mb}MiB). "
                        f"单文件工作集持续超出物理内存并在 ZRAM 中高频换页抖动；请优化该模块的 decide +kernel 计算量、"
                        f"拆分重定理或降低单文件峰值内存至物理内存以内后重新提交。"
                    )
                    break
            elif step_up_pending and ready and rung_idx > 0:
                rung_idx -= 1
                new_remaining = total - done_count
                next_eff_j = max(1, min(ladder[rung_idx][0], new_remaining))
                next_eff_t = max(1, ladder[rung_idx][1])
                if (next_eff_j, next_eff_t) != (eff_j, eff_t):
                    stepup_steps += 1
                    log_fn(
                        f"[OOM-STEPUP] wave succeeded at {eff_j}j {eff_t}t ({done_count}/{total} compiled); "
                        f"stepping up to {next_eff_j}j {next_eff_t}t ({pool_desc})"
                    )

        total_ms = int((time.monotonic() - t_start) * 1000)
        return DagCompileResult(
            ok=error_code is None,
            compiled=compiled,
            total_ms=total_ms,
            peak_mem_mb=peak_mem_mb,
            peak_ram_mb=peak_ram_mb,
            peak_swap_mb=peak_swap_mb,
            error_code=error_code,
            diagnostic=diagnostic,
            backoff_steps=backoff_steps,
            stepup_steps=stepup_steps,
            final_profile=final_profile,
        )
