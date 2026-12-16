"""Leck CLI verification runner (verify_proof / refute / check_statement / audit_precompiled)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows dev hosts
    fcntl = None  # type: ignore[assignment]

from ..shared.hashing import OleanPartDigest, olean_part_paths, sha256_file
from ..shared.policy import is_base_import, is_grh_import, parse_imports_path, relpath_from_module
from ..shared.protocol import ModuleHash, ProofManifest, ResourceLimits, Verdict
from .leck_bundle import (
    _HEX64_RE,
    _chmod_tree_world_readable,
    _dedup_paths,
    _ensure_leck_store_dirs,
    _goal_env_marker_path,
    _leck_binary_signature,
    _module_olean_exists,
    _read_valid_goal_env_marker,
    _resolve_binary_path,
    _resolve_toolchain_dir,
    compute_baseline_identity,
    discover_base_olean_dirs,
)
from .leck_bundle import (
    export_module_leck_bundle as export_module_leck_bundle,
)
from .leck_bundle import (
    export_module_leck_bundle_to_file as export_module_leck_bundle_to_file,
)
from .leck_bundle import (
    index_leck_records as index_leck_records,
)
from .leck_bundle import (
    install_leck_bundle as install_leck_bundle,
)
from .leck_bundle import (
    install_leck_bundle_manifest as install_leck_bundle_manifest,
)
from .leck_bundle import (
    install_leck_bundle_manifest_from_file as install_leck_bundle_manifest_from_file,
)
from .leck_progress import (
    DEFAULT_LECK_OOM_LADDER,
    _format_failed_module_reasons,
    _LeckProgressTracker,
    _parse_json_tail,
    build_leck_ladder,
    strip_leck_progress_lines,
    supports_leck_progress_jsonl,
)
from .leck_progress import (
    LECK_PROGRESS_PREFIX as LECK_PROGRESS_PREFIX,
)
from .sandbox import SIG_XFSZ, SandboxRunner, format_exec_failure, format_mem_peak, is_sandbox_launch_failure

ALLOWED_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})

_LECK_ALLOC_OOM_RE = re.compile(
    r"std::bad_alloc|out of memory|cannot allocate memory|memory exhausted|killed by signal 9|sigkill",
    re.IGNORECASE,
)


@dataclass
class LeckOutcome:
    verdict: Verdict
    error_code: str | None = None
    diagnostic: str = ""
    manifest: ProofManifest | None = None
    replay_ms: int = 0
    peak_mem_mb: float = 0.0
    peak_ram_mb: float = 0.0
    peak_swap_mb: float = 0.0
    backoff_steps: int = 0
    final_profile: tuple[int, int] = (1, 1)
    goal_id: str | None = None
    replayed_modules: set[str] | None = None
    module_leck_keys: dict[str, str] = field(default_factory=dict)


class LeckRunner:
    """Invokes `leck match` (v1 per-job CLI + read-only base snapshot) inside SandboxRunner.

    Supports module-parallel replay with adaptive OOM backoff (`4j1t -> 2j1t -> 1j1t`).
    On OOM, every module already replayed in earlier rungs remains persisted in
    `leck_store_dir` and is reused in ~0ms on retry.
    """

    def __init__(
        self,
        *,
        sandbox: SandboxRunner,
        lean_bin: str,
        leck_bin: str,
        leck_worker_bin: str,
        oom_ladder: Sequence[tuple[int, int]] | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.lean_bin = lean_bin
        self.leck_bin = leck_bin
        self.leck_worker_bin = leck_worker_bin
        self.oom_ladder: tuple[tuple[int, int], ...] = (
            tuple((int(j), int(t)) for j, t in oom_ladder) if oom_ladder else DEFAULT_LECK_OOM_LADDER
        )

    async def audit_precompiled(
        self,
        *,
        modules: list[str],
        imports_by_module: dict[str, list[str]],
        out_root: Path,
        work_dir: Path,
        base_dir: Path,
        limits: ResourceLimits,
        log_fn: Callable[[str], None],
        cancel_event: asyncio.Event | None = None,
        timeout_s: float | None = None,
        deadline_fn: Callable[[], float] | None = None,
    ) -> LeckOutcome:
        """Audit uploaded data without importing it, then install IR-free artifacts."""
        started = time.monotonic()
        helper = Path(__file__).with_name("PrecompiledAudit.lean")
        if not helper.is_file():
            return LeckOutcome(Verdict.ERROR, "precompiled_auditor_missing", "trusted artifact auditor is unavailable")
        clean_root = work_dir / "audited-artifacts"
        clean_root.mkdir(exist_ok=True)
        clean_root.chmod(0o777)
        jobs = []
        for module in modules:
            relative = Path(relpath_from_module(module).removeprefix("lean/")).with_suffix(".olean")
            jobs.append({
                "module": module,
                "source": str(out_root / relative),
                "destination": str(clean_root / relative),
                "imports": imports_by_module[module],
            })
        request_file = work_dir / "precompiled-audit.json"
        request_file.write_text(json.dumps({"jobs": jobs}), encoding="utf-8")
        env = dict(os.environ)
        # The auditor elaborates only this shipped helper using the pinned toolchain.
        # Submitted artifacts are opened as data from their exact controller-owned paths.
        env.pop("LEAN_PATH", None)
        env.pop("LEAN_SRC_PATH", None)
        env["TMPDIR"] = str(work_dir)
        budget = float(limits.compile_timeout_s) if timeout_s is None else max(0.0, timeout_s)
        if deadline_fn is not None:
            budget = min(budget, deadline_fn() - time.monotonic())
        if budget <= 0:
            return LeckOutcome(Verdict.ERROR, "precompiled_audit_timeout", "artifact audit deadline expired")
        kwargs = {"deadline_fn": deadline_fn} if deadline_fn is not None else {}
        log_fn(f"[PRECOMPILED] Auditing {len(jobs)} modules and removing compiler metadata")
        result = await self.sandbox.run(
            [self.lean_bin, "--run", str(helper), str(request_file)],
            cwd=work_dir,
            env=env,
            limits=limits,
            timeout_s=budget,
            readonly_paths=[helper.parent, base_dir],
            readwrite_paths=[work_dir],
            cancel_event=cancel_event,
            **kwargs,
        )
        stats = {
            "replay_ms": int((time.monotonic() - started) * 1000),
            "peak_mem_mb": result.peak_mem_mb,
            "peak_ram_mb": result.peak_ram_mb,
            "peak_swap_mb": result.peak_swap_mb,
        }
        if result.cancelled:
            return LeckOutcome(Verdict.ERROR, "cancelled", "cancelled by master", **stats)
        if result.timed_out:
            return LeckOutcome(Verdict.ERROR, "precompiled_audit_timeout", "artifact audit timed out", **stats)
        if result.oom_killed:
            return LeckOutcome(Verdict.ERROR, "precompiled_audit_oom", "artifact audit exceeded its memory limit", **stats)
        if is_sandbox_launch_failure(result, sandbox_mode=getattr(self.sandbox, "mode", None)):
            stderr_line = (result.stderr or "").strip().partition("\n")[0]
            detail = f": {stderr_line}" if stderr_line else ""
            return LeckOutcome(
                Verdict.ERROR,
                "sandbox_launch_failed",
                f"sandbox launch failed during precompiled audit (exit {result.returncode}){detail}",
                **stats,
            )
        records = []
        try:
            records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
            if any(not isinstance(record, dict) for record in records):
                raise ValueError("invalid audit record")
        except (ValueError, TypeError):
            return LeckOutcome(
                Verdict.ERROR, "precompiled_cache_unusable",
                (result.stderr or result.stdout or "invalid artifact audit output")[:4000], **stats,
            )
        for record in records:
            if record.get("ok") is not True:
                error_code = str(record.get("error_code") or "precompiled_policy_violation")
                return LeckOutcome(
                    Verdict.REJECTED if error_code == "precompiled_policy_violation" else Verdict.ERROR,
                    error_code,
                    f"{record.get('module', '')}: {record.get('diagnostic', 'artifact audit failed')}", **stats,
                )
        if result.returncode != 0 or [record.get("module") for record in records] != modules:
            return LeckOutcome(
                Verdict.ERROR, "precompiled_cache_unusable",
                (result.stderr or result.stdout or "artifact audit returned incomplete results")[:4000], **stats,
            )
        try:
            for job in jobs:
                clean = Path(job["destination"])
                original = Path(job["source"])
                expected_parts = olean_part_paths(original)
                clean_parts = olean_part_paths(clean)
                if len(clean_parts) != len(expected_parts) or not all(path.is_file() for path in clean_parts):
                    raise OSError(f"audited artifact parts missing for {job['module']}")
                for source, destination in zip(clean_parts, expected_parts, strict=True):
                    os.replace(source, destination)
        except OSError as error:
            return LeckOutcome(Verdict.ERROR, "precompiled_cache_unusable", str(error), **stats)
        return LeckOutcome(Verdict.ACCEPTED, **stats)

    async def verify_submission(
        self,
        *,
        kind: str,
        module: str,
        entry_file: Path,
        statement_text: str,
        statement_imports: list[str] | None = None,
        goal_env_dir: Path | None = None,
        work_dir: Path,
        out_root: Path,
        base_dir: Path,
        leck_store_dir: Path,
        files_sha256: dict[str, str],
        limits: ResourceLimits,
        log_fn: Callable[[str], None],
        compiled_modules: list[str] | None = None,
        uses_grh: bool = False,
        cancel_event: asyncio.Event | None = None,
        timeout_s: float | None = None,
        deadline_fn: Callable[[], float] | None = None,
        compile_peak_mem_mb: float = 0.0,
        compile_backoff_steps: int = 0,
        submission_module_count: int | None = None,
        submission_modules: set[str] | None = None,
        stage_fn: Callable[[str], None] | None = None,
        precomputed_olean_digests: Mapping[str, OleanPartDigest] | None = None,
        cache_key_by_module: Mapping[str, str] | None = None,
        on_olean_hashed: Callable[[str, str, int], object] | None = None,
        precompiled: bool = False,
    ) -> LeckOutcome:
        t0 = time.monotonic()
        effective_timeout = float(limits.replay_timeout_s) if timeout_s is None else max(1.0, float(timeout_s))
        static_deadline = t0 + effective_timeout

        def current_deadline() -> float:
            return deadline_fn() if deadline_fn is not None else static_deadline
        expect_file = work_dir / "expected_statement.txt"
        effective_stmt = f"¬ ({statement_text})" if kind == "refute" else statement_text
        expect_file.write_text(effective_stmt, encoding="utf-8")
        goal_imports = [imp.strip() for imp in (statement_imports or []) if imp.strip()]

        base_dirs = discover_base_olean_dirs(base_dir)
        lean_path_parts = [str(out_root), *(str(d) for d in base_dirs)]

        base_env = dict(os.environ)
        lean_path_obj = Path(self.lean_bin)
        ro_paths = [base_dir]
        if lean_path_obj.parent != Path(".") and str(lean_path_obj.parent):
            lean_bin_dir = str(lean_path_obj.parent)
            cur_path = base_env.get("PATH", "")
            parts_p = [p for p in cur_path.split(os.pathsep) if p]
            if lean_bin_dir not in parts_p:
                base_env["PATH"] = os.pathsep.join([lean_bin_dir, *parts_p])
            ro_paths.append(lean_path_obj.parent)
        base_env["LEAN_PATH"] = os.pathsep.join(lean_path_parts)
        base_env["LECK_WORKER"] = self.leck_worker_bin
        base_env["RUST_MIN_STACK"] = str(128 * 1024 * 1024)
        base_env["TMPDIR"] = str(work_dir)

        # Build controller-owned prepared manifest so Leck never invokes `lake`.
        # Offload all `.olean` SHA-256 hashing & manifest serialization to worker threads
        # so multi-GiB proof bundles (e.g. 800-900 MiB Cut .oleans) never block the
        # asyncio event loop and starve worker heartbeats / lease renewals.
        mod_names = list(dict.fromkeys([*(compiled_modules or []), module]))
        pre_map = precomputed_olean_digests or {}
        ckey_map = cache_key_by_module or {}

        def _prepare_manifest_sync() -> tuple[list[str], bool, int, int, int, float]:
            t_prep = time.monotonic()
            hash_items: list[tuple[str, Path, list[Path]]] = []
            for mod_name in mod_names:
                rel = relpath_from_module(mod_name).removeprefix("lean/")
                olean = (out_root / rel).with_suffix(".olean")
                if not olean.is_file():
                    if precompiled:
                        raise FileNotFoundError(f"prepared artifact missing for module {mod_name}")
                    continue
                hash_items.append((mod_name, olean, olean_part_paths(olean)))

            def _hash_one(item: tuple[str, Path, list[Path]]) -> tuple[dict[str, object], int, int]:
                mod_name, olean, parts = item
                shas: list[str] = []
                reused_cnt = 0
                hashed_cnt = 0
                for idx, p in enumerate(parts):
                    pre = pre_map.get(str(p))
                    if pre is not None and pre.matches_path(p):
                        shas.append(pre.sha256)
                        reused_cnt += 1
                    else:
                        digest = sha256_file(p)
                        shas.append(digest)
                        hashed_cnt += 1
                        if idx == 0 and on_olean_hashed is not None:
                            ckey = ckey_map.get(mod_name)
                            if ckey:
                                try:
                                    on_olean_hashed(ckey, digest, p.stat().st_size)
                                except OSError:
                                    pass
                return (
                    {
                        "name": mod_name,
                        "path": str(olean),
                        "sha256": shas,
                    },
                    reused_cnt,
                    hashed_cnt,
                )

            if len(hash_items) > 1:
                with ThreadPoolExecutor(max_workers=min(4, len(hash_items))) as pool:
                    results = list(pool.map(_hash_one, hash_items))
            else:
                results = [_hash_one(it) for it in hash_items]
            prepared_modules = [r[0] for r in results]
            parts_reused = sum(r[1] for r in results)
            parts_hashed = sum(r[2] for r in results)

            eff_uses_grh = uses_grh
            if not eff_uses_grh and goal_imports:
                eff_uses_grh = any(is_grh_import(imp) for imp in goal_imports)
            if not eff_uses_grh and entry_file.is_file():
                try:
                    eff_uses_grh = any(
                        is_grh_import(imp) for imp in parse_imports_path(entry_file)
                    )
                except OSError:
                    pass

            # Always use the unified full base foundation (all available immutable base
            # modules: Mathlib, ResearchSupport.Defs, Main, Statements) regardless of
            # `uses_grh` or worker tier. This guarantees `grh` and `standard` workers
            # compute identical Leck Merkle keys and share 100% of cached `leck_record`s;
            # `uses_grh` remains strictly for policy/routing, never for splitting cache keys.
            b_mods: list[str] = []
            if any((d / "Mathlib.olean").is_file() for d in base_dirs):
                b_mods.append("Mathlib")
            if any((d / "ResearchSupport" / "Defs.olean").is_file() for d in base_dirs):
                b_mods.append("ResearchSupport.Defs")
            if any((d / "Main.olean").is_file() for d in base_dirs):
                b_mods.append("Main")
            if any((d / "Statements.olean").is_file() for d in base_dirs):
                b_mods.append("Statements")

            prepared_manifest: dict = {
                "targets": [module],
                "modules": prepared_modules,
            }
            if b_mods and base_dirs:
                prepared_manifest["baseline"] = {
                    "modules": b_mods,
                    "identity": compute_baseline_identity(base_dir, base_dirs, b_mods),
                    "search_path": [str(d) for d in base_dirs],
                }

            prepared_file_local = work_dir / "prepared.json"
            prepared_file_local.write_text(json.dumps(prepared_manifest, indent=2), encoding="utf-8")
            _ensure_leck_store_dirs(leck_store_dir)
            return b_mods, eff_uses_grh, len(prepared_modules), parts_reused, parts_hashed, time.monotonic() - t_prep

        if stage_fn is not None and len(mod_names) > 1:
            stage_fn(f"hashing {len(mod_names)} modules for leck")
        try:
            baseline_mods, uses_grh, prepared_mod_count, parts_reused, parts_hashed, prep_wall_s = await asyncio.to_thread(
                _prepare_manifest_sync
            )
        except OSError as error:
            if not precompiled:
                raise
            return LeckOutcome(
                Verdict.ERROR, "precompiled_artifact_missing", str(error),
                replay_ms=int((time.monotonic() - t0) * 1000),
            )
        if prepared_mod_count > 1 or prep_wall_s >= 1.0:
            baseline_tag = "unified" if "Main" in baseline_mods else "standard"
            log_fn(
                f"[LECK] Prepared {prepared_mod_count} modules for replay "
                f"(baseline={baseline_tag} reused={parts_reused} hashed={parts_hashed} wall={prep_wall_s:.2f}s)"
            )
        prepared_file = work_dir / "prepared.json"

        max_peak_mem_mb = 0.0
        max_peak_ram_mb = 0.0
        max_peak_swap_mb = 0.0
        frozen_goal_id: str | None = None
        needs_goal_id = any((not is_base_import(imp)) or (imp not in baseline_mods) for imp in goal_imports)
        if needs_goal_id:
            goal_budget = max(1.0, min(current_deadline() - time.monotonic(), float(max(limits.statement_timeout_s, 300))))
            log_fn(f"[LECK] Freezing expected goal with verified statement_imports={goal_imports}")
            goal_out = await self.check_statement(
                statement_text=effective_stmt,
                statement_imports=goal_imports,
                work_dir=work_dir,
                base_dir=base_dir,
                limits=limits,
                log_fn=log_fn,
                out_root=out_root,
                leck_store_dir=leck_store_dir,
                goal_env_dir=goal_env_dir,
                uses_grh=uses_grh,
                cancel_event=cancel_event,
                timeout_s=goal_budget,
                stage_fn=stage_fn,
            )
            max_peak_mem_mb = max(max_peak_mem_mb, goal_out.peak_mem_mb)
            max_peak_ram_mb = max(max_peak_ram_mb, goal_out.peak_ram_mb)
            max_peak_swap_mb = max(max_peak_swap_mb, goal_out.peak_swap_mb)
            if goal_out.verdict != Verdict.ACCEPTED or not goal_out.goal_id:
                err_code = "goal_error" if goal_out.error_code == "statement_type_error" else (goal_out.error_code or "goal_error")
                diag = goal_out.diagnostic or "failed to freeze expected goal with statement_imports"
                return LeckOutcome(
                    goal_out.verdict if goal_out.verdict != Verdict.ACCEPTED else Verdict.ERROR,
                    err_code,
                    diag,
                    replay_ms=int((time.monotonic() - t0) * 1000),
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                )
            frozen_goal_id = goal_out.goal_id

        effective_mod_count = (
            submission_module_count
            if submission_module_count is not None
            else (len(submission_modules) if submission_modules is not None else max(1, prepared_mod_count))
        )
        ladder = build_leck_ladder(
            module_count=effective_mod_count,
            max_cpus=limits.cpus,
            memory_mb=limits.memory_mb,
            raw_ladder=self.oom_ladder,
            compile_peak_mem_mb=compile_peak_mem_mb,
            compile_backoff_steps=compile_backoff_steps,
        )

        backoff_steps = 0
        use_progress = supports_leck_progress_jsonl(self.leck_bin)
        verified_sub_modules: set[str] | None = set() if (use_progress and submission_modules is not None) else None

        for rung_idx, (eff_j, eff_t) in enumerate(ladder):
            remaining_s = current_deadline() - time.monotonic()
            if remaining_s <= 0:
                replay_ms = int((time.monotonic() - t0) * 1000)
                cur_budget = max(effective_timeout, current_deadline() - t0)
                log_fn(f"[LECK] TIMEOUT before {eff_j}j/{eff_t}t attempt (budget={cur_budget:.0f}s)")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "replay_timeout",
                    f"leck kernel replay timed out (budget={cur_budget:.0f}s)",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            env = dict(base_env)
            env["LEAN_NUM_THREADS"] = str(eff_t)

            stage_label = (
                f"leck kernel replay ({eff_j}j/{eff_t}t)"
                if backoff_steps == 0
                else f"leck kernel replay ({eff_j}j/{eff_t}t, backoff #{backoff_steps})"
            )
            if stage_fn is not None:
                stage_fn(stage_label)

            goal_args = ["--goal-id", frozen_goal_id] if frozen_goal_id else ["--expect", str(expect_file)]
            cmd = [
                self.leck_bin,
                "match",
                "--prepared",
                str(prepared_file),
                "--theorem",
                module,
                *goal_args,
                "--artifact-dir",
                str(leck_store_dir),
                "--fresh",
                f"-j{eff_j}",
                f"-t{eff_t}",
                "--json",
            ]
            if use_progress:
                cmd.extend(["--progress", "jsonl"])

            tracker = _LeckProgressTracker(
                eff_j=eff_j,
                eff_t=eff_t,
                expected_replay_total=effective_mod_count,
                log_fn=log_fn,
                stage_fn=stage_fn,
                sandbox=self.sandbox,
                submission_modules=submission_modules,
                verified_sub_modules=verified_sub_modules,
            )

            goal_log = f"--goal-id {frozen_goal_id[:16]}" if frozen_goal_id else "--expect expected_statement.txt"
            log_fn(
                f"[LECK] Running: leck match --prepared prepared.json --theorem {module} {goal_log} "
                f"--fresh -j{eff_j} -t{eff_t} (rung {rung_idx + 1}/{len(ladder)})"
            )
            run_kwargs: dict[str, object] = {
                "cwd": work_dir,
                "env": env,
                "limits": limits,
                "timeout_s": remaining_s,
                "readonly_paths": ro_paths,
                "readwrite_paths": [work_dir, leck_store_dir],
                "cancel_event": cancel_event,
            }
            if use_progress:
                run_kwargs["on_stderr_line"] = tracker.handle_stderr_line
            if deadline_fn is not None:
                run_kwargs["deadline_fn"] = current_deadline
            res = await self.sandbox.run(cmd, **run_kwargs)
            max_peak_mem_mb = max(max_peak_mem_mb, res.peak_mem_mb)
            max_peak_ram_mb = max(max_peak_ram_mb, res.peak_ram_mb)
            max_peak_swap_mb = max(max_peak_swap_mb, res.peak_swap_mb)
            replay_ms = int((time.monotonic() - t0) * 1000)

            if res.cancelled:
                return LeckOutcome(
                    Verdict.ERROR,
                    "cancelled",
                    "cancelled by master",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )
            if res.timed_out:
                cur_budget = max(effective_timeout, current_deadline() - t0)
                inflight = tracker.format_in_flight()
                inflight_part = (
                    f" ({tracker.replayed_done}/{max(effective_mod_count, tracker.replayed_done)} done; in-flight: {inflight})"
                    if inflight
                    else ""
                )
                log_fn(f"[LECK] TIMEOUT at {eff_j}j/{eff_t}t wall={res.wall_s:.2f}s (budget={cur_budget:.0f}s){inflight_part}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "replay_timeout",
                    f"leck kernel replay timed out (budget={cur_budget:.0f}s){inflight_part}",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            report = _parse_json_tail(res.stdout)
            clean_stderr = strip_leck_progress_lines(res.stderr or "")
            alloc_oom = (
                not res.oom_killed
                and res.returncode != 0
                and bool(_LECK_ALLOC_OOM_RE.search(clean_stderr + "\n" + (res.stdout or "")))
            )
            if res.oom_killed or alloc_oom:
                peak_str = format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)
                inflight = tracker.format_in_flight()
                inflight_part = f" [in-flight: {inflight}]" if inflight else ""
                if rung_idx + 1 < len(ladder):
                    next_j, next_t = ladder[rung_idx + 1]
                    backoff_steps += 1
                    log_fn(
                        f"[LECK] OOM at {eff_j}j/{eff_t}t wall={res.wall_s:.2f}s peak={peak_str}{inflight_part}; "
                        f"stepping down to {next_j}j/{next_t}t (verified modules reused from artifact store)"
                    )
                    continue
                log_fn(f"[LECK] OOM at {eff_j}j/{eff_t}t (final rung) wall={res.wall_s:.2f}s peak={peak_str}{inflight_part}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "oom_killed",
                    f"leck kernel replay exceeded memory limit{inflight_part}",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            if report is None:
                raw_out = (clean_stderr or res.stdout or "").strip()
                sig_note = (
                    format_exec_failure(res, "leck")
                    if (
                        res.killed_signal is not None
                        or (res.systemd_result and res.systemd_result not in ("success", "exit-code"))
                    )
                    else ""
                )
                if sig_note and raw_out:
                    diag = f"{sig_note}\n{raw_out}"[-2000:]
                else:
                    diag = (sig_note or raw_out or f"leck exited {res.returncode}")[-2000:]
                sig_tag = f" sig={res.killed_signal_name}" if res.killed_signal_name else ""
                log_fn(f"[LECK] FAIL ({eff_j}j/{eff_t}t) rc={res.returncode}{sig_tag}: {diag}")
                launch_failed = is_sandbox_launch_failure(res, sandbox_mode=getattr(self.sandbox, "mode", None))
                verdict = (
                    Verdict.REJECTED
                    if (res.returncode == 1 or res.killed_signal == SIG_XFSZ) and not launch_failed
                    else Verdict.ERROR
                )
                if launch_failed:
                    err_code = "sandbox_launch_failed"
                elif res.killed_signal == SIG_XFSZ:
                    err_code = "fsize_limit_exceeded"
                else:
                    err_code = "leck_failed"
                return LeckOutcome(
                    verdict,
                    err_code,
                    diag,
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            matched = bool(report.get("matches_goal")) and report.get("module_outcome") == "verified"
            axioms = sorted(str(a) for a in (report.get("axioms") or []))
            forbidden_axioms = [a for a in axioms if a not in ALLOWED_AXIOMS]

            if not matched:
                code = str(report.get("code") or "goal_mismatch")
                mod_diag = _format_failed_module_reasons(report.get("modules") or ())
                diag = str(
                    report.get("reason")
                    or report.get("message")
                    or mod_diag
                    or f"leck refused submission ({code})"
                )
                log_fn(f"[LECK] REJECTED ({code}, {eff_j}j/{eff_t}t) wall={res.wall_s:.2f}s: {diag}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    code,
                    diag,
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            if forbidden_axioms:
                diag = f"forbidden axioms used: {', '.join(forbidden_axioms)}"
                log_fn(f"[LECK] REJECTED (axiom_forbidden): {diag}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "axiom_forbidden",
                    diag,
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            rests_on = [
                ModuleHash(module=str(m["module"]), sha256=str(m.get("sha256") or ""))
                for m in (report.get("rests_on") or [])
                if isinstance(m, dict) and m.get("module")
            ]
            module_leck_keys: dict[str, str] = {}
            for m in report.get("modules") or ():
                if not isinstance(m, dict):
                    continue
                mname = str(m.get("name") or m.get("module") or "").strip()
                mkey = str(m.get("key") or "").strip()
                if mname and _HEX64_RE.fullmatch(mkey):
                    module_leck_keys[mname] = mkey
            entry_sha = await asyncio.to_thread(sha256_file, entry_file)
            manifest = ProofManifest(
                module=module,
                theorem=module,
                axioms=axioms,
                rests_on=rests_on,
                defs=[],
                entry_sha256=entry_sha,
                files_sha256=files_sha256,
            )
            log_fn(
                f"[LECK] ACCEPTED {module} ({eff_j}j/{eff_t}t, backoffs={backoff_steps}) wall={res.wall_s:.2f}s "
                f"peak={format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)} axioms={axioms}"
            )
            return LeckOutcome(
                Verdict.ACCEPTED,
                manifest=manifest,
                replay_ms=replay_ms,
                peak_mem_mb=max_peak_mem_mb,
                peak_ram_mb=max_peak_ram_mb,
                peak_swap_mb=max_peak_swap_mb,
                backoff_steps=backoff_steps,
                final_profile=(eff_j, eff_t),
                replayed_modules=set(submission_modules) if submission_modules is not None else None,
                module_leck_keys=module_leck_keys,
            )

        # Unreachable because ladder is always non-empty
        return LeckOutcome(Verdict.ERROR, "leck_failed", "empty leck ladder", replay_ms=int((time.monotonic() - t0) * 1000))

    async def warm_goal_env(
        self,
        *,
        base_dir: Path,
        leck_store_dir: Path,
        goal_env_dir: Path,
        log_fn: Callable[[str], None] | None = None,
        timeout_s: float = 300.0,
    ) -> tuple[bool, str]:
        """Pre-warm the shared read-only Mathlib `goal-env` snapshot on the host (idempotent & locked)."""
        base_dirs = discover_base_olean_dirs(base_dir)
        if not base_dirs or not _module_olean_exists(base_dirs, "Mathlib"):
            return False, "Mathlib.olean not found in base_dir"

        goal_env_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(goal_env_dir, 0o755)
        except OSError:
            pass
        _ensure_leck_store_dirs(leck_store_dir)

        tc_dir = _resolve_toolchain_dir(self.lean_bin, base_dir)
        baseline_mods = ["Mathlib"]
        baseline_id = compute_baseline_identity(base_dir, base_dirs, baseline_mods)
        leck_sig = _leck_binary_signature(self.leck_bin)

        # Fast-path: if another co-located worker already warmed this exact baseline + leck binary,
        # skip spawning `leck goal warm` entirely (0ms, zero thundering herd across co-located workers).
        existing_key = _read_valid_goal_env_marker(goal_env_dir, baseline_id, leck_sig)
        if existing_key is not None:
            msg = f"env_key={existing_key[:16]} reused=True (fast-path)"
            if log_fn:
                log_fn(f"[GOAL-ENV] ready: {msg}")
            return True, msg

        lock_file = None
        lock_path = goal_env_dir / ".warm.lock"
        if fcntl is not None:
            try:
                lock_file = open(lock_path, "a+", encoding="utf-8")
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if lock_file is not None:
                    lock_file.close()
                msg = "delegated to concurrent co-located warm"
                if log_fn:
                    log_fn(f"[GOAL-ENV] another co-located worker is already warming goal-env; {msg}")
                return True, msg
            except OSError:
                if lock_file is not None:
                    lock_file.close()
                    lock_file = None

        try:
            # Double-check marker after acquiring host lock
            existing_key = _read_valid_goal_env_marker(goal_env_dir, baseline_id, leck_sig)
            if existing_key is not None:
                msg = f"env_key={existing_key[:16]} reused=True (fast-path)"
                if log_fn:
                    log_fn(f"[GOAL-ENV] ready: {msg}")
                return True, msg

            # Isolate `leck goal warm` artifact store in a disposable temp dir so running as root
            # never leaves root-owned 0755/0600 files inside the shared `cache/leck` store.
            with tempfile.TemporaryDirectory(prefix="leck-goal-warm-") as warm_artifact_dir:
                cmd: list[str] = [
                    self.leck_bin,
                    "goal",
                    "warm",
                    "--toolchain-dir",
                    str(tc_dir),
                    "--worker",
                    self.leck_worker_bin,
                    "--artifact-dir",
                    warm_artifact_dir,
                    "--goal-env-dir",
                    str(goal_env_dir),
                    "--baseline-module",
                    "Mathlib",
                    "--baseline-identity",
                    baseline_id,
                    "--json",
                ]
                for d in base_dirs:
                    cmd.extend(["--base-search-path", str(d)])

                env = dict(os.environ)
                env.pop("LEAN_PATH", None)
                env["LECK_WORKER"] = self.leck_worker_bin
                env["RUST_MIN_STACK"] = str(128 * 1024 * 1024)
                lean_path_obj = _resolve_binary_path(self.lean_bin)
                if lean_path_obj is not None:
                    lean_bin_dir = str(lean_path_obj.parent)
                    parts_p = [p for p in env.get("PATH", "").split(os.pathsep) if p]
                    if lean_bin_dir not in parts_p:
                        env["PATH"] = os.pathsep.join([lean_bin_dir, *parts_p])

                t0 = time.monotonic()
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                        env=env,
                    )
                    stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=max(10.0, timeout_s))
                except TimeoutError:
                    try:
                        proc.kill()  # type: ignore[possibly-undefined]
                        await proc.wait()  # type: ignore[possibly-undefined]
                    except Exception:
                        pass
                    msg = f"leck goal warm timed out after {timeout_s:.0f}s"
                    if log_fn:
                        log_fn(f"[GOAL-ENV] {msg}")
                    return False, msg
                except OSError as exc:
                    msg = f"leck goal warm spawn failed: {exc}"
                    if log_fn:
                        log_fn(f"[GOAL-ENV] {msg}")
                    return False, msg

            stdout = stdout_b.decode("utf-8", errors="replace")
            stderr = stderr_b.decode("utf-8", errors="replace")
            wall_s = time.monotonic() - t0
            report = _parse_json_tail(stdout)
            if proc.returncode != 0 or report is None:
                diag = (stderr or stdout or f"rc={proc.returncode}").strip()[-1000:]
                if log_fn:
                    log_fn(f"[GOAL-ENV] warm failed (rc={proc.returncode}, wall={wall_s:.2f}s): {diag}")
                return False, diag

            env_key = str(report.get("env_key") or "")
            reused = bool(report.get("reused"))
            snap_bytes = int(report.get("snapshot_bytes") or 0)
            if env_key:
                _chmod_tree_world_readable(goal_env_dir / env_key)
                marker_path = _goal_env_marker_path(goal_env_dir, baseline_id)
                tmp_marker = goal_env_dir / f".warmed-{baseline_id[:16]}-{os.getpid()}.tmp"
                try:
                    tmp_marker.write_text(
                        json.dumps(
                            {
                                "baseline_identity": baseline_id,
                                "env_key": env_key,
                                "leck_bin": leck_sig[0],
                                "leck_mtime_ns": leck_sig[1],
                            }
                        ),
                        encoding="utf-8",
                    )
                    os.chmod(tmp_marker, 0o644)
                    os.replace(tmp_marker, marker_path)
                except OSError:
                    try:
                        tmp_marker.unlink(missing_ok=True)
                    except OSError:
                        pass
            msg = (
                f"env_key={env_key[:16]} reused={reused} "
                f"snapshot={snap_bytes / (1024 * 1024):.1f}MiB wall={wall_s:.2f}s"
            )
            if log_fn:
                log_fn(f"[GOAL-ENV] ready: {msg}")
            return True, msg
        finally:
            if lock_file is not None:
                try:
                    if fcntl is not None:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    lock_file.close()
                except OSError:
                    pass

    async def check_statement(
        self,
        *,
        statement_text: str,
        statement_imports: list[str],
        work_dir: Path,
        base_dir: Path,
        limits: ResourceLimits,
        log_fn: Callable[[str], None],
        out_root: Path | None = None,
        leck_store_dir: Path | None = None,
        goal_env_dir: Path | None = None,
        uses_grh: bool = False,
        cancel_event: asyncio.Event | None = None,
        timeout_s: float | None = None,
        stage_fn: Callable[[str], None] | None = None,
    ) -> LeckOutcome:
        """Check and freeze one Lean proposition via `leck goal` inside SandboxRunner."""
        t0 = time.monotonic()
        effective_timeout = (
            float(limits.statement_timeout_s) if timeout_s is None else max(1.0, float(timeout_s))
        )
        base_dirs = discover_base_olean_dirs(base_dir)
        imports = list(statement_imports)
        if not imports and _module_olean_exists(base_dirs, "Mathlib"):
            imports = ["Mathlib"]

        body = (statement_text or "").strip()
        if imports:
            stmt_src = "\n".join(f"import {imp}" for imp in imports) + "\n\n" + body + "\n"
        else:
            stmt_src = body + "\n"
        stmt_file = work_dir / "statement.lean"
        stmt_file.write_text(stmt_src, encoding="utf-8")

        store_dir = leck_store_dir or (work_dir / "leck-store")
        _ensure_leck_store_dirs(store_dir)
        tc_dir = _resolve_toolchain_dir(self.lean_bin, base_dir)

        has_community_oleans = bool(out_root is not None and out_root.is_dir() and any(out_root.rglob("*.olean")))
        is_pure_mathlib = imports == ["Mathlib"] and not has_community_oleans

        cmd: list[str] = [
            self.leck_bin,
            "goal",
            str(stmt_file),
            "--toolchain-dir",
            str(tc_dir),
            "--worker",
            self.leck_worker_bin,
            "--artifact-dir",
            str(store_dir),
            "--json",
        ]
        if goal_env_dir is not None:
            cmd.extend(["--goal-env-dir", str(goal_env_dir)])
        if has_community_oleans and out_root is not None:
            cmd.extend(["--search-path", str(out_root)])
        if base_dirs:
            for d in base_dirs:
                cmd.extend(["--base-search-path", str(d)])
            if is_pure_mathlib:
                baseline_mods = ["Mathlib"]
            else:
                baseline_mods = []
                if _module_olean_exists(base_dirs, "Mathlib"):
                    baseline_mods.append("Mathlib")
                if _module_olean_exists(base_dirs, "ResearchSupport.Defs"):
                    baseline_mods.append("ResearchSupport.Defs")
                if _module_olean_exists(base_dirs, "Main"):
                    baseline_mods.append("Main")
                if _module_olean_exists(base_dirs, "Statements"):
                    baseline_mods.append("Statements")
                for imp in imports:
                    if is_base_import(imp) and imp not in baseline_mods and _module_olean_exists(base_dirs, imp):
                        baseline_mods.append(imp)
            if baseline_mods:
                for bm in baseline_mods:
                    cmd.extend(["--baseline-module", bm])
                cmd.extend(["--baseline-identity", compute_baseline_identity(base_dir, base_dirs, baseline_mods)])

        env = dict(os.environ)
        env.pop("LEAN_PATH", None)
        env["LECK_WORKER"] = self.leck_worker_bin
        env["RUST_MIN_STACK"] = str(128 * 1024 * 1024)
        env["TMPDIR"] = str(work_dir)

        ro_paths: list[Path] = [base_dir]
        if tc_dir.exists():
            ro_paths.append(tc_dir)
        for bin_str in (self.lean_bin, self.leck_bin, self.leck_worker_bin):
            resolved_bin = _resolve_binary_path(bin_str)
            if resolved_bin is not None:
                ro_paths.append(resolved_bin.parent)
                if bin_str == self.lean_bin:
                    lean_bin_dir = str(resolved_bin.parent)
                    parts_p = [p for p in env.get("PATH", "").split(os.pathsep) if p]
                    if lean_bin_dir not in parts_p:
                        env["PATH"] = os.pathsep.join([lean_bin_dir, *parts_p])
        if goal_env_dir is not None and goal_env_dir.exists():
            ro_paths.append(goal_env_dir)
        if out_root is not None and out_root.exists():
            ro_paths.append(out_root)
        ro_paths = _dedup_paths(ro_paths)

        log_fn(
            f"[STMT] Running: leck goal statement.lean (imports={imports or ['Init']}, "
            f"community_oleans={has_community_oleans}, timeout={effective_timeout:.0f}s)"
        )
        res = await self.sandbox.run(
            cmd,
            cwd=work_dir,
            env=env,
            limits=limits,
            timeout_s=effective_timeout,
            readonly_paths=ro_paths,
            readwrite_paths=[work_dir, store_dir],
            cancel_event=cancel_event,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        if res.cancelled:
            log_fn(f"[STMT] CANCELLED wall={res.wall_s:.2f}s")
            return LeckOutcome(
                Verdict.ERROR,
                "cancelled",
                "cancelled by master",
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        if res.timed_out:
            log_fn(f"[STMT] TIMEOUT wall={res.wall_s:.2f}s (budget={effective_timeout:.0f}s)")
            return LeckOutcome(
                Verdict.ERROR,
                "statement_timeout",
                f"leck goal timed out (budget={effective_timeout:.0f}s)",
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        alloc_oom = (
            not res.oom_killed
            and res.returncode != 0
            and bool(_LECK_ALLOC_OOM_RE.search((res.stderr or "") + "\n" + (res.stdout or "")))
        )
        if res.oom_killed or alloc_oom:
            peak_str = format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)
            log_fn(f"[STMT] OOM wall={res.wall_s:.2f}s peak={peak_str}")
            return LeckOutcome(
                Verdict.ERROR,
                "statement_oom",
                "leck goal exceeded memory limit",
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        report = _parse_json_tail(res.stdout)
        if report is None:
            raw_out = (res.stderr or res.stdout or "").strip()
            sig_note = (
                format_exec_failure(res, "leck goal")
                if (
                    res.killed_signal is not None
                    or (res.systemd_result and res.systemd_result not in ("success", "exit-code"))
                )
                else ""
            )
            if sig_note and raw_out:
                diag = f"{sig_note}\n{raw_out}"[-2000:]
            else:
                diag = (sig_note or raw_out or f"leck goal exited {res.returncode}")[-2000:]
            sig_tag = f" sig={res.killed_signal_name}" if res.killed_signal_name else ""
            if is_sandbox_launch_failure(res, sandbox_mode=getattr(self.sandbox, "mode", None)):
                err_code = "sandbox_launch_failed"
            elif res.killed_signal == SIG_XFSZ:
                err_code = "fsize_limit_exceeded"
            else:
                err_code = "leck_failed"
            log_fn(f"[STMT] ERROR ({err_code}) rc={res.returncode}{sig_tag} wall={res.wall_s:.2f}s: {diag}")
            return LeckOutcome(
                Verdict.ERROR,
                err_code,
                diag,
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        outcome = str(report.get("outcome") or "")
        code = str(report.get("code") or "")
        snap_hit = bool(report.get("env_snapshot_hit"))
        cache_hit = bool(report.get("goal_cache_hit"))
        fb_reason = report.get("env_snapshot_fallback_reason")
        if stage_fn is not None and is_pure_mathlib and not snap_hit and not cache_hit and fb_reason:
            stage_fn("Leck 正在核验题面 · 完整导入")

        if outcome == "verified" and res.returncode == 0:
            goal_id = str(report.get("goal_id") or "")
            obj_sha = str(report.get("object") or "")
            peak_str = format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)
            fb_part = f" fallback={fb_reason}" if fb_reason else ""
            log_fn(
                f"[STMT] ACCEPTED wall={res.wall_s:.2f}s peak={peak_str} "
                f"goal_id={goal_id[:16]} object={obj_sha[:16]} "
                f"cache_hit={cache_hit} snap_hit={snap_hit}{fb_part}"
            )
            return LeckOutcome(
                Verdict.ACCEPTED,
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
                goal_id=goal_id or None,
            )

        if outcome == "rejected":
            diag = str(
                report.get("reason") or report.get("message") or res.stderr or "statement failed elaboration"
            ).strip()[-2000:]
            log_fn(f"[STMT] REJECTED (statement_type_error) wall={res.wall_s:.2f}s: {diag}")
            return LeckOutcome(
                Verdict.REJECTED,
                "statement_type_error",
                diag,
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        err_map = {
            "resource_exhausted": "statement_resource_exhausted",
            "import_error": "statement_import_error",
            "setup_error": "statement_setup_error",
            "worker_error": "statement_worker_error",
        }
        err_code = err_map.get(code, f"statement_{code}" if code else "leck_failed")
        diag = str(
            report.get("reason") or report.get("message") or res.stderr or f"leck goal incomplete ({code or res.returncode})"
        ).strip()[-2000:]
        log_fn(f"[STMT] ERROR ({err_code}) wall={res.wall_s:.2f}s: {diag}")
        return LeckOutcome(
            Verdict.ERROR,
            err_code,
            diag,
            replay_ms=elapsed_ms,
            peak_mem_mb=res.peak_mem_mb,
        )
