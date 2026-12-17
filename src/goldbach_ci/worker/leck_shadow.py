"""Post-verdict, kernel-only observation; never writes authoritative artifacts."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import re
import shutil
from collections.abc import Mapping
from pathlib import Path

from ..shared.config import WorkerConfig
from ..shared.hashing import sha256_file
from ..shared.protocol import ResourceLimits
from .sandbox import ExecResult, SandboxRunner

LOG = logging.getLogger(__name__)
VERSION = "0.5.4"
PINS: dict[str, str] = {
    "leck": "f8fb07e352ca1d3a431904f8d1e4b8a466d28d13459c08c6570142bf3fd67554",
    "leck-worker": "34f18c85bd8528bf3fc6c0a5517000eb118c46c74c4f2cac0f029bdb9b349b04",
}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CAPTURE_BYTES = 2 * 1024 * 1024


def _replay_result(res: ExecResult, module: str) -> str:
    if res.cancelled:
        return "cancelled"
    if res.timed_out:
        return "timeout"
    if res.oom_killed:
        return "oom"
    if len(res.stdout.encode()) > CAPTURE_BYTES:
        return "incomplete"
    try:
        report = json.loads(res.stdout)
        rows = report["modules"]
        by_name = {row["name"]: row for row in rows}
        if report["targets"] != [module] or len(rows) != len(by_name):
            return "incomplete"
        if (
            res.returncode == 0
            and report["outcome"] == "verified"
            and all(row["state"] == "replayed" and row["replay_count"] == 1 for row in rows)
            and module in by_name
        ):
            return "verified"
        if res.returncode == 1 and report["outcome"] == "rejected" and any(
            row["state"] == "rejected" for row in rows
        ):
            return "rejected"
    except (KeyError, TypeError, ValueError):
        pass
    return "incomplete"


def _failure_detail(res: ExecResult) -> str:
    text = (res.stderr or res.stdout or "").strip()
    if not text:
        return ""
    one_line = " ".join(text.split())
    return one_line[:240]


def _resolve_effective_pins(custom_pins: Mapping[str, str] | None) -> dict[str, str]:
    if not custom_pins:
        return dict(PINS)
    resolved: dict[str, str] = {}
    for name in PINS:
        raw = str(custom_pins.get(name, "")).strip().lower()
        if not _HEX64_RE.fullmatch(raw):
            raise ValueError(f"Invalid leck_kernel_shadow_pins SHA-256 for {name}")
        resolved[name] = raw
    return resolved


def _verified_bin_dir(release: Path, custom_pins: Mapping[str, str] | None = None) -> Path:
    if not release.is_absolute():
        raise ValueError("leck_kernel_shadow_dir must be absolute")
    pins = _resolve_effective_pins(custom_pins)
    bin_dir = release.resolve(strict=True) / "bin"
    for name, expected in pins.items():
        path = bin_dir / name
        if path.is_symlink() or not path.is_file() or sha256_file(path) != expected:
            raise ValueError(f"Leck shadow {VERSION} hash mismatch for {name}")
    return bin_dir


async def observe_kernel_shadow(
    *,
    cfg: WorkerConfig,
    work_dir: Path,
    base_dir: Path,
    limits: ResourceLimits,
    module: str,
    job_id: str,
    stop_event: asyncio.Event,
    formal_replay_ms: int | None = None,
) -> None:
    if (
        cfg.sandbox != "systemd"
        or not cfg.sandbox_user
        or platform.system() != "Linux"
        or platform.machine() != "x86_64"
    ):
        return
    import fcntl

    prepared = work_dir / "prepared.json"
    if stop_event.is_set() or not prepared.is_file():
        return
    release = Path(cfg.leck_kernel_shadow_dir)
    if not release.is_absolute():
        raise ValueError("leck_kernel_shadow_dir must be absolute")
    if not release.is_dir():
        LOG.info("Leck kernel shadow job=%s skipped=release_unavailable path=%s", job_id, release)
        return

    lean_exe = shutil.which(cfg.lean_bin)
    lean = Path(lean_exe).resolve() if lean_exe else None
    if lean is None or not (lean.parent.parent / "lib" / "lean" / "Init.olean").is_file():
        LOG.info("Leck kernel shadow job=%s skipped=lean_sysroot_unavailable lean_bin=%s", job_id, cfg.lean_bin)
        return

    # One observation per host; no backlog. The lock is outside the sandbox and job directory.
    fd = os.open("/run/lock/goldbach-ci-leck-shadow.lock", os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            LOG.info("Leck kernel shadow job=%s skipped=busy", job_id)
            return
        bin_dir = await asyncio.to_thread(_verified_bin_dir, release, cfg.leck_kernel_shadow_pins)
        if stop_event.is_set():
            return
        scratch_mb = min(2048, limits.memory_mb // 4)
        if scratch_mb < 256:
            return
        eff_j = max(1, min(16, int(cfg.leck_kernel_shadow_jobs)))
        eff_t = max(1, min(16, int(cfg.leck_kernel_shadow_threads)))
        cpus_cap = min(cfg.leck_kernel_shadow_max_cpus or float(eff_j * eff_t), limits.cpus)
        mem_cap = min(max(1024, int(cfg.leck_kernel_shadow_memory_mb)), limits.memory_mb)
        seconds = min(max(10, int(cfg.leck_kernel_shadow_timeout_s)), limits.replay_timeout_s)
        sandbox = SandboxRunner(sandbox_user=cfg.sandbox_user, sandbox_slice=cfg.sandbox_slice)
        res = await sandbox.run(
            [
                str(bin_dir / "leck"),
                "verify",
                "--prepared",
                str(prepared),
                "--fresh",
                "--json",
                "--artifact-dir",
                "/tmp/leck-shadow",
                f"-j{eff_j}",
                f"-t{eff_t}",
            ],
            cwd=work_dir,
            env={
                "PATH": f"{lean.parent}:/usr/bin:/bin",
                "LEAN_SYSROOT": str(lean.parent.parent),
                "LECK_WORKER": str(bin_dir / "leck-worker"),
                "LECK_KERNEL": "independent",
                "LEAN_NUM_THREADS": str(eff_t),
                "RUST_MIN_STACK": str(128 * 1024 * 1024),
                "HOME": "/tmp",
                "TMPDIR": "/tmp",
            },
            readonly_paths=[work_dir, base_dir, lean.parent.parent, bin_dir],
            readwrite_paths=[],
            limits=limits,
            cpus_override=cpus_cap,
            memory_mb_override=mem_cap,
            timeout_s=seconds,
            runtime_max_s=seconds,
            scratch_mb=scratch_mb,
            capture_limit=CAPTURE_BYTES,
            cancel_event=stop_event,
        )
        replay = _replay_result(res, module)
        formal_ms_str = str(formal_replay_ms) if formal_replay_ms is not None else "-"
        if replay == "verified":
            LOG.info(
                "Leck kernel shadow job=%s module=%s version=%s profile=%dj%dt formal=accepted "
                "formal_replay_ms=%s replay=%s wall_s=%.3f peak_mem_mb=%.1f",
                job_id,
                module,
                VERSION,
                eff_j,
                eff_t,
                formal_ms_str,
                replay,
                res.wall_s,
                res.peak_mem_mb,
            )
        else:
            LOG.warning(
                "Leck kernel shadow job=%s module=%s version=%s profile=%dj%dt formal=accepted "
                "formal_replay_ms=%s replay=%s rc=%d wall_s=%.3f peak_mem_mb=%.1f detail=%s",
                job_id,
                module,
                VERSION,
                eff_j,
                eff_t,
                formal_ms_str,
                replay,
                res.returncode,
                res.wall_s,
                res.peak_mem_mb,
                _failure_detail(res),
            )
    finally:
        os.close(fd)
