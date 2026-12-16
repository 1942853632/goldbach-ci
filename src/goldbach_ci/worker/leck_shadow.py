"""Post-verdict, kernel-only observation; never writes authoritative artifacts."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
from pathlib import Path

from ..shared.config import WorkerConfig
from ..shared.hashing import sha256_file
from ..shared.protocol import ResourceLimits
from .sandbox import ExecResult, SandboxRunner

LOG = logging.getLogger(__name__)
VERSION = "0.5.4"
PINS = {
    "leck": "f8fb07e352ca1d3a431904f8d1e4b8a466d28d13459c08c6570142bf3fd67554",
    "leck-worker": "34f18c85bd8528bf3fc6c0a5517000eb118c46c74c4f2cac0f029bdb9b349b04",
}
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
        if res.returncode == 0 and report["outcome"] == "verified" and all(
            row["state"] == "replayed" and row["replay_count"] == 1 for row in rows
        ) and module in by_name:
            return "verified"
        if res.returncode == 1 and report["outcome"] == "rejected" and any(
            row["state"] == "rejected" for row in rows
        ):
            return "rejected"
    except (KeyError, TypeError, ValueError):
        pass
    return "incomplete"


def _verified_bin_dir(release: Path) -> Path:
    if not release.is_absolute():
        raise ValueError("leck_kernel_shadow_dir must be absolute")
    bin_dir = release.resolve(strict=True) / "bin"
    for name, expected in PINS.items():
        path = bin_dir / name
        if path.is_symlink() or not path.is_file() or sha256_file(path) != expected:
            raise ValueError(f"Leck shadow {VERSION} release hash mismatch for {name}")
    return bin_dir


async def observe_kernel_shadow(
    *, cfg: WorkerConfig, work_dir: Path, base_dir: Path, limits: ResourceLimits,
    module: str, job_id: str, stop_event: asyncio.Event,
) -> None:
    if cfg.sandbox != "systemd" or not cfg.sandbox_user or platform.system() != "Linux" or platform.machine() != "x86_64":
        return
    import fcntl

    prepared = work_dir / "prepared.json"
    if not prepared.is_file():
        return
    # One observation per host; no backlog. The lock is outside the sandbox and job directory.
    fd = os.open("/run/lock/goldbach-ci-leck-shadow.lock", os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            LOG.info("Leck kernel shadow job=%s skipped=busy", job_id)
            return
        bin_dir = await asyncio.to_thread(_verified_bin_dir, Path(cfg.leck_kernel_shadow_dir))
        lean = Path(cfg.lean_bin)
        if not lean.is_absolute() or stop_event.is_set():
            return
        lean = lean.resolve(strict=True)
        scratch_mb = min(2048, limits.memory_mb // 4)
        if scratch_mb < 256:
            return
        seconds = min(120, limits.replay_timeout_s)
        sandbox = SandboxRunner(sandbox_user=cfg.sandbox_user, sandbox_slice=cfg.sandbox_slice)
        res = await sandbox.run(
            [str(bin_dir / "leck"), "verify", "--prepared", str(prepared), "--fresh", "--json",
             "--artifact-dir", "/tmp/leck-shadow", "-j1", "-t1"],
            cwd=work_dir,
            env={"PATH": f"{lean.parent}:/usr/bin:/bin", "LEAN_SYSROOT": str(lean.parent.parent),
                 "LECK_WORKER": str(bin_dir / "leck-worker"), "LECK_KERNEL": "independent",
                 "LEAN_NUM_THREADS": "1", "RUST_MIN_STACK": str(128 * 1024 * 1024),
                 "HOME": "/tmp", "TMPDIR": "/tmp"},
            readonly_paths=[work_dir, base_dir, lean.parent.parent, bin_dir], readwrite_paths=[],
            limits=limits, cpus_override=min(1.0, limits.cpus), memory_mb_override=min(8192, limits.memory_mb),
            timeout_s=seconds, runtime_max_s=seconds, scratch_mb=scratch_mb, capture_limit=CAPTURE_BYTES,
            cancel_event=stop_event,
        )
        LOG.info("Leck kernel shadow job=%s version=%s formal=accepted replay=%s wall_s=%.3f peak_mem_mb=%.1f",
                 job_id, VERSION, _replay_result(res, module), res.wall_s, res.peak_mem_mb)
    finally:
        os.close(fd)
