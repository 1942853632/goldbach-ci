"""Goldbach CI v4 Worker Agent: outbound-only HTTP long-poll, heartbeat, log streaming & graceful drain."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import shutil
import signal
import socket
import subprocess as subprocess
import tempfile
import time
import tomllib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from graphlib import TopologicalSorter
from pathlib import Path
from typing import Any

import httpx2

import goldbach_ci as _goldbach_ci_pkg

from .. import __version__
from ..shared.config import WorkerConfig
from ..shared.hashing import (
    OLEAN_SPLIT_MAX_WIRE_BYTES,
    OleanPartDigest,
    compute_cache_key,
    hash_olean_parts,
    sha256_and_md5_b64_file,
    sha256_bytes,
    sha256_file,
)
from ..shared.policy import extract_and_validate_tar_gz, is_grh_import, parse_imports_path, relpath_from_module
from ..shared.protocol import (
    ActiveJobProgress,
    ArtifactDescriptor,
    ArtifactKind,
    BaseSnapshotRef,
    JobKind,
    JobLogAppendRequest,
    JobMetrics,
    JobPhase,
    JobPhaseUpdateRequest,
    JobResultRequest,
    JobResultResponse,
    ResourceLimits,
    Verdict,
    WorkerHeartbeatRequest,
    WorkerHeartbeatResponse,
    WorkerLeaseRequest,
    WorkerLeaseResponse,
    compute_effective_completion_ratio,
)
from .cache import SharedLocalCache
from .compiler import CompiledModule, DagCompiler, DagCompileResult
from .dep_resolver import WorkerDepResolverMixin
from .leck_runner import (
    LeckRunner,
    discover_base_olean_dirs,
    export_module_leck_bundle_to_file,
    index_leck_records,
    install_leck_bundle_manifest,
)
from .leck_shadow import observe_kernel_shadow
from .mock_executor import WorkerMockExecutorMixin
from .runtime_helpers import (
    _ORPHAN_REAP_INTERVAL_S,
    _OWNER_META_FILE,
    _await_with_cancel,
    _detect_leck_version,
    _JobCancelledError,
    _OssTrafficAccumulator,
    _read_disk_package_version,
    _worker_id_from_jwt,
    reap_orphan_work_dirs,
)
from .sandbox import SandboxRunner, sandbox_cpu_observer
from .sysinfo import sample_host_telemetry, sample_self_process_telemetry
from .transfer import WorkerTransferMixin

_DEFAULT_INSTALL_LECK_BUNDLE_MANIFEST = install_leck_bundle_manifest
LOG = logging.getLogger("goldbach_ci.worker")


class WorkerAgent(WorkerTransferMixin, WorkerDepResolverMixin, WorkerMockExecutorMixin):
    def _olean_split_max_wire_bytes(self) -> int:
        return OLEAN_SPLIT_MAX_WIRE_BYTES

    def _sha256_file_fn(self) -> Callable[[Path], str]:
        return sha256_file

    def _get_install_leck_bundle_manifest(self) -> tuple[Callable[..., Any], bool]:
        return install_leck_bundle_manifest, (
            install_leck_bundle_manifest is not _DEFAULT_INSTALL_LECK_BUNDLE_MANIFEST
        )

    def __init__(self, cfg: WorkerConfig, *, http_client: httpx2.AsyncClient | None = None) -> None:
        self.cfg = cfg
        self.master_url = cfg.master_url.rstrip("/")
        self.work_dir = Path(cfg.work_dir).resolve()
        self.base_dir = Path(cfg.base_dir).resolve()
        self.goal_env_dir = Path(cfg.goal_env_dir).resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._leck_version = "mock" if cfg.mock_executor else _detect_leck_version(cfg.leck_bin)

        self.cache = SharedLocalCache(
            Path(cfg.cache_dir),
            max_gb=cfg.max_cache_gb,
            low_watermark_ratio=cfg.cache_low_watermark_ratio,
            min_free_gb=cfg.cache_min_free_disk_gb,
        )
        self._cache_eviction_cursor: int = self.cache.get_eviction_cursor()
        self._oss_traffic = _OssTrafficAccumulator()
        self._worker_id = _worker_id_from_jwt(cfg.worker_jwt)
        self.sandbox = SandboxRunner(
            mode=cfg.sandbox,
            sandbox_user=cfg.sandbox_user,
            sandbox_slice=cfg.sandbox_slice,
            sandbox_swap_mb=cfg.sandbox_swap_mb,
            worker_id=self._worker_id,
        )
        self.compiler = DagCompiler(
            sandbox=self.sandbox,
            lean_bin=cfg.lean_bin,
            max_parallel=cfg.max_parallel_modules,
            oom_ladder=cfg.oom_backoff_ladder,
            thrash_watch_enabled=cfg.thrash_watch_enabled,
            thrash_poll_interval_s=cfg.thrash_poll_interval_s,
            thrash_swap_mb=cfg.thrash_swap_mb,
            thrash_psi_some_avg60=cfg.thrash_psi_some_avg60,
            thrash_backoff_sustain_s=cfg.thrash_backoff_sustain_s,
            thrash_abort_sustain_s=cfg.thrash_abort_sustain_s,
        )
        self.leck = LeckRunner(
            sandbox=self.sandbox,
            lean_bin=cfg.lean_bin,
            leck_bin=cfg.leck_bin,
            leck_worker_bin=cfg.leck_worker_bin,
            oom_ladder=cfg.leck_oom_backoff_ladder,
        )
        self._external_client = http_client is not None
        self._client = http_client or httpx2.AsyncClient(
            base_url=self.master_url,
            headers={"Authorization": f"Bearer {cfg.worker_jwt}"},
            timeout=httpx2.Timeout(45.0, connect=10.0),
        )
        self._stop = asyncio.Event()
        self._drain = False
        self._current_job: ActiveJobProgress | None = None
        self._current_job_dir: Path | None = None
        self._current_job_limits: ResourceLimits | None = None
        self._current_job_log_fn: Any = None
        self._current_job_peak_mem_mb: float = 0.0
        self._last_orphan_reap_ts: float = 0.0
        self._orphan_reap_jitter_s: float = random.uniform(-60.0, 60.0)
        self._orphan_reap_task: asyncio.Task[None] | None = None
        self._current_cancel: asyncio.Event | None = None
        self._current_log_file: Path | None = None
        self._current_log_offset: int = 0
        self._target_snapshot: BaseSnapshotRef | None = None
        self._base_snapshot_id: str | None = self._read_local_snapshot_id()
        self._warm_task: asyncio.Task[None] | None = None
        self._package_init_path: Path | None = (
            Path(_goldbach_ci_pkg.__file__).resolve() if getattr(_goldbach_ci_pkg, "__file__", None) else None
        )

    def _detect_local_upgrade_drift(self) -> str | None:
        """Detect on-disk package or worker.toml leck binary upgrades without looping external nodes.

        Only triggers when the *local disk* differs from the currently running process, so an
        external worker whose disk has not been upgraded yet will NEVER crash-loop.
        """
        if not self.cfg.auto_restart_on_upgrade or self.cfg.mock_executor:
            return None
        disk_ver = _read_disk_package_version(self._package_init_path)
        if disk_ver and disk_ver != __version__:
            return f"installed package upgraded on disk ({__version__} -> {disk_ver})"
        cfg_path = Path(self.cfg.config_path) if self.cfg.config_path else None
        if cfg_path is not None and cfg_path.is_file():
            try:
                raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
            except Exception:
                return None
            if not os.environ.get("CI_WORKER_LECK_BIN"):
                disk_leck = str(raw.get("leck_bin") or "").strip()
                if disk_leck and disk_leck != self.cfg.leck_bin:
                    return f"worker.toml leck_bin updated ({self.cfg.leck_bin} -> {disk_leck})"
            if not os.environ.get("CI_WORKER_LECK_WORKER_BIN"):
                disk_lw = str(raw.get("leck_worker_bin") or "").strip()
                if disk_lw and disk_lw != self.cfg.leck_worker_bin:
                    return f"worker.toml leck_worker_bin updated ({self.cfg.leck_worker_bin} -> {disk_lw})"
        return None

    def _check_local_upgrade_drift(self) -> bool:
        if self._stop.is_set():
            return False
        reason = self._detect_local_upgrade_drift()
        if reason is None:
            return False
        LOG.info("Local upgrade drift detected (%s); scheduling graceful restart after active job", reason)
        self.request_graceful_stop()
        return True

    def _read_local_snapshot_id(self) -> str | None:
        marker = self.base_dir / "SNAPSHOT_ID"
        return marker.read_text(encoding="ascii").strip() if marker.is_file() else None

    def request_graceful_stop(self) -> None:
        LOG.info("Graceful shutdown requested: will stop claiming new jobs and finish active job if any")
        self._stop.set()

    async def close(self) -> None:
        if not self._external_client:
            await self._client.aclose()

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.cfg.worker_jwt}"}

    # ── main lifecycle ────────────────────────────────────────────────

    async def run_forever(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.request_graceful_stop)
            except (NotImplementedError, RuntimeError):
                pass

        await asyncio.to_thread(
            reap_orphan_work_dirs,
            self.work_dir,
            current_worker_id=self._worker_id,
            active_job_dir=self._current_job_dir,
        )
        self._last_orphan_reap_ts = time.monotonic()

        hb_task = asyncio.create_task(self._heartbeat_loop(), name="worker-heartbeat")
        self._maybe_start_goal_env_warm()
        try:
            while not self._stop.is_set():
                if self._check_local_upgrade_drift():
                    break
                if self._drain:
                    await self._sleep(2.0)
                    continue
                if self._target_snapshot and self._target_snapshot.snapshot_id != self._base_snapshot_id:
                    await self._sync_base_snapshot(self._target_snapshot)
                try:
                    processed = await self.run_one_job(wait_s=self.cfg.lease_wait_s)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    LOG.warning("Worker poll loop error (will retry): %s", exc, exc_info=True)
                    await self._sleep(2.0)
                    continue
                if not processed:
                    await self._sleep(0.2)
        finally:
            self._stop.set()
            hb_task.cancel()
            if self._warm_task is not None and not self._warm_task.done():
                self._warm_task.cancel()
            if self._orphan_reap_task is not None and not self._orphan_reap_task.done():
                self._orphan_reap_task.cancel()
            await asyncio.gather(
                hb_task,
                *([] if self._warm_task is None else [self._warm_task]),
                *([] if self._orphan_reap_task is None else [self._orphan_reap_task]),
                return_exceptions=True,
            )
            await self.close()

    def _maybe_start_orphan_reap(self) -> None:
        if self._orphan_reap_task is not None and not self._orphan_reap_task.done():
            return

        async def _run_reap() -> None:
            try:
                await asyncio.to_thread(
                    reap_orphan_work_dirs,
                    self.work_dir,
                    current_worker_id=self._worker_id,
                    active_job_dir=self._current_job_dir,
                )
            except Exception as exc:
                LOG.warning("Background orphan work_dir reap failed: %s", exc)

        self._orphan_reap_task = asyncio.create_task(_run_reap(), name="orphan-work-reap")

    def _maybe_start_goal_env_warm(self) -> None:
        if self.cfg.mock_executor or not self.cfg.auto_warm_goal_env:
            return
        if self._warm_task is not None and not self._warm_task.done():
            return
        self._warm_task = asyncio.create_task(self._warm_goal_env_background(), name="goal-env-warm")

    async def _warm_goal_env_background(self) -> None:
        try:
            ok, detail = await self.leck.warm_goal_env(
                base_dir=self.base_dir,
                leck_store_dir=self.cache.root / "leck",
                goal_env_dir=self.goal_env_dir,
                log_fn=LOG.info,
            )
            if not ok:
                LOG.warning("Background goal-env warm skipped/failed (will fall back to full import): %s", detail)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            LOG.warning("Background goal-env warm error (will fall back to full import): %s", exc)

    async def send_heartbeat_once(self) -> WorkerHeartbeatResponse | None:
        telem = await asyncio.to_thread(
            sample_host_telemetry,
            self.work_dir,
            sandbox_slice=self.cfg.sandbox_slice,
            cache_dir=self.cache.root,
            cache_max_gb=self.cfg.max_cache_gb,
            cache_low_ratio=self.cfg.cache_low_watermark_ratio,
            disk_min_free_gb=self.cfg.cache_min_free_disk_gb,
        )
        self_telem = sample_self_process_telemetry()
        sb = self.sandbox.get_live_usage_detail()
        worker_cpu_cores = round(self_telem.cpu_cores + sb.cpu_cores, 2)
        worker_ram_mb = round(self_telem.mem_mb + sb.ram_mb, 1)
        worker_swap_mb = round(sb.swap_mb, 1)
        worker_mem_mb = round(self_telem.mem_mb + sb.mem_mb, 1)
        if self._current_job is not None:
            self._current_job_peak_mem_mb = round(
                max(self._current_job_peak_mem_mb, sb.peak_mem_mb, worker_mem_mb), 1
            )
            self._current_job.peak_mem_mb = self._current_job_peak_mem_mb
            worker_peak_mem_mb = self._current_job_peak_mem_mb
        else:
            worker_peak_mem_mb = worker_mem_mb
        evict_cursor = max(self._cache_eviction_cursor, self.cache.get_eviction_cursor())
        traffic_delta = self._oss_traffic.drain()
        req = WorkerHeartbeatRequest(
            hostname=telem.hostname,
            cpu_cores=telem.cpu_cores,
            cpu_pct=telem.cpu_pct,
            mem_used_mb=telem.mem_used_mb,
            mem_total_mb=telem.mem_total_mb,
            disk_free_gb=telem.disk_free_gb,
            disk_total_gb=telem.disk_total_gb,
            disk_used_gb=telem.disk_used_gb,
            disk_min_free_gb=telem.disk_min_free_gb,
            cache_total_gb=telem.cache_total_gb,
            cache_max_gb=telem.cache_max_gb,
            cache_low_gb=telem.cache_low_gb,
            cache_small_gb=telem.cache_small_gb,
            cache_small_files=telem.cache_small_files,
            cache_large_gb=telem.cache_large_gb,
            cache_large_files=telem.cache_large_files,
            cache_ephemeral_gb=telem.cache_ephemeral_gb,
            work_used_gb=telem.work_used_gb,
            worker_cpu_cores=worker_cpu_cores,
            worker_mem_mb=worker_mem_mb,
            worker_ram_mb=worker_ram_mb,
            worker_swap_mb=worker_swap_mb,
            worker_peak_mem_mb=worker_peak_mem_mb,
            active_sandboxes=sb.active_count,
            worker_cpu_limit=self.cfg.max_cpus,
            worker_mem_limit_mb=self.cfg.max_memory_mb,
            worker_swap_limit_mb=self.cfg.sandbox_swap_mb,
            lean_version=self.cfg.expected_lean_version,
            leck_version=self._leck_version,
            worker_version=__version__,
            zram_used_mb=telem.zram_used_mb,
            zram_total_mb=telem.zram_total_mb,
            zram_phys_mb=telem.zram_phys_mb,
            zram_compr_ratio=telem.zram_compr_ratio,
            slice_mem_used_mb=telem.slice_mem_used_mb,
            slice_mem_max_mb=telem.slice_mem_max_mb,
            base_snapshot_id=self._base_snapshot_id,
            active_jobs=[self._current_job] if self._current_job else [],
            cache_eviction_cursor=evict_cursor,
            oss_traffic_delta=traffic_delta,
        )
        try:
            resp = await self._client.post(
                "/api/worker/v1/heartbeat",
                json=req.model_dump(mode="json"),
                headers=self._auth_headers(),
            )
            if resp.status_code in (401, 403):
                LOG.error("Worker JWT rejected by Master (HTTP %d): stopping worker", resp.status_code)
                self._stop.set()
                return None
            resp.raise_for_status()
        except Exception:
            self._oss_traffic.restore(traffic_delta)
            raise
        parsed = WorkerHeartbeatResponse.model_validate(resp.json())
        self._drain = parsed.drain
        self._target_snapshot = parsed.target_base_snapshot
        if parsed.evict_cache_keys:
            try:
                removed = await asyncio.to_thread(self.cache.evict_keys, parsed.evict_cache_keys)
                if removed:
                    LOG.info(
                        "Evicted %d local cache file(s) from %d Master conflict/GC tombstone(s)",
                        removed,
                        len(parsed.evict_cache_keys),
                    )
            except Exception:
                LOG.warning("Failed to apply Master cache evictions", exc_info=True)
        if parsed.cache_eviction_cursor > evict_cursor:
            self._cache_eviction_cursor = parsed.cache_eviction_cursor
            self.cache.set_eviction_cursor(parsed.cache_eviction_cursor)
        if self._current_job and self._current_job.job_id in parsed.cancel_jobs:
            LOG.warning("Master cancelled active job %s", self._current_job.job_id)
            if self._current_cancel is not None:
                self._current_cancel.set()
        elif self._current_job and self._current_job.job_id in parsed.active_job_limits:
            incoming = parsed.active_job_limits[self._current_job.job_id]
            cur = self._current_job_limits
            if cur is not None:
                new_compile = max(cur.compile_timeout_s, incoming.compile_timeout_s)
                new_replay = max(cur.replay_timeout_s, incoming.replay_timeout_s)
                new_job = (
                    max(cur.effective_job_timeout_s(), incoming.effective_job_timeout_s())
                    if (cur.job_timeout_s > 0 or incoming.job_timeout_s > 0)
                    else 0
                )
                if (
                    new_compile > cur.compile_timeout_s
                    or new_replay > cur.replay_timeout_s
                    or new_job > cur.effective_job_timeout_s()
                ):
                    self._current_job_limits = cur.model_copy(
                        update={
                            "compile_timeout_s": new_compile,
                            "replay_timeout_s": new_replay,
                            "job_timeout_s": new_job,
                        }
                    )
                    msg = (
                        f"[BOOST] Live timeout boost applied by Master: "
                        f"compile={new_compile}s replay={new_replay}s job={self._current_job_limits.effective_job_timeout_s()}s"
                    )
                    LOG.info("Job %s %s", self._current_job.job_id, msg)
                    if self._current_job_log_fn is not None:
                        try:
                            self._current_job_log_fn(msg)
                        except Exception:
                            pass
        return parsed

    async def _heartbeat_loop(self) -> None:
        # Keep heartbeating even after request_graceful_stop() sets self._stop so that
        # any in-flight job (or a job leased just before SIGTERM) retains its Master
        # lease and live telemetry until run_forever() finishes the active job and
        # cancels this task in its finally block.
        while True:
            try:
                self._check_local_upgrade_drift()
                reap_interval = max(60.0, _ORPHAN_REAP_INTERVAL_S + self._orphan_reap_jitter_s)
                if (time.monotonic() - self._last_orphan_reap_ts) >= reap_interval:
                    self._last_orphan_reap_ts = time.monotonic()
                    self._orphan_reap_jitter_s = random.uniform(-60.0, 60.0)
                    self._maybe_start_orphan_reap()
                resp = await self.send_heartbeat_once()
                if resp is None:
                    # Fatal auth rejection (401/403) already set self._stop.
                    break
            except Exception as exc:
                LOG.warning("Heartbeat failed (will retry): %s", exc)
            await asyncio.sleep(self.cfg.heartbeat_interval_s)

    async def run_one_job(self, *, wait_s: int = 20) -> bool:
        """Long-poll for one job and execute it end-to-end. Returns True if a job ran."""
        if self._stop.is_set():
            return False
        req = WorkerLeaseRequest(
            base_snapshot_id=self._base_snapshot_id,
            max_cpus=self.cfg.max_cpus,
            max_memory_mb=self.cfg.max_memory_mb,
            supports_bundle_profiles=True,
            supports_precompiled=True,
        )
        try:
            resp = await self._client.post(
                f"/api/worker/v1/jobs/lease?wait={max(0, min(wait_s, 30))}",
                json=req.model_dump(mode="json"),
                headers=self._auth_headers(),
                timeout=max(35.0, wait_s + 15.0),
            )
        except Exception as exc:
            LOG.warning("Lease request failed: %s", exc)
            await self._sleep(2.0)
            return False

        if resp.status_code == 204:
            return False
        if resp.status_code in (401, 403):
            LOG.error("Worker JWT rejected during lease (HTTP %d): stopping worker", resp.status_code)
            self._stop.set()
            return False
        if resp.status_code == 429 or resp.status_code >= 500:
            snippet = (resp.text or "").strip().replace("\n", " ")[:200]
            LOG.warning("Lease request returned transient HTTP %d (will retry): %s", resp.status_code, snippet)
            await self._sleep(2.0)
            return False
        resp.raise_for_status()
        lease = WorkerLeaseResponse.model_validate(resp.json())
        await self._execute_leased_job(lease)
        return True

    async def _execute_leased_job(self, lease: WorkerLeaseResponse) -> None:
        job_id = lease.job_id
        cancel_event = asyncio.Event()
        self._current_cancel = cancel_event
        self._current_job_peak_mem_mb = 0.0
        self._current_job = ActiveJobProgress(job_id=job_id, lease_token=lease.lease_token, stage="starting")
        self._current_job_limits = lease.resource_limits

        job_tmp = Path(tempfile.mkdtemp(prefix=f"job-{job_id[:20]}-", dir=self.work_dir))
        self._current_job_dir = job_tmp
        try:
            job_tmp.chmod(0o777)
        except OSError:
            pass
        try:
            (job_tmp / _OWNER_META_FILE).write_text(
                json.dumps(
                    {
                        "worker_id": self._worker_id,
                        "hostname": socket.gethostname(),
                        "pid": os.getpid(),
                        "job_id": job_id,
                        "created_at": time.time(),
                    }
                ),
                encoding="utf-8",
            )
        except OSError:
            pass
        log_file = job_tmp / f"{job_id}.log"
        log_file.write_text("", encoding="utf-8")
        self._current_log_file = log_file
        self._current_log_offset = 0

        def log_line(msg: str) -> None:
            line = f"{msg.rstrip()}\n"
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(line)

        self._current_job_log_fn = log_line

        log_stop = asyncio.Event()
        log_flusher = asyncio.create_task(self._log_flush_loop(job_id, lease.lease_token, log_file, log_stop))
        t_all = time.monotonic()
        observed_cpu_us: int | None = None

        def observe_cpu(usage_us: int) -> None:
            nonlocal observed_cpu_us
            observed_cpu_us = (observed_cpu_us or 0) + usage_us

        local_artifact_paths: dict[tuple[str, ArtifactKind], Path] = {}
        result_submitted = False

        try:
            prof_part = f", compile_profile={lease.compile_profile}" if lease.compile_profile else ""
            lim = lease.resource_limits
            log_line(
                f"=== Goldbach CI v4 Job {job_id} (kind={lease.kind.value}, tier={lease.tier}, "
                f"module={lease.module}{prof_part}, compile_timeout={lim.compile_timeout_s}s, "
                f"replay_timeout={lim.replay_timeout_s}s, job_timeout={lim.effective_job_timeout_s()}s) ==="
            )
            with sandbox_cpu_observer.set(observe_cpu):
                if self.cfg.mock_executor:
                    result_req, local_artifact_paths = await self._run_mock_job(lease, job_tmp, log_line, cancel_event)
                elif lease.kind == JobKind.CHECK_STATEMENT:
                    result_req, local_artifact_paths = await self._run_statement_job(lease, job_tmp, log_line, cancel_event)
                elif lease.kind == JobKind.BUILD_BASE_SNAPSHOT:
                    result_req, local_artifact_paths = await self._run_base_snapshot_job(
                        lease, job_tmp, log_line, cancel_event
                    )
                else:
                    result_req, local_artifact_paths = await self._run_proof_job(lease, job_tmp, log_line, cancel_event)

            result_req.metrics.total_ms = int((time.monotonic() - t_all) * 1000)
            result_req.metrics.observed_sandbox_cpu_usec = observed_cpu_us
            log_stop.set()
            await log_flusher
            await self._flush_log_once(job_id, lease.lease_token, log_file, eof=True)

            # Submit verdict and get optional PUT grants for remote cache.
            # Retry transient 5xx / transport errors (e.g. Master restart or brief SQLite contention)
            # because `/result` is idempotent on `(job_id, lease_token)` and dropping an ACCEPTED proof is costly.
            result_backoff = (1.0, 2.0, 4.0, 8.0, 15.0, 30.0)
            res: httpx2.Response | None = None
            for attempt_idx in range(len(result_backoff) + 1):
                try:
                    res = await self._client.post(
                        f"/api/worker/v1/jobs/{job_id}/result",
                        json=result_req.model_dump(mode="json"),
                        headers=self._auth_headers(),
                    )
                    if res.status_code == 403 and (cancel_event.is_set() or result_req.error_code == "cancelled"):
                        LOG.info("Job %s already cancelled on Master; skipping result/upload follow-up", job_id)
                        return
                    if res.status_code >= 500 and attempt_idx < len(result_backoff):
                        delay = result_backoff[attempt_idx]
                        LOG.warning(
                            "Master returned HTTP %d on /result for job %s (attempt %d/%d); retrying in %.1fs",
                            res.status_code,
                            job_id,
                            attempt_idx + 1,
                            len(result_backoff) + 1,
                            delay,
                        )
                        await asyncio.sleep(delay)
                        continue
                    res.raise_for_status()
                    break
                except httpx2.HTTPError as exc:
                    if isinstance(exc, httpx2.HTTPStatusError) and exc.response.status_code < 500:
                        raise
                    if attempt_idx >= len(result_backoff):
                        raise
                    delay = result_backoff[attempt_idx]
                    LOG.warning(
                        "Transient error submitting /result for job %s (attempt %d/%d): %s; retrying in %.1fs",
                        job_id,
                        attempt_idx + 1,
                        len(result_backoff) + 1,
                        exc,
                        delay,
                    )
                    await asyncio.sleep(delay)
            assert res is not None
            result_resp = JobResultResponse.model_validate(res.json())
            result_submitted = True
            # Clear active job state as soon as Master accepts the verdict so heartbeats stop
            # reporting this job as active during long post-verdict OSS uploads (keep
            # `_current_job_dir` set until `finally:` so orphan reaper never removes `job_tmp`).
            self._current_job = None

            granted_pairs = {(g.cache_key, g.kind) for g in result_resp.upload_grants}
            for art in result_req.new_artifacts:
                if (art.cache_key, art.kind) not in granted_pairs:
                    # Already available on OSS (or remote cache disabled): safe to release local upload pin.
                    self.cache.unpin_pending_upload(art.cache_key, art.kind)

            if result_resp.upload_grants:
                artifact_modules = {(a.cache_key, a.kind): a.module for a in result_req.new_artifacts}
                artifact_digests = {
                    (a.cache_key, a.kind): (a.sha256, a.size_bytes)
                    for a in result_req.new_artifacts
                    if a.sha256
                }
                artifact_compressions = {
                    (a.cache_key, a.kind): a.compression
                    for a in result_req.new_artifacts
                    if a.compression
                }
                try:
                    await self._upload_cache_grants(
                        job_id,
                        lease.lease_token,
                        result_resp.upload_grants,
                        local_artifact_paths,
                        artifact_modules,
                        artifact_digests,
                        artifact_compressions,
                    )
                except Exception:
                    LOG.warning(
                        "Post-verdict cache upload failed for job %s (verdict already recorded; local upload pins kept)",
                        job_id,
                        exc_info=True,
                    )
            if (
                self.cfg.leck_kernel_shadow_enabled
                and self.cfg.leck_kernel_shadow_dir
                and result_resp.recorded
                and not self.cfg.mock_executor
                and lease.kind in (JobKind.VERIFY_PROOF, JobKind.REFUTE)
                and result_req.verdict == Verdict.ACCEPTED
                and not cancel_event.is_set()
                and not self._stop.is_set()
            ):
                try:
                    await observe_kernel_shadow(
                        cfg=self.cfg,
                        work_dir=job_tmp,
                        base_dir=self.base_dir,
                        limits=lease.resource_limits,
                        module=lease.module,
                        job_id=job_id,
                        stop_event=self._stop,
                        formal_replay_ms=result_req.metrics.leck_replay_ms,
                    )
                except Exception:
                    LOG.warning("Leck kernel shadow failed for job %s", job_id, exc_info=True)
        except Exception as exc:
            LOG.exception("Unhandled error in job %s", job_id)
            log_line(f"[FATAL] {exc}")
            log_stop.set()
            await asyncio.gather(log_flusher, return_exceptions=True)
            await self._flush_log_once(job_id, lease.lease_token, log_file, eof=True)
            try:
                err_req = JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="worker_exception",
                    diagnostic=str(exc)[:4000],
                    metrics=JobMetrics(
                        total_ms=int((time.monotonic() - t_all) * 1000),
                        observed_sandbox_cpu_usec=observed_cpu_us,
                    ),
                )
                await self._client.post(
                    f"/api/worker/v1/jobs/{job_id}/result",
                    json=err_req.model_dump(mode="json"),
                    headers=self._auth_headers(),
                )
            except Exception:
                pass
        finally:
            self.cache.unpin_active_job_leck(job_id)
            if not result_submitted and local_artifact_paths:
                for ckey, kind in local_artifact_paths:
                    self.cache.unpin_pending_upload(ckey, kind)
            log_stop.set()
            if not log_flusher.done():
                log_flusher.cancel()
                await asyncio.gather(log_flusher, return_exceptions=True)
            self._current_job = None
            self._current_job_dir = None
            self._current_job_limits = None
            self._current_job_log_fn = None
            self._current_cancel = None
            self._current_log_file = None
            await asyncio.to_thread(shutil.rmtree, job_tmp, True)
            try:
                await asyncio.to_thread(self.cache.prune_lru)
            except Exception:
                LOG.warning("Local cache LRU prune failed after job %s", job_id, exc_info=True)

    # ── concrete job executors ────────────────────────────────────────

    async def _run_proof_job(
        self,
        lease: WorkerLeaseResponse,
        job_tmp: Path,
        log_line: Any,
        cancel_event: asyncio.Event,
    ) -> tuple[JobResultRequest, dict[tuple[str, ArtifactKind], Path]]:
        metrics = JobMetrics(file_count=len(lease.submission_dag))
        artifact_paths: dict[tuple[str, ArtifactKind], Path] = {}
        limits = lease.resource_limits
        t_job_start = time.monotonic()

        def current_limits() -> ResourceLimits:
            return self._current_job_limits or limits

        def current_job_deadline() -> float:
            return t_job_start + current_limits().effective_job_timeout_s()

        def stage_budget(stage_limit_s: int) -> float:
            return max(0.0, min(float(stage_limit_s), current_job_deadline() - time.monotonic()))

        # 1. Download & unpack .tar.gz bundle + fetch remote cache/sources within cache_fetch_timeout_s
        fetch_budget = stage_budget(limits.cache_fetch_timeout_s)
        t_fetch = time.monotonic()
        await self._report_phase(lease, JobPhase.FETCHING_BUNDLE)
        assert lease.bundle_get_url is not None
        try:
            raw_archive = await _await_with_cancel(
                self._download_bytes(lease.bundle_get_url, category="bundle"),
                cancel_event=cancel_event,
                timeout=max(1.0, fetch_budget),
            )
        except _JobCancelledError:
            metrics.cache_fetch_ms = int((time.monotonic() - t_fetch) * 1000)
            metrics.failure_phase = JobPhase.FETCHING_BUNDLE.value
            log_line("[CANCEL] Job cancelled by master during bundle download")
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="cancelled",
                    diagnostic="cancelled by master",
                    metrics=metrics,
                ),
                artifact_paths,
            )
        except TimeoutError:
            metrics.cache_fetch_ms = int((time.monotonic() - t_fetch) * 1000)
            metrics.failure_phase = JobPhase.FETCHING_BUNDLE.value
            log_line(f"[FAIL] TIME bundle download exceeded cache_fetch_timeout_s={limits.cache_fetch_timeout_s}s")
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="cache_fetch_timeout",
                    diagnostic=f"bundle download timed out (budget={limits.cache_fetch_timeout_s}s)",
                    metrics=metrics,
                ),
                artifact_paths,
            )

        if lease.bundle_sha256 and sha256_bytes(raw_archive) != lease.bundle_sha256:
            metrics.failure_phase = JobPhase.FETCHING_BUNDLE.value
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="bundle_corrupted",
                    diagnostic="downloaded bundle SHA-256 mismatch",
                    metrics=metrics,
                ),
                artifact_paths,
            )
        src_root = job_tmp / "src"
        out_root = job_tmp / "out"
        src_root.mkdir()
        out_root.mkdir()
        files, viols = await asyncio.to_thread(
            extract_and_validate_tar_gz,
            raw_archive,
            bundle_profile=lease.bundle_profile,
            precompiled=lease.precompiled,
            artifact_root=out_root,
            source_root=job_tmp / "submitted-sources",
        )
        if viols or not files:
            metrics.failure_phase = JobPhase.FETCHING_BUNDLE.value
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.REJECTED,
                    error_code="bundle_unpack_error",
                    diagnostic=viols[0].message if viols else "empty bundle",
                    metrics=metrics,
                ),
                artifact_paths,
            )

        try:
            src_root.chmod(0o777)
            out_root.chmod(0o777)
            (self.cache.root / "leck").mkdir(parents=True, exist_ok=True)
            (self.cache.root / "leck").chmod(0o777)
        except OSError:
            pass
        files_sha256: dict[str, str] = {}
        source_sizes: dict[str, int] = {}
        source_imports: dict[str, list[str]] = {}
        for rel, content in files.items():
            files_sha256[rel] = sha256_file(content) if isinstance(content, Path) else sha256_bytes(content)
            source_sizes[rel] = content.stat().st_size if isinstance(content, Path) else len(content)
            sub_rel = rel.removeprefix("lean/")
            dst = src_root / sub_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, Path):
                content.replace(dst)
            else:
                dst.write_bytes(content)
            files[rel] = dst
            source_imports[rel] = parse_imports_path(dst)

        if lease.precompiled:
            missing_artifacts = sorted(
                mod
                for mod in lease.submission_dag
                if not (out_root / Path(relpath_from_module(mod).removeprefix("lean/"))).with_suffix(".olean").is_file()
            )
            incomplete_segments = sorted(
                mod
                for mod in lease.submission_dag
                if (
                    (out_root / Path(relpath_from_module(mod).removeprefix("lean/"))).with_suffix(".olean.server").is_file()
                    != (out_root / Path(relpath_from_module(mod).removeprefix("lean/"))).with_suffix(".olean.private").is_file()
                )
            )
            missing_artifacts = sorted(set(missing_artifacts + incomplete_segments))
            if missing_artifacts:
                metrics.failure_phase = JobPhase.FETCHING_BUNDLE.value
                diagnostic = "precompiled submission artifact missing for modules: " + ", ".join(missing_artifacts)
                log_line(f"[FAIL] PRECOMPILED {diagnostic}")
                return (
                    JobResultRequest(
                        lease_token=lease.lease_token,
                        verdict=Verdict.ERROR,
                        error_code="precompiled_artifact_missing",
                        diagnostic=diagnostic,
                        metrics=metrics,
                    ),
                    artifact_paths,
                )

        # 2-3. Shared official community dependency preparation (cache fetch + cold DAG compile + backfill)
        base_olean_dirs = discover_base_olean_dirs(self.base_dir)
        new_artifacts: list[ArtifactDescriptor] = []
        precomputed_olean_digests: dict[str, OleanPartDigest] = {}
        ext_cache_keys: dict[str, str] = {}
        dep_err = await self._prepare_official_deps(
            lease=lease,
            src_root=src_root,
            out_root=out_root,
            base_olean_dirs=base_olean_dirs,
            metrics=metrics,
            artifact_paths=artifact_paths,
            new_artifacts=new_artifacts,
            log_line=log_line,
            cancel_event=cancel_event,
            stage_budget=stage_budget,
            fetch_started_at=t_fetch,
            is_statement=False,
            precomputed_olean_digests=precomputed_olean_digests,
            ext_cache_keys_out=ext_cache_keys,
            limits_fn=current_limits,
            job_deadline_fn=current_job_deadline,
        )
        if dep_err is not None:
            return dep_err, artifact_paths
        if ext_cache_keys:
            await asyncio.to_thread(self.cache.pin_active_job_leck, lease.job_id, list(ext_cache_keys.values()))
        if cancel_event.is_set():
            metrics.failure_phase = JobPhase.COMPILING.value
            log_line("[CANCEL] Job cancelled by master before compiling")
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="cancelled",
                    diagnostic="cancelled by master",
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                ),
                artifact_paths,
            )
        snap_id = self._base_snapshot_id or ""

        module_bytes: dict[str, int] = {
            mod: source_sizes.get(relpath_from_module(mod), 0) for mod in lease.submission_dag
        }
        total_sub_modules = len(lease.submission_dag)
        total_sub_bytes = sum(module_bytes.values())

        # 4. Audit uploaded artifacts or compile submission DAG modules.
        await self._report_phase(lease, JobPhase.COMPILING, f"0/{total_sub_modules} modules")
        t_compile_start = time.monotonic()

        def compile_deadline() -> float:
            return min(t_compile_start + float(current_limits().compile_timeout_s), current_job_deadline())

        compile_budget = max(0.0, compile_deadline() - time.monotonic())
        if compile_budget <= 0:
            metrics.compile_modules_total = total_sub_modules
            metrics.compile_modules_done = 0
            metrics.compile_bytes_total = total_sub_bytes
            metrics.compile_bytes_done = 0
            metrics.compile_completion_ratio = compute_effective_completion_ratio(
                0, total_sub_modules, 0, total_sub_bytes
            )
            metrics.failure_phase = JobPhase.COMPILING.value
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="job_timeout",
                    diagnostic=f"overall job_timeout_s={current_limits().effective_job_timeout_s()}s exhausted before compiling",
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                ),
                artifact_paths,
            )
        if lease.precompiled:
            imports_by_module = {
                mod: source_imports[relpath_from_module(mod)]
                for mod in lease.submission_dag
            }
            audit_out = await self.leck.audit_precompiled(
                modules=list(lease.submission_dag),
                imports_by_module=imports_by_module,
                out_root=out_root,
                work_dir=job_tmp,
                base_dir=self.base_dir,
                limits=current_limits(),
                log_fn=log_line,
                cancel_event=cancel_event,
                timeout_s=compile_budget,
                deadline_fn=compile_deadline,
            )
            metrics.compile_ms = audit_out.replay_ms
            metrics.peak_mem_mb = max(metrics.peak_mem_mb, audit_out.peak_mem_mb)
            metrics.peak_ram_mb = max(metrics.peak_ram_mb or 0.0, audit_out.peak_ram_mb)
            metrics.peak_swap_mb = max(metrics.peak_swap_mb or 0.0, audit_out.peak_swap_mb)
            if audit_out.verdict != Verdict.ACCEPTED:
                metrics.failure_phase = JobPhase.COMPILING.value
                return (
                    JobResultRequest(
                        lease_token=lease.lease_token,
                        verdict=audit_out.verdict,
                        error_code=audit_out.error_code,
                        diagnostic=audit_out.diagnostic,
                        manifest=audit_out.manifest,
                        metrics=metrics,
                        new_artifacts=new_artifacts,
                    ),
                    artifact_paths,
                )

            compiled: dict[str, CompiledModule] = {}
            for mod in lease.submission_dag:
                olean_path = (out_root / Path(relpath_from_module(mod).removeprefix("lean/"))).with_suffix(".olean")
                part_digests = await asyncio.to_thread(hash_olean_parts, olean_path, lock_readonly_posix=True)
                if not part_digests:
                    metrics.failure_phase = JobPhase.COMPILING.value
                    return (
                        JobResultRequest(
                            lease_token=lease.lease_token,
                            verdict=Verdict.ERROR,
                            error_code="precompiled_artifact_missing",
                            diagnostic=f"precompiled submission artifact missing for module {mod}",
                            metrics=metrics,
                        ),
                        artifact_paths,
                    )
                olean_bytes = sum(digest.size for digest in part_digests.values())
                primary_digest = part_digests.get(str(olean_path))
                compiled[mod] = CompiledModule(
                    module=mod,
                    olean_path=olean_path,
                    wall_s=0.0,
                    peak_mem_mb=audit_out.peak_mem_mb,
                    olean_bytes=olean_bytes,
                    peak_ram_mb=audit_out.peak_ram_mb,
                    peak_swap_mb=audit_out.peak_swap_mb,
                    olean_sha256=primary_digest.sha256 if primary_digest else None,
                    olean_md5_b64=primary_digest.md5_b64 if primary_digest else None,
                    olean_part_digests=part_digests,
                )
            sub_res = DagCompileResult(
                ok=True,
                compiled=compiled,
                total_ms=audit_out.replay_ms,
                peak_mem_mb=audit_out.peak_mem_mb,
                peak_ram_mb=audit_out.peak_ram_mb,
                peak_swap_mb=audit_out.peak_swap_mb,
            )
            log_line(f"[PHASE] PRECOMPILED {len(compiled)} modules reused; artifact audit completed")
        else:
            sub_res = await self.compiler.compile_dag(
                dag=lease.submission_dag,
                src_root=src_root,
                out_root=out_root,
                base_olean_dirs=base_olean_dirs,
                limits=current_limits(),
                log_fn=log_line,
                progress_fn=lambda done, tot, mod: self._set_stage(
                    JobPhase.COMPILING.value, f"{done}/{tot} ({mod.rsplit('.', 1)[-1]})"
                ),
                cancel_event=cancel_event,
                timeout_s=compile_budget,
                deadline_fn=compile_deadline,
                compile_profile=lease.compile_profile,
            )
        done_sub_modules = len(sub_res.compiled)
        done_sub_bytes = sum(module_bytes.get(m, 0) for m in sub_res.compiled)
        metrics.compile_ms = sub_res.total_ms
        metrics.peak_mem_mb = max(metrics.peak_mem_mb, sub_res.peak_mem_mb)
        metrics.peak_ram_mb = max(metrics.peak_ram_mb or 0.0, sub_res.peak_ram_mb)
        metrics.peak_swap_mb = max(metrics.peak_swap_mb or 0.0, sub_res.peak_swap_mb)
        metrics.olean_total_mb = round(sum(c.olean_bytes for c in sub_res.compiled.values()) / (1024 * 1024), 2)
        metrics.compile_modules_total = total_sub_modules
        metrics.compile_modules_done = done_sub_modules
        metrics.compile_bytes_total = total_sub_bytes
        metrics.compile_bytes_done = done_sub_bytes
        metrics.compile_completion_ratio = compute_effective_completion_ratio(
            done_sub_modules, total_sub_modules, done_sub_bytes, total_sub_bytes
        )
        metrics.compile_backoff_steps = sub_res.backoff_steps
        metrics.compile_final_profile = f"{sub_res.final_profile[0]}j{sub_res.final_profile[1]}t"
        if not sub_res.ok:
            metrics.failure_phase = JobPhase.COMPILING.value
            verdict = (
                Verdict.ERROR
                if sub_res.error_code in ("cancelled", "sandbox_launch_failed")
                else Verdict.REJECTED
            )
            diag = sub_res.diagnostic
            if sub_res.error_code == "compile_timeout" and metrics.compile_completion_ratio is not None:
                diag = (
                    f"{diag} [progress: {done_sub_modules}/{total_sub_modules} modules, "
                    f"{done_sub_bytes}/{total_sub_bytes} B, effective={metrics.compile_completion_ratio * 100:.1f}%]"
                )
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=verdict,
                    error_code=sub_res.error_code,
                    diagnostic=diag,
                    metrics=metrics,
                    new_artifacts=new_artifacts,  # Only rebuilt official deps; rejected submission discarded
                ),
                artifact_paths,
            )

        # Milestone report: Lean compilation succeeded -> notify Master immediately before Leck replay!
        log_line(
            (f"[PHASE] REUSED AND AUDITED {len(sub_res.compiled)}/{len(lease.submission_dag)} precompiled modules "
             f"in {sub_res.total_ms / 1000:.2f}s; entering Leck kernel replay")
            if lease.precompiled
            else (f"[PHASE] COMPILED {len(sub_res.compiled)}/{len(lease.submission_dag)} modules "
                  f"in {sub_res.total_ms / 1000:.2f}s (peak={metrics.peak_mem_mb / 1024:.2f}GiB); entering Leck kernel replay")
        )
        await self._report_phase(
            lease,
            JobPhase.COMPILED,
            (
                f"reused and audited {len(sub_res.compiled)}/{len(lease.submission_dag)} precompiled modules"
                if lease.precompiled
                else f"compiled {len(sub_res.compiled)}/{len(lease.submission_dag)} modules in {sub_res.total_ms / 1000:.2f}s"
            ),
            metrics=metrics,
        )

        # 5. Final kernel judgment via `leck match` CLI (independent replay_timeout_s, live-extensible!)
        if cancel_event.is_set():
            metrics.failure_phase = JobPhase.REPLAYING.value
            log_line("[CANCEL] Job cancelled by master before Leck replay")
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="cancelled",
                    diagnostic="cancelled by master",
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                ),
                artifact_paths,
            )
        await self._report_phase(lease, JobPhase.REPLAYING, "leck kernel replay")
        t_replay_start = time.monotonic()

        def replay_deadline() -> float:
            return min(t_replay_start + float(current_limits().replay_timeout_s), current_job_deadline())

        replay_budget = max(0.0, replay_deadline() - time.monotonic())
        if replay_budget <= 0:
            metrics.failure_phase = JobPhase.REPLAYING.value
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="job_timeout",
                    diagnostic=f"overall job_timeout_s={current_limits().effective_job_timeout_s()}s exhausted before replaying",
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                ),
                artifact_paths,
            )
        entry_rel = (lease.entry_file or relpath_from_module(lease.module)).removeprefix("lean/")
        all_compiled_modules = list(dict.fromkeys([*lease.external_dag.keys(), *lease.submission_dag.keys()]))
        for cm in sub_res.compiled.values():
            precomputed_olean_digests.update(cm.olean_part_digests)
        direct_grh = any(is_grh_import(imp) for imp in lease.statement_imports) or any(
            is_grh_import(imp)
            for imports in source_imports.values()
            for imp in imports
        )
        # Propagate exact transitive GRH usage for telemetry/policy; LeckRunner always
        # uses the unified full base snapshot across all tiers so `grh` and `standard`
        # workers share one single Leck Merkle keyspace with zero cross-tier cache misses.
        uses_grh = (
            (bool(lease.uses_grh) or direct_grh)
            if lease.uses_grh is not None
            else (lease.tier == "grh" or direct_grh)
        )
        if ext_cache_keys:
            def _touch_ext_leck() -> None:
                for ckey in ext_cache_keys.values():
                    self.cache.check_leck_bundle_installed(ckey)

            await asyncio.to_thread(_touch_ext_leck)
        replay_wall_t0 = time.time()
        leck_out = await self.leck.verify_submission(
            kind=lease.kind.value,
            module=lease.module,
            entry_file=src_root / entry_rel,
            statement_text=lease.frozen_statement,
            statement_imports=lease.statement_imports,
            goal_env_dir=self.goal_env_dir if self.goal_env_dir.is_dir() else None,
            work_dir=job_tmp,
            out_root=out_root,
            base_dir=self.base_dir,
            leck_store_dir=self.cache.root / "leck",
            files_sha256=files_sha256,
            limits=current_limits(),
            log_fn=log_line,
            compiled_modules=all_compiled_modules,
            uses_grh=uses_grh,
            cancel_event=cancel_event,
            timeout_s=replay_budget,
            deadline_fn=replay_deadline,
            compile_peak_mem_mb=sub_res.peak_mem_mb,
            compile_backoff_steps=sub_res.backoff_steps,
            submission_module_count=total_sub_modules,
            submission_modules=set(lease.submission_dag.keys()),
            stage_fn=lambda detail: self._set_stage(JobPhase.REPLAYING.value, detail),
            precomputed_olean_digests=precomputed_olean_digests,
            cache_key_by_module=ext_cache_keys,
            on_olean_hashed=self.cache.put_olean_sha256,
            precompiled=lease.precompiled,
        )
        metrics.leck_replay_ms = leck_out.replay_ms
        metrics.peak_mem_mb = max(metrics.peak_mem_mb, leck_out.peak_mem_mb)
        metrics.peak_ram_mb = max(metrics.peak_ram_mb or 0.0, leck_out.peak_ram_mb)
        metrics.peak_swap_mb = max(metrics.peak_swap_mb or 0.0, leck_out.peak_swap_mb)
        metrics.replay_modules_total = total_sub_modules
        metrics.replay_bytes_total = total_sub_bytes
        metrics.replay_backoff_steps = leck_out.backoff_steps
        metrics.replay_final_profile = f"{leck_out.final_profile[0]}j{leck_out.final_profile[1]}t"
        if leck_out.replayed_modules is not None:
            replay_done_mods = len(leck_out.replayed_modules)
            replay_done_bytes = sum(module_bytes.get(m, 0) for m in leck_out.replayed_modules)
            metrics.replay_modules_done = replay_done_mods
            metrics.replay_bytes_done = replay_done_bytes
            metrics.replay_completion_ratio = compute_effective_completion_ratio(
                replay_done_mods, total_sub_modules, replay_done_bytes, total_sub_bytes
            )
        if leck_out.verdict != Verdict.ACCEPTED:
            metrics.failure_phase = JobPhase.REPLAYING.value

        # 6. On ACCEPTED: publish ALL segmented submission .oleans + paired .leck.tar.gz into host shared cache & OSS
        # Run all disk copying, hashing, and streaming gzip packaging in a worker thread so the asyncio
        # event loop (heartbeats & lease renewals) stays 100% responsive even on multi-GiB proof bundles.
        if leck_out.verdict == Verdict.ACCEPTED and not cancel_event.is_set():
            sub_src_hashes = {
                mod: files_sha256[relpath_from_module(mod)]
                for mod in lease.submission_dag
                if relpath_from_module(mod) in files_sha256
            }
            all_known_mods = set(lease.external_dag.keys()) | set(lease.submission_dag.keys())
            full_sub_dag: dict[str, list[str]] = {}
            for mod, local_deps in lease.submission_dag.items():
                rel = relpath_from_module(mod)
                if rel in source_imports:
                    full_sub_dag[mod] = [imp for imp in source_imports[rel] if imp in all_known_mods]
                else:
                    full_sub_dag[mod] = list(local_deps)
            all_dag = {**lease.external_dag, **full_sub_dag}
            all_hashes = {**lease.external_sources_sha256, **sub_src_hashes}
            all_keys = self._compute_dag_cache_keys(all_dag, all_hashes, snap_id, self.cfg.expected_lean_version)
            leck_store = self.cache.root / "leck"

            leck_targets: list[tuple[str, str]] = []
            for mod, ckey in all_keys.items():
                if (
                    mod in lease.external_dag
                    and self.cache.check_leck_bundle_installed(ckey)[0]
                    and not self.cache.pending_upload_path(ckey, ArtifactKind.LECK_RECORD).exists()
                ):
                    # Already installed & confirmed in remote cache; avoid re-tarring/gzipping
                    # tens of GiB of existing external Cut dependencies on every accepted job.
                    continue
                leck_targets.append((mod, ckey))

            await self._report_phase(
                lease,
                JobPhase.REPLAYING,
                f"packing cache ({len(leck_targets)}/{len(all_keys)} modules)...",
            )

            def _publish_accepted_artifacts() -> list[tuple[tuple[str, ArtifactKind], Path, ArtifactDescriptor]]:
                published: list[tuple[tuple[str, ArtifactKind], Path, ArtifactDescriptor]] = []
                olean_upload_dir = job_tmp / "_olean_upload"

                def _stage_one_olean(
                    item: tuple[str, Any],
                ) -> tuple[tuple[str, ArtifactKind], Path, ArtifactDescriptor]:
                    mod, cm = item
                    ckey = all_keys[mod]
                    pre_d = cm.olean_part_digests.get(str(cm.olean_path))
                    primary_olean_bytes = cm.olean_path.stat().st_size
                    can_reuse = (
                        pre_d is not None
                        and cm.olean_sha256 is not None
                        and cm.olean_md5_b64 is not None
                        and pre_d.matches_path(cm.olean_path)
                    )
                    self.cache.pin_pending_upload(ckey, ArtifactKind.OLEAN)
                    cached_p = self.cache.put_from_file(ArtifactKind.OLEAN, ckey, cm.olean_path)
                    primary_olean_bytes = cached_p.stat().st_size
                    if can_reuse and pre_d.matches_path(cached_p):
                        sha_hex, md5_b64 = cm.olean_sha256, cm.olean_md5_b64
                        assert sha_hex is not None and md5_b64 is not None
                    else:
                        sha_hex, md5_b64 = sha256_and_md5_b64_file(cached_p)
                    self.cache.put_olean_sha256(
                        ckey, sha_hex, primary_olean_bytes, md5_b64=md5_b64, digest=pre_d
                    )
                    up_path, up_size, up_sha, up_md5, up_comp = self._stage_olean_for_upload(
                        cached_p, ckey, primary_olean_bytes, sha_hex, md5_b64, olean_upload_dir
                    )
                    return (
                        (ckey, ArtifactKind.OLEAN),
                        up_path,
                        ArtifactDescriptor(
                            cache_key=ckey,
                            module=mod,
                            kind=ArtifactKind.OLEAN,
                            size_bytes=up_size,
                            sha256=up_sha,
                            md5_b64=up_md5,
                            is_dep_rebuild=False,
                            compression=up_comp,
                        ),
                    )

                compiled_items = list(sub_res.compiled.items())
                if self.cfg.olean_zstd_level > 0 and len(compiled_items) > 1:
                    with ThreadPoolExecutor(max_workers=min(4, len(compiled_items))) as pool:
                        published.extend(pool.map(_stage_one_olean, compiled_items))
                else:
                    for item in compiled_items:
                        published.append(_stage_one_olean(item))

                leck_upload_dir = job_tmp / "_leck_upload"
                leck_upload_dir.mkdir(parents=True, exist_ok=True)
                exact_leck_keys = leck_out.module_leck_keys or {}
                fallback_leck_mods = {mod for mod, _ in leck_targets if mod not in exact_leck_keys}
                leck_record_index = (
                    index_leck_records(
                        leck_store,
                        fallback_leck_mods,
                        min_mtime=replay_wall_t0 - 5.0,
                    )
                    if fallback_leck_mods
                    else {}
                )

                def _pack_one_leck(
                    item: tuple[str, str],
                ) -> tuple[tuple[str, ArtifactKind], Path, ArtifactDescriptor] | None:
                    mod, ckey = item
                    # Stage portable .leck.tar.{gz,zst} inside job_tmp for OSS upload instead of permanently
                    # duplicating the already-unpacked cache/leck/{objects,records} into cache/olean/.
                    # `shutil.rmtree(job_tmp)` in `finally:` reclaims the tarball automatically after upload.
                    zstd_lvl = self.cfg.leck_zstd_level
                    if zstd_lvl > 0:
                        leck_dst = leck_upload_dir / f"{ckey}.leck.tar.zst"
                        leck_comp = f"zstd:{zstd_lvl}"
                    else:
                        leck_dst = leck_upload_dir / f"{ckey}.leck.tar.gz"
                        leck_comp = "gzip:1"
                    manifest: list[str] = []
                    size = export_module_leck_bundle_to_file(
                        leck_store,
                        mod,
                        leck_dst,
                        compresslevel=1,
                        zstd_level=zstd_lvl,
                        out_manifest=manifest,
                        record_index=leck_record_index,
                        record_key=exact_leck_keys.get(mod),
                    )
                    if size is None:
                        return None
                    if manifest:
                        self.cache.mark_leck_bundle_installed(ckey, manifest, bundle_bytes=size)
                    self.cache.pin_pending_upload(ckey, ArtifactKind.LECK_RECORD, leck_files=manifest)
                    sha_hex, md5_b64 = sha256_and_md5_b64_file(leck_dst)
                    return (
                        (ckey, ArtifactKind.LECK_RECORD),
                        leck_dst,
                        ArtifactDescriptor(
                            cache_key=ckey,
                            module=mod,
                            kind=ArtifactKind.LECK_RECORD,
                            size_bytes=size,
                            sha256=sha_hex,
                            md5_b64=md5_b64,
                            is_dep_rebuild=(mod in lease.external_dag),
                            compression=leck_comp,
                        ),
                    )

                if leck_targets:
                    pack_workers = min(4, len(leck_targets))
                    if pack_workers > 1:
                        with ThreadPoolExecutor(max_workers=pack_workers) as pool:
                            for entry in pool.map(_pack_one_leck, leck_targets):
                                if entry is not None:
                                    published.append(entry)
                    else:
                        entry = _pack_one_leck(leck_targets[0])
                        if entry is not None:
                            published.append(entry)
                return published

            for key_pair, art_path, desc in await asyncio.to_thread(_publish_accepted_artifacts):
                artifact_paths[key_pair] = art_path
                new_artifacts.append(desc)

        return (
            JobResultRequest(
                lease_token=lease.lease_token,
                verdict=leck_out.verdict,
                error_code=leck_out.error_code,
                diagnostic=leck_out.diagnostic,
                manifest=leck_out.manifest,
                metrics=metrics,
                new_artifacts=new_artifacts,
            ),
            artifact_paths,
        )


    async def _run_statement_job(
        self,
        lease: WorkerLeaseResponse,
        job_tmp: Path,
        log_line: Any,
        cancel_event: asyncio.Event,
    ) -> tuple[JobResultRequest, dict[tuple[str, ArtifactKind], Path]]:
        metrics = JobMetrics()
        artifact_paths: dict[tuple[str, ArtifactKind], Path] = {}
        new_artifacts: list[ArtifactDescriptor] = []
        limits = lease.resource_limits
        t_job_start = time.monotonic()

        def current_limits() -> ResourceLimits:
            return self._current_job_limits or limits

        def current_job_deadline() -> float:
            return t_job_start + current_limits().effective_job_timeout_s()

        def stage_budget(stage_limit_s: int) -> float:
            return max(0.0, min(float(stage_limit_s), current_job_deadline() - time.monotonic()))

        src_root = job_tmp / "src"
        out_root = job_tmp / "out"
        src_root.mkdir()
        out_root.mkdir()
        try:
            src_root.chmod(0o777)
            out_root.chmod(0o777)
            (self.cache.root / "leck").mkdir(parents=True, exist_ok=True)
            (self.cache.root / "leck").chmod(0o777)
        except OSError:
            pass

        base_olean_dirs = discover_base_olean_dirs(self.base_dir)
        dep_err = await self._prepare_official_deps(
            lease=lease,
            src_root=src_root,
            out_root=out_root,
            base_olean_dirs=base_olean_dirs,
            metrics=metrics,
            artifact_paths=artifact_paths,
            new_artifacts=new_artifacts,
            log_line=log_line,
            cancel_event=cancel_event,
            stage_budget=stage_budget,
            is_statement=True,
            limits_fn=current_limits,
            job_deadline_fn=current_job_deadline,
        )
        if dep_err is not None:
            return dep_err, artifact_paths
        if cancel_event.is_set():
            metrics.failure_phase = JobPhase.CHECKING_STATEMENT.value
            log_line("[CANCEL] Job cancelled by master before checking statement")
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="cancelled",
                    diagnostic="cancelled by master",
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                ),
                artifact_paths,
            )

        stmt_budget = stage_budget(limits.statement_timeout_s)
        if stmt_budget <= 0:
            metrics.failure_phase = JobPhase.CHECKING_STATEMENT.value
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="job_timeout",
                    diagnostic=f"overall job_timeout_s={limits.effective_job_timeout_s()}s exhausted before checking_statement",
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                ),
                artifact_paths,
            )

        effective_imports = list(lease.statement_imports)
        if not effective_imports and any((d / "Mathlib.olean").is_file() for d in base_olean_dirs):
            effective_imports = ["Mathlib"]
        has_warm_snap = (
            effective_imports == ["Mathlib"]
            and not lease.external_dag
            and self.goal_env_dir.is_dir()
            and any(
                (p / "snapshot.bin").is_file() and (p / "manifest.json").is_file()
                for p in self.goal_env_dir.iterdir()
                if p.is_dir()
            )
        )
        init_stmt_detail = (
            "Leck 正在核验题面 · Mathlib 快照恢复" if has_warm_snap else "Leck 正在核验题面 · 完整导入"
        )
        await self._report_phase(lease, JobPhase.CHECKING_STATEMENT, init_stmt_detail)

        direct_grh = any(is_grh_import(imp) for imp in effective_imports)
        uses_grh = (
            (bool(lease.uses_grh) or direct_grh)
            if lease.uses_grh is not None
            else (lease.tier == "grh" or direct_grh)
        )
        out = await self.leck.check_statement(
            statement_text=lease.frozen_statement,
            statement_imports=lease.statement_imports,
            work_dir=job_tmp,
            base_dir=self.base_dir,
            limits=limits,
            log_fn=log_line,
            out_root=out_root if lease.external_dag else None,
            leck_store_dir=self.cache.root / "leck",
            goal_env_dir=self.goal_env_dir,
            uses_grh=uses_grh,
            cancel_event=cancel_event,
            timeout_s=stmt_budget,
            stage_fn=lambda detail: self._set_stage(JobPhase.CHECKING_STATEMENT.value, detail),
        )
        metrics.leck_replay_ms = out.replay_ms
        metrics.peak_mem_mb = max(metrics.peak_mem_mb, out.peak_mem_mb)
        metrics.peak_ram_mb = max(metrics.peak_ram_mb or 0.0, out.peak_ram_mb)
        metrics.peak_swap_mb = max(metrics.peak_swap_mb or 0.0, out.peak_swap_mb)
        if out.verdict != Verdict.ACCEPTED:
            metrics.failure_phase = JobPhase.CHECKING_STATEMENT.value
        return (
            JobResultRequest(
                lease_token=lease.lease_token,
                verdict=out.verdict,
                error_code=out.error_code,
                diagnostic=out.diagnostic,
                metrics=metrics,
                new_artifacts=new_artifacts,
            ),
            artifact_paths,
        )

    async def _run_base_snapshot_job(
        self,
        lease: WorkerLeaseResponse,
        job_tmp: Path,
        log_line: Any,
        cancel_event: asyncio.Event,
    ) -> tuple[JobResultRequest, dict[tuple[str, ArtifactKind], Path]]:
        await self._report_phase(lease, JobPhase.BUILDING_BASE)
        log_line(f"[BASE] build_base_snapshot requested for main_sha={lease.target_main_sha}")
        return (
            JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ERROR,
                error_code="base_builder_not_configured",
                diagnostic="Configure local Lake project path to run `leck imports publish` for base snapshots",
            ),
            {},
        )


    def _set_stage(self, stage: str, progress: str = "") -> None:
        if self._current_job is not None:
            self._current_job.stage = stage
            self._current_job.progress = progress

    async def _report_phase(
        self,
        lease: WorkerLeaseResponse,
        phase: JobPhase,
        detail: str = "",
        *,
        metrics: JobMetrics | None = None,
    ) -> None:
        """Update local heartbeat state and immediately push phase transition to Master."""
        self._set_stage(phase.value, detail)
        req = JobPhaseUpdateRequest(
            lease_token=lease.lease_token,
            phase=phase,
            detail=detail,
            cache_fetch_ms=metrics.cache_fetch_ms if metrics else None,
            dep_compile_ms=metrics.dep_compile_ms if metrics else None,
            compile_ms=metrics.compile_ms if metrics else None,
            peak_mem_mb=metrics.peak_mem_mb if metrics else None,
        )
        try:
            resp = await self._client.post(
                f"/api/worker/v1/jobs/{lease.job_id}/phase",
                json=req.model_dump(mode="json"),
                headers=self._auth_headers(),
            )
            if resp.status_code == 403 and self._current_cancel is not None:
                LOG.warning("Master rejected phase update (stale/cancelled lease) for %s", lease.job_id)
                self._current_cancel.set()
        except Exception as exc:
            LOG.warning("Phase update (%s -> %s) failed: %s", lease.job_id, phase.value, exc)


    async def _log_flush_loop(self, job_id: str, lease_token: str, log_file: Path, stop_ev: asyncio.Event) -> None:
        while not stop_ev.is_set():
            try:
                await self._flush_log_once(job_id, lease_token, log_file, eof=False)
            except Exception:
                pass
            try:
                await asyncio.wait_for(stop_ev.wait(), timeout=self.cfg.log_flush_interval_s)
            except TimeoutError:
                pass

    async def _flush_log_once(self, job_id: str, lease_token: str, log_file: Path, *, eof: bool) -> None:
        if not log_file.is_file():
            return
        size = log_file.stat().st_size
        if size <= self._current_log_offset and not eof:
            return
        with log_file.open("rb") as fh:
            fh.seek(self._current_log_offset)
            chunk_b = fh.read(200_000)
        if not chunk_b and not eof:
            return
        req = JobLogAppendRequest(
            lease_token=lease_token,
            offset=self._current_log_offset,
            chunk=chunk_b.decode("utf-8", errors="replace"),
            eof=eof,
        )
        resp = await self._client.post(
            f"/api/worker/v1/jobs/{job_id}/logs",
            json=req.model_dump(mode="json"),
            headers=self._auth_headers(),
        )
        if resp.status_code == 200:
            self._current_log_offset = int(resp.json()["accepted_offset"])

    async def _sync_base_snapshot(self, ref: BaseSnapshotRef) -> None:
        if not ref.get_url:
            return
        LOG.info("Syncing new target base snapshot %s", ref.snapshot_id[:16])
        try:
            raw = await self._download_bytes(ref.get_url, category="snapshot")
            if sha256_bytes(raw) != ref.sha256:
                LOG.error("Base snapshot SHA-256 mismatch for %s", ref.snapshot_id)
                return
            (self.base_dir / "SNAPSHOT_ID").write_text(ref.snapshot_id + "\n", encoding="ascii")
            self._base_snapshot_id = ref.snapshot_id
            self._maybe_start_goal_env_warm()
        except Exception as exc:
            LOG.warning("Base snapshot sync failed: %s", exc)

    @staticmethod
    def _compute_dag_cache_keys(
        dag: dict[str, list[str]],
        src_hashes: dict[str, str],
        base_snapshot_id: str,
        lean_version: str,
    ) -> dict[str, str]:
        keys: dict[str, str] = {}

        local_dag = {mod: [dep for dep in dag[mod] if dep in dag] for mod in sorted(dag)}
        for mod in TopologicalSorter(local_dag).static_order():
            keys[mod] = compute_cache_key(
                base_snapshot_id=base_snapshot_id,
                lean_version_id=lean_version,
                module=mod,
                source_sha256=src_hashes.get(mod, "0" * 64),
                direct_import_keys=[keys[dep] for dep in local_dag[mod]],
            )
        return keys

    async def _sleep(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except TimeoutError:
            pass
