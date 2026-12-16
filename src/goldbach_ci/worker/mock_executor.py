"""Deterministic mock job executor for end-to-end tests without Lean/Mathlib installed."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import Any

from ..shared.hashing import compute_cache_key, sha256_and_md5_b64_file, sha256_bytes
from ..shared.policy import extract_and_validate_tar_gz, relpath_from_module
from ..shared.protocol import (
    ArtifactDescriptor,
    ArtifactKind,
    CacheGetRequest,
    CacheGetResponse,
    CacheKeyQuery,
    JobKind,
    JobMetrics,
    JobPhase,
    JobResultRequest,
    ProofManifest,
    Verdict,
    WorkerLeaseResponse,
    compute_effective_completion_ratio,
)


class WorkerMockExecutorMixin:
    """Mixin supplying `_run_mock_job` for `WorkerAgent`."""

    cfg: Any
    cache: Any
    _client: Any
    _base_snapshot_id: str | None
    _oss_traffic: Any

    def _auth_headers(self) -> dict[str, str]: ...
    def _set_stage(self, phase: str, detail: str = "") -> None: ...
    async def _report_phase(self, lease: WorkerLeaseResponse, phase: JobPhase, detail: str = "", metrics: Any = None) -> None: ...
    def _compute_dag_cache_keys(self, *args: Any, **kwargs: Any) -> dict[str, str]: ...
    async def _download_bytes(self, url: str, *, client: Any = None, category: str | None = None) -> bytes: ...
    async def _download_olean_to_file(self, url: str, dst_path: Path, *, expect_zstd: bool = False, compression: str = "", client: Any = None, category: str | None = None) -> tuple[int, str, int, str]: ...
    def _stage_olean_for_upload(self, *args: Any, **kwargs: Any) -> tuple[Path, int, str, str | None, str]: ...

    async def _run_mock_job(
        self,
        lease: WorkerLeaseResponse,
        job_tmp: Path,
        log_line: Any,
        cancel_event: asyncio.Event,
    ) -> tuple[JobResultRequest, dict[tuple[str, ArtifactKind], Path]]:
        """Deterministic lightweight executor for end-to-end tests without Lean/Mathlib installed."""
        metrics = JobMetrics(file_count=len(lease.submission_dag))
        artifact_paths: dict[tuple[str, ArtifactKind], Path] = {}
        new_artifacts: list[ArtifactDescriptor] = []
        files_sha256: dict[str, str] = {}
        files_bytes: dict[str, int] = {}
        entry_sha = ""

        if lease.bundle_get_url:
            await self._report_phase(lease, JobPhase.FETCHING_BUNDLE)
            raw_archive = await self._download_bytes(lease.bundle_get_url, category="bundle")
            files, _ = extract_and_validate_tar_gz(raw_archive, bundle_profile=lease.bundle_profile)
            for rel, content in files.items():
                files_sha256[rel] = sha256_bytes(content)
                files_bytes[rel] = len(content)
            entry_rel = lease.entry_file or relpath_from_module(lease.module)
            entry_sha = files_sha256.get(entry_rel, "")

        # Exercise /cache-get even in mock mode when external_dag is non-empty
        snap_id = self._base_snapshot_id or "mock-snap"
        is_stmt = lease.kind == JobKind.CHECK_STATEMENT
        if lease.external_dag:
            total_deps = len(lease.external_dag)
            await self._report_phase(
                lease,
                JobPhase.FETCHING_CACHE,
                f"检查题面依赖 · 共 {total_deps} 个外部依赖" if is_stmt else "",
            )
            ext_keys = self._compute_dag_cache_keys(
                lease.external_dag, lease.external_sources_sha256, snap_id, self.cfg.expected_lean_version
            )
            cached_mods: set[str] = set()
            queries: list[CacheKeyQuery] = []
            for m, ck in ext_keys.items():
                hit = self.cache.get(ArtifactKind.OLEAN, ck)
                if hit is not None:
                    try:
                        hit_size = hit.stat().st_size
                    except OSError:
                        hit_size = 0
                    self._oss_traffic.record_local_saved(ArtifactKind.OLEAN.value, hit_size, 1)
                    cached_mods.add(m)
                    metrics.cache_hits += 1
                else:
                    queries.append(CacheKeyQuery(module=m, cache_key=ck, kind=ArtifactKind.OLEAN))
            downloaded_src_mods: set[str] = set()
            missing_sources = []
            if queries:
                ckey_to_mod = {ck: m for m, ck in ext_keys.items()}
                batch_size = 128
                for offset in range(0, len(queries), batch_size):
                    batch = queries[offset : offset + batch_size]
                    cg_resp = await self._client.post(
                        f"/api/worker/v1/jobs/{lease.job_id}/cache-get",
                        json=CacheGetRequest(lease_token=lease.lease_token, items=batch).model_dump(mode="json"),
                        headers=self._auth_headers(),
                    )
                    cg_resp.raise_for_status()
                    cg = CacheGetResponse.model_validate(cg_resp.json())
                    for g in cg.grants:
                        if g.kind == ArtifactKind.OLEAN:
                            with tempfile.TemporaryDirectory(dir=job_tmp, prefix=".mock-cache-") as temp:
                                downloaded = Path(temp) / "module.olean"
                                wire_size, wire_sha, _, _ = await self._download_olean_to_file(
                                    g.url, downloaded, compression=g.compression, category=g.kind.value
                                )
                                if g.size_bytes is not None and wire_size != g.size_bytes:
                                    continue
                                if g.sha256 and wire_sha != g.sha256:
                                    continue
                                self.cache.put_from_file(g.kind, g.cache_key, downloaded)
                        else:
                            data = await self._download_bytes(g.url, category=g.kind.value)
                            if g.sha256 and sha256_bytes(data) != g.sha256:
                                continue
                            self.cache.put_bytes(g.kind, g.cache_key, data)
                        if g.cache_key in ckey_to_mod:
                            cached_mods.add(ckey_to_mod[g.cache_key])
                        metrics.cache_hits += 1
                    for sg in cg.missing_sources:
                        missing_sources.append(sg)
                        downloaded_src_mods.add(sg.module)

            still_missing = sorted(m for m in lease.external_dag if m not in cached_mods and m not in downloaded_src_mods)
            if still_missing:
                return (
                    JobResultRequest(
                        lease_token=lease.lease_token,
                        verdict=Verdict.ERROR,
                        error_code="source_revision_unavailable",
                        diagnostic=f"pinned official source unavailable: {', '.join(still_missing[:5])}",
                        metrics=metrics,
                    ),
                    artifact_paths,
                )

            if is_stmt:
                await self._report_phase(
                    lease,
                    JobPhase.FETCHING_CACHE,
                    f"检查题面依赖 · {total_deps} 个依赖，命中 {len(cached_mods)} 个，待补编 {len(missing_sources)} 个",
                )
            if missing_sources:
                miss_n = len(missing_sources)
                await self._report_phase(
                    lease,
                    JobPhase.COMPILING_DEPS,
                    f"补编题面依赖 0/{miss_n} · 当前 1 jobs × 1 threads" if is_stmt else f"0/{miss_n} official deps",
                )
                for idx, sg in enumerate(missing_sources, start=1):
                    src = await self._download_bytes(sg.url)
                    actual_sha = sha256_bytes(src)
                    expected_sha = lease.external_sources_sha256.get(sg.module)
                    if actual_sha != sg.sha256 or (expected_sha and actual_sha != expected_sha):
                        return (
                            JobResultRequest(
                                lease_token=lease.lease_token,
                                verdict=Verdict.ERROR,
                                error_code="source_revision_unavailable",
                                diagnostic=f"pinned source SHA-256 mismatch for {sg.module}",
                                metrics=metrics,
                                new_artifacts=new_artifacts,
                            ),
                            artifact_paths,
                        )
                    log_line(f"[DEP] Cold-built {sg.module} ({len(src)} B)")
                    ck = ext_keys[sg.module]
                    self.cache.pin_pending_upload(ck, ArtifactKind.OLEAN)
                    fake_olean = self.cache.put_bytes(ArtifactKind.OLEAN, ck, b"MOCK_OLEAN:" + src)
                    primary_sha, primary_md5 = sha256_and_md5_b64_file(fake_olean)
                    up_path, up_size, up_sha, up_md5, up_comp = self._stage_olean_for_upload(
                        fake_olean, ck, fake_olean.stat().st_size, primary_sha, primary_md5, job_tmp / "_olean_upload"
                    )
                    artifact_paths[(ck, ArtifactKind.OLEAN)] = up_path
                    new_artifacts.append(
                        ArtifactDescriptor(
                            cache_key=ck,
                            module=sg.module,
                            kind=ArtifactKind.OLEAN,
                            size_bytes=up_size,
                            sha256=up_sha,
                            md5_b64=up_md5,
                            is_dep_rebuild=True,
                            compression=up_comp,
                        )
                    )
                    metrics.cache_misses += 1
                    metrics.dep_rebuilt_count += 1
                    metrics.dep_compile_ms += 10
                    if is_stmt:
                        self._set_stage(
                            JobPhase.COMPILING_DEPS.value,
                            f"补编题面依赖 {idx}/{miss_n} · 刚完成 {sg.module.rsplit('.', 1)[-1]} · 当前 1 jobs × 1 threads",
                        )

        if is_stmt:
            await self._report_phase(lease, JobPhase.CHECKING_STATEMENT, "Leck 正在核验题面 · 完整导入")

        if lease.submission_dag:
            await self._report_phase(lease, JobPhase.COMPILING, f"0/{len(lease.submission_dag)} modules")
        mock_mod_bytes = {mod: files_bytes.get(relpath_from_module(mod), 0) for mod in lease.submission_dag}
        mock_total_mods = len(lease.submission_dag)
        mock_total_bytes = sum(mock_mod_bytes.values())
        mock_done_mods = 0
        mock_done_bytes = 0
        mock_submission_artifacts: list[tuple[str, str]] = []
        for idx, mod in enumerate(lease.submission_dag, start=1):
            if cancel_event.is_set():
                metrics.compile_modules_total = mock_total_mods
                metrics.compile_modules_done = mock_done_mods
                metrics.compile_bytes_total = mock_total_bytes
                metrics.compile_bytes_done = mock_done_bytes
                metrics.compile_completion_ratio = compute_effective_completion_ratio(
                    mock_done_mods, mock_total_mods, mock_done_bytes, mock_total_bytes
                )
                metrics.compile_backoff_steps = 0
                metrics.compile_final_profile = "1j1t"
                metrics.failure_phase = JobPhase.COMPILING.value
                return (
                    JobResultRequest(
                        lease_token=lease.lease_token,
                        verdict=Verdict.ERROR,
                        error_code="cancelled",
                        diagnostic="cancelled during mock compile",
                        metrics=metrics,
                    ),
                    artifact_paths,
                )
            self._set_stage(JobPhase.COMPILING.value, f"{idx}/{len(lease.submission_dag)}")
            log_line(f"[{idx}/{len(lease.submission_dag)}] OK   {mod}  wall=0.01s  peak=0.10GiB  olean=0.01MiB")
            metrics.compile_ms += 10
            mock_done_mods += 1
            mock_done_bytes += mock_mod_bytes.get(mod, 0)
            ck = compute_cache_key(
                base_snapshot_id=snap_id,
                lean_version_id=self.cfg.expected_lean_version,
                module=mod,
                source_sha256=files_sha256.get(relpath_from_module(mod), "0" * 64),
                direct_import_keys=[],
            )
            mock_submission_artifacts.append((mod, ck))

        if lease.kind != JobKind.CHECK_STATEMENT:
            metrics.compile_modules_total = mock_total_mods
            metrics.compile_modules_done = mock_done_mods
            metrics.compile_bytes_total = mock_total_bytes
            metrics.compile_bytes_done = mock_done_bytes
            metrics.compile_completion_ratio = compute_effective_completion_ratio(
                mock_done_mods, mock_total_mods, mock_done_bytes, mock_total_bytes
            )
            metrics.compile_backoff_steps = 0
            metrics.compile_final_profile = "1j1t"
            await self._report_phase(
                lease,
                JobPhase.COMPILED,
                f"compiled {len(lease.submission_dag)}/{len(lease.submission_dag)} modules",
                metrics=metrics,
            )
            await self._report_phase(lease, JobPhase.REPLAYING, "leck kernel replay (mock)")
            metrics.replay_modules_total = mock_total_mods
            metrics.replay_modules_done = mock_total_mods
            metrics.replay_bytes_total = mock_total_bytes
            metrics.replay_bytes_done = mock_total_bytes
            metrics.replay_completion_ratio = compute_effective_completion_ratio(
                mock_total_mods, mock_total_mods, mock_total_bytes, mock_total_bytes
            )
            metrics.replay_backoff_steps = 0
            metrics.replay_final_profile = "1j1t"

        if cancel_event.is_set():
            return (
                JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="cancelled",
                    diagnostic="cancelled before mock cache publication",
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                ),
                artifact_paths,
            )

        for mod, ck in mock_submission_artifacts:
            self.cache.pin_pending_upload(ck, ArtifactKind.OLEAN)
            fake_olean = self.cache.put_bytes(ArtifactKind.OLEAN, ck, f"MOCK_OLEAN:{mod}".encode())
            primary_sha, primary_md5 = sha256_and_md5_b64_file(fake_olean)
            up_path, up_size, up_sha, up_md5, up_comp = self._stage_olean_for_upload(
                fake_olean, ck, fake_olean.stat().st_size, primary_sha, primary_md5, job_tmp / "_olean_upload"
            )
            artifact_paths[(ck, ArtifactKind.OLEAN)] = up_path
            new_artifacts.append(
                ArtifactDescriptor(
                    cache_key=ck,
                    module=mod,
                    kind=ArtifactKind.OLEAN,
                    size_bytes=up_size,
                    sha256=up_sha,
                    md5_b64=up_md5,
                    compression=up_comp,
                )
            )

        manifest = (
            ProofManifest(
                module=lease.module,
                theorem=lease.module,
                axioms=["propext", "Classical.choice", "Quot.sound"],
                rests_on=[],
                defs=[],
                entry_sha256=entry_sha or ("0" * 64),
                files_sha256=files_sha256,
            )
            if lease.kind != JobKind.CHECK_STATEMENT
            else None
        )
        log_line(f"[LECK] ACCEPTED {lease.module} (mock)")
        return (
            JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ACCEPTED,
                manifest=manifest,
                metrics=metrics,
                new_artifacts=new_artifacts,
            ),
            artifact_paths,
        )
