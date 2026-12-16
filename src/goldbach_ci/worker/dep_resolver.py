"""Official community dependency resolver (local cache, remote OSS cache, and cold-compile backfill)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..shared.hashing import OleanPartDigest, sha256_and_md5_b64_file, sha256_bytes
from ..shared.policy import relpath_from_module
from ..shared.protocol import (
    ArtifactDescriptor,
    ArtifactKind,
    CacheGetRequest,
    CacheGetResponse,
    CacheKeyQuery,
    JobMetrics,
    JobPhase,
    JobResultRequest,
    ResourceLimits,
    Verdict,
    WorkerLeaseResponse,
)
from .compiler import build_effective_ladder
from .leck_runner import install_leck_bundle_manifest, install_leck_bundle_manifest_from_file
from .runtime_helpers import _await_with_cancel, _JobCancelledError


class WorkerDepResolverMixin:
    """Mixin supplying `_prepare_official_deps` for `WorkerAgent`."""

    cfg: Any
    cache: Any
    compiler: Any
    _client: Any
    _base_snapshot_id: str | None
    _oss_traffic: Any

    def _auth_headers(self) -> dict[str, str]: ...
    def _set_stage(self, phase: str, detail: str = "") -> None: ...
    async def _report_phase(self, lease: WorkerLeaseResponse, phase: JobPhase, detail: str = "", metrics: Any = None) -> None: ...
    def _compute_dag_cache_keys(self, *args: Any, **kwargs: Any) -> dict[str, str]: ...
    def _make_external_http_client(self, *, timeout_s: float = 300.0) -> Any: ...
    async def _download_bytes(self, url: str, *, client: Any = None, category: str | None = None) -> bytes: ...
    async def _download_to_file(self, url: str, dst_path: Path, *, client: Any = None, category: str | None = None, max_bytes: int | None = None) -> tuple[int, str]: ...
    async def _download_olean_to_file(self, url: str, dst_path: Path, *, expect_zstd: bool = False, compression: str = "", client: Any = None, category: str | None = None) -> tuple[int, str, int, str]: ...
    def _stage_olean_for_upload(self, *args: Any, **kwargs: Any) -> tuple[Path, int, str, str | None, str]: ...

    def _get_install_leck_bundle_manifest(self) -> tuple[Callable[..., Any], bool]:
        return install_leck_bundle_manifest, False

    async def _prepare_official_deps(
        self,
        *,
        lease: WorkerLeaseResponse,
        src_root: Path,
        out_root: Path,
        base_olean_dirs: list[Path],
        metrics: JobMetrics,
        artifact_paths: dict[tuple[str, ArtifactKind], Path],
        new_artifacts: list[ArtifactDescriptor],
        log_line: Any,
        cancel_event: asyncio.Event,
        stage_budget: Callable[[int], float],
        fetch_started_at: float | None = None,
        is_statement: bool = False,
        precomputed_olean_digests: dict[str, OleanPartDigest] | None = None,
        ext_cache_keys_out: dict[str, str] | None = None,
        limits_fn: Callable[[], ResourceLimits] | None = None,
        job_deadline_fn: Callable[[], float] | None = None,
    ) -> JobResultRequest | None:
        """Fetch cached official community `.olean`s or cold-compile missing ones from pinned sources.

        Shared by `verify_proof`, `refute`, and `check_statement`. Any rebuilt official `.olean`
        is published to local cache and attached to `new_artifacts` with `is_dep_rebuild=True` so
        remote cache backfill still happens even if downstream verification rejects or errors.
        """
        t_fetch = fetch_started_at if fetch_started_at is not None else time.monotonic()
        if not lease.external_dag:
            metrics.cache_fetch_ms = int((time.monotonic() - t_fetch) * 1000)
            return None

        def active_limits() -> ResourceLimits:
            return limits_fn() if limits_fn is not None else lease.resource_limits

        limits = active_limits()
        total_deps = len(lease.external_dag)
        init_fetch_detail = f"检查题面依赖 · 共 {total_deps} 个外部依赖" if is_statement else ""
        await self._report_phase(lease, JobPhase.FETCHING_CACHE, init_fetch_detail)

        snap_id = self._base_snapshot_id or ""
        ext_keys = self._compute_dag_cache_keys(
            lease.external_dag, lease.external_sources_sha256, snap_id, self.cfg.expected_lean_version
        )
        if ext_cache_keys_out is not None:
            ext_cache_keys_out.update(ext_keys)

        cached_ext_modules: set[str] = set()
        remote_queries: list[CacheKeyQuery] = []
        pending_local_leck_installs: list[tuple[str, Path]] = []
        leck_store_dir = self.cache.root / "leck"

        def _scan_local_cache() -> None:
            for mod, ckey in ext_keys.items():
                if cancel_event.is_set():
                    return
                hit = self.cache.get(ArtifactKind.OLEAN, ckey)
                if hit is not None:
                    rel = relpath_from_module(mod).removeprefix("lean/")
                    out_olean = out_root / Path(rel).with_suffix(".olean")
                    try:
                        self.cache.link_or_copy(hit, out_olean)
                    except OSError:
                        # Eviction may occur between lookup and installation.
                        remote_queries.append(CacheKeyQuery(module=mod, cache_key=ckey, kind=ArtifactKind.OLEAN))
                        continue
                    try:
                        hit_size = out_olean.stat().st_size
                    except OSError:
                        hit_size = 0
                    self._oss_traffic.record_local_saved(ArtifactKind.OLEAN.value, hit_size, 1)
                    if precomputed_olean_digests is not None:
                        cached_sha = self.cache.get_olean_sha256(
                            ckey, expected_size=hit_size, expected_path=out_olean
                        )
                        if cached_sha is not None:
                            digest_rec = OleanPartDigest.from_path(out_olean, cached_sha)
                            if digest_rec is not None:
                                precomputed_olean_digests[str(out_olean)] = digest_rec
                    cached_ext_modules.add(mod)
                    metrics.cache_hits += 1
                    if not is_statement:
                        leck_ok, leck_saved_bytes = self.cache.check_leck_bundle_installed(ckey)
                        if leck_ok:
                            self._oss_traffic.record_local_saved(ArtifactKind.LECK_RECORD.value, leck_saved_bytes, 1)
                            continue
                        leck_hit = self.cache.get(ArtifactKind.LECK_RECORD, ckey)
                        if leck_hit is not None:
                            try:
                                leck_size = leck_hit.stat().st_size
                            except OSError:
                                leck_size = 0
                            self._oss_traffic.record_local_saved(ArtifactKind.LECK_RECORD.value, leck_size, 1)
                            pending_local_leck_installs.append((ckey, leck_hit))
                        elif lease.remote_cache_enabled:
                            remote_queries.append(CacheKeyQuery(module=mod, cache_key=ckey, kind=ArtifactKind.LECK_RECORD))
                else:
                    remote_queries.append(CacheKeyQuery(module=mod, cache_key=ckey, kind=ArtifactKind.OLEAN))

        def _install_and_mark_leck_file(ckey: str, leck_path: Path, *, bundle_bytes: int | None = None) -> bool:
            try:
                sz = int(bundle_bytes) if bundle_bytes is not None else leck_path.stat().st_size
            except OSError:
                return False
            install_fn, is_overridden = self._get_install_leck_bundle_manifest()
            if is_overridden:
                try:
                    installed = install_fn(leck_store_dir, leck_path.read_bytes())
                except OSError:
                    return False
            else:
                installed = install_leck_bundle_manifest_from_file(leck_store_dir, leck_path)
            if installed is None:
                return False
            self.cache.mark_leck_bundle_installed(ckey, installed, bundle_bytes=sz)
            return True

        def _install_local_leck_file(ckey: str, leck_path: Path) -> bool:
            return _install_and_mark_leck_file(ckey, leck_path)

        downloaded_sources: set[str] = set()
        source_mismatch_err: str | None = None
        fetch_conc = max(1, int(self.cfg.cache_fetch_concurrency))

        async def _prepare_and_fetch_cache() -> None:
            nonlocal source_mismatch_err
            if cancel_event.is_set():
                raise _JobCancelledError("cancelled by master")
            await asyncio.to_thread(_scan_local_cache)
            if cancel_event.is_set():
                raise _JobCancelledError("cancelled by master")

            if pending_local_leck_installs:
                local_sem = asyncio.Semaphore(fetch_conc)

                async def _install_one_local(ckey: str, leck_path: Path) -> None:
                    if cancel_event.is_set():
                        return
                    async with local_sem:
                        if cancel_event.is_set():
                            return
                        await asyncio.to_thread(_install_local_leck_file, ckey, leck_path)

                await asyncio.gather(*(_install_one_local(ck, p) for ck, p in pending_local_leck_installs))
                if cancel_event.is_set():
                    raise _JobCancelledError("cancelled by master")

            if not remote_queries:
                return

            ckey_to_mod = {ck: m for m, ck in ext_keys.items()}
            batch_size = 128
            dl_sem = asyncio.Semaphore(fetch_conc)

            async with self._make_external_http_client(timeout_s=300.0) as ext_client:
                for offset in range(0, len(remote_queries), batch_size):
                    if cancel_event.is_set():
                        raise _JobCancelledError("cancelled by master")
                    batch = remote_queries[offset : offset + batch_size]
                    cg_resp = await self._client.post(
                        f"/api/worker/v1/jobs/{lease.job_id}/cache-get",
                        json=CacheGetRequest(lease_token=lease.lease_token, items=batch).model_dump(mode="json"),
                        headers=self._auth_headers(),
                    )
                    if cg_resp.status_code == 403 and cancel_event.is_set():
                        raise _JobCancelledError("cancelled by master")
                    cg_resp.raise_for_status()
                    cg = CacheGetResponse.model_validate(cg_resp.json())

                    dl_dir = out_root.parent / "_dl"
                    dl_dir.mkdir(parents=True, exist_ok=True)

                    async def _fetch_grant(grant: Any) -> None:
                        if cancel_event.is_set():
                            return
                        if grant.kind == ArtifactKind.LECK_RECORD:
                            if is_statement:
                                return
                            leck_ok, leck_saved = await asyncio.to_thread(
                                self.cache.check_leck_bundle_installed, grant.cache_key
                            )
                            if leck_ok:
                                self._oss_traffic.record_local_saved(ArtifactKind.LECK_RECORD.value, leck_saved, 1)
                                return
                        async with dl_sem:
                            if cancel_event.is_set():
                                return
                            tmp_dl = dl_dir / f"{grant.cache_key}.{grant.kind.value}.{time.monotonic_ns()}.tmp"
                            try:
                                if grant.kind == ArtifactKind.OLEAN:
                                    expect_zstd = str(getattr(grant, "compression", "") or "").startswith("zstd")
                                    dl_size, wire_sha, raw_size, raw_sha = await self._download_olean_to_file(
                                        grant.url,
                                        tmp_dl,
                                        expect_zstd=expect_zstd,
                                        compression=str(getattr(grant, "compression", "") or ""),
                                        client=ext_client,
                                        category=grant.kind.value,
                                    )
                                    if cancel_event.is_set():
                                        return
                                    if grant.size_bytes is not None and dl_size != grant.size_bytes:
                                        return
                                    if grant.sha256 and wire_sha != grant.sha256:
                                        return
                                    stored = await asyncio.to_thread(
                                        self.cache.put_from_file, grant.kind, grant.cache_key, tmp_dl
                                    )
                                    # The sidecar writer calibrates against the current cache generation under lock.
                                    await asyncio.to_thread(
                                        self.cache.put_olean_sha256, grant.cache_key, raw_sha, raw_size
                                    )
                                    mod = ckey_to_mod.get(grant.cache_key)
                                    if mod:
                                        rel = relpath_from_module(mod).removeprefix("lean/")
                                        out_olean = out_root / Path(rel).with_suffix(".olean")
                                        try:
                                            await asyncio.to_thread(self.cache.link_or_copy, stored, out_olean)
                                        except OSError:
                                            # The validated private download survives concurrent cache eviction.
                                            await asyncio.to_thread(self.cache.link_or_copy, tmp_dl, out_olean)
                                        if precomputed_olean_digests is not None:
                                            cached_sha = await asyncio.to_thread(
                                                self.cache.get_olean_sha256, grant.cache_key,
                                                expected_path=out_olean,
                                            )
                                            if cached_sha is not None:
                                                digest_rec = OleanPartDigest.from_path(out_olean, cached_sha)
                                                if digest_rec is not None:
                                                    precomputed_olean_digests[str(out_olean)] = digest_rec
                                        cached_ext_modules.add(mod)
                                        metrics.cache_hits += 1
                                    return

                                dl_size, actual_sha = await self._download_to_file(
                                    grant.url,
                                    tmp_dl,
                                    client=ext_client,
                                    category=grant.kind.value,
                                )
                                if cancel_event.is_set():
                                    return
                                if grant.sha256 and actual_sha != grant.sha256:
                                    return
                                if grant.kind == ArtifactKind.LECK_RECORD:
                                    if not is_statement:
                                        # Stream-unpack directly into cache/leck/{objects,records} + installed marker;
                                        # O(1) RAM and no duplicate .leck.tar.{gz,zst} retained in cache/olean/.
                                        await asyncio.to_thread(
                                            _install_and_mark_leck_file,
                                            grant.cache_key,
                                            tmp_dl,
                                            bundle_bytes=dl_size,
                                        )
                                    return
                                await asyncio.to_thread(
                                    self.cache.put_from_file, grant.kind, grant.cache_key, tmp_dl
                                )
                            finally:
                                for suffix in ("", ".server", ".private", ".split"):
                                    Path(str(tmp_dl) + suffix).unlink(missing_ok=True)

                    if cg.grants:
                        await asyncio.gather(*(_fetch_grant(g) for g in cg.grants))
                        if cancel_event.is_set():
                            raise _JobCancelledError("cancelled by master")

                    async def _fetch_missing_source(src_grant: Any) -> None:
                        nonlocal source_mismatch_err
                        if lease.precompiled or source_mismatch_err is not None or cancel_event.is_set():
                            return
                        async with dl_sem:
                            if source_mismatch_err is not None or cancel_event.is_set():
                                return
                            raw_src = await self._download_bytes(src_grant.url, client=ext_client)
                            if cancel_event.is_set():
                                return
                            actual_digest = await asyncio.to_thread(sha256_bytes, raw_src)
                            expected_pinned = lease.external_sources_sha256.get(src_grant.module)
                            if actual_digest != src_grant.sha256 or (
                                expected_pinned and actual_digest != expected_pinned
                            ):
                                source_mismatch_err = (
                                    f"pinned source SHA-256 mismatch for {src_grant.module} "
                                    f"at commit {lease.target_main_sha}"
                                )
                                return

                            def _write_src() -> None:
                                sub_rel = src_grant.relpath.removeprefix("lean/")
                                dst = src_root / sub_rel
                                dst.parent.mkdir(parents=True, exist_ok=True)
                                dst.write_bytes(raw_src)

                            await asyncio.to_thread(_write_src)
                            downloaded_sources.add(src_grant.module)
                            metrics.cache_misses += 1

                    if cg.missing_sources:
                        await asyncio.gather(*(_fetch_missing_source(sg) for sg in cg.missing_sources))
                        if cancel_event.is_set():
                            raise _JobCancelledError("cancelled by master")
                        if source_mismatch_err is not None:
                            return

        fetch_budget = stage_budget(limits.cache_fetch_timeout_s)
        remaining_fetch = max(1.0, fetch_budget - (time.monotonic() - t_fetch))
        try:
            await _await_with_cancel(
                _prepare_and_fetch_cache(),
                cancel_event=cancel_event,
                timeout=remaining_fetch,
            )
        except _JobCancelledError:
            metrics.cache_fetch_ms = int((time.monotonic() - t_fetch) * 1000)
            metrics.failure_phase = JobPhase.FETCHING_CACHE.value
            log_line("[CANCEL] Job cancelled by master during cache/source fetch")
            return JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ERROR,
                error_code="cancelled",
                diagnostic="cancelled by master",
                metrics=metrics,
                new_artifacts=new_artifacts,
            )
        except TimeoutError:
            metrics.cache_fetch_ms = int((time.monotonic() - t_fetch) * 1000)
            metrics.failure_phase = JobPhase.FETCHING_CACHE.value
            log_line(f"[FAIL] TIME remote cache/source fetch exceeded cache_fetch_timeout_s={limits.cache_fetch_timeout_s}s")
            return JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ERROR,
                error_code="cache_fetch_timeout",
                diagnostic=f"cache/source download timed out (budget={limits.cache_fetch_timeout_s}s)",
                metrics=metrics,
            )

        metrics.cache_fetch_ms = int((time.monotonic() - t_fetch) * 1000)
        if lease.precompiled:
            missing_dependencies = []
            incomplete_segments = []
            for mod, ckey in ext_keys.items():
                olean_path = (out_root / Path(relpath_from_module(mod).removeprefix("lean/"))).with_suffix(".olean")
                server_path = Path(str(olean_path) + ".server")
                private_path = Path(str(olean_path) + ".private")
                if not olean_path.is_file():
                    missing_dependencies.append(mod)
                if server_path.is_file() != private_path.is_file():
                    incomplete_segments.append(mod)
            missing_dependencies.extend(incomplete_segments)
            missing_dependencies = sorted(set(missing_dependencies))
            if missing_dependencies:
                metrics.failure_phase = JobPhase.FETCHING_CACHE.value
                diagnostic = "precompiled official dependency cache missing or incomplete for modules: " + ", ".join(
                    missing_dependencies
                )
                log_line(f"[FAIL] DEPS {diagnostic}")
                return JobResultRequest(
                    lease_token=lease.lease_token,
                    verdict=Verdict.ERROR,
                    error_code="precompiled_dependency_missing",
                    diagnostic=diagnostic,
                    metrics=metrics,
                    new_artifacts=new_artifacts,
                )
        if source_mismatch_err is not None:
            metrics.failure_phase = JobPhase.FETCHING_CACHE.value
            log_line(f"[FAIL] SRC  {source_mismatch_err}")
            return JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ERROR,
                error_code="source_revision_unavailable",
                diagnostic=source_mismatch_err,
                metrics=metrics,
            )

        still_missing = sorted(
            m for m in lease.external_dag if m not in cached_ext_modules and m not in downloaded_sources
        )
        if still_missing:
            metrics.failure_phase = JobPhase.FETCHING_CACHE.value
            diag = (
                f"pinned official source unavailable at commit {lease.target_main_sha or 'unknown'}: "
                f"{', '.join(still_missing[:5])}"
            )
            log_line(f"[FAIL] SRC  {diag}")
            return JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ERROR,
                error_code="source_revision_unavailable",
                diagnostic=diag,
                metrics=metrics,
            )

        hit_count = len(cached_ext_modules)
        miss_count = total_deps - hit_count
        if is_statement:
            fetch_summary = f"检查题面依赖 · {total_deps} 个依赖，命中 {hit_count} 个，待补编 {miss_count} 个"
            await self._report_phase(lease, JobPhase.FETCHING_CACHE, fetch_summary)
            log_line(
                f"[STMT-DEPS] total={total_deps} hit={hit_count} miss={miss_count} "
                f"(commit={(lease.target_main_sha or '-')[:12]})"
            )

        if miss_count <= 0:
            return None

        init_ladder = build_effective_ladder(
            max_parallel=self.compiler.max_parallel,
            max_cpus=limits.cpus,
            raw_ladder=self.compiler.oom_ladder,
        )
        cur_profile = [max(1, min(init_ladder[0][0], miss_count)), max(1, init_ladder[0][1])]
        cur_done = [0]
        cur_last = [""]

        def _format_dep_progress() -> str:
            if is_statement:
                if cur_last[0]:
                    return (
                        f"补编题面依赖 {cur_done[0]}/{miss_count} · 刚完成 {cur_last[0]} · "
                        f"当前 {cur_profile[0]} jobs × {cur_profile[1]} threads"
                    )
                return (
                    f"补编题面依赖 {cur_done[0]}/{miss_count} · "
                    f"当前 {cur_profile[0]} jobs × {cur_profile[1]} threads"
                )
            if cur_last[0]:
                return f"{cur_done[0]}/{miss_count} ({cur_last[0]}) · {cur_profile[0]}j×{cur_profile[1]}t"
            return f"0/{miss_count} official deps · {cur_profile[0]}j×{cur_profile[1]}t"

        def _on_dep_profile(eff_j: int, eff_t: int) -> None:
            cur_profile[0] = eff_j
            cur_profile[1] = eff_t
            self._set_stage(JobPhase.COMPILING_DEPS.value, _format_dep_progress())

        def _on_dep_progress(done: int, _tot: int, mod: str) -> None:
            cur_done[0] = done
            cur_last[0] = mod.rsplit(".", 1)[-1]
            self._set_stage(JobPhase.COMPILING_DEPS.value, _format_dep_progress())

        await self._report_phase(lease, JobPhase.COMPILING_DEPS, _format_dep_progress())
        cur_lim = active_limits()
        dep_budget = stage_budget(cur_lim.dep_compile_timeout_s)
        if dep_budget <= 0:
            metrics.failure_phase = JobPhase.COMPILING_DEPS.value
            return JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ERROR,
                error_code="job_timeout",
                diagnostic=f"overall job_timeout_s={cur_lim.effective_job_timeout_s()}s exhausted before compiling_deps",
                metrics=metrics,
            )
        t_dep_start = time.monotonic()

        def dep_deadline() -> float:
            lim_now = active_limits()
            d = t_dep_start + lim_now.dep_compile_timeout_s
            if job_deadline_fn is not None:
                return min(d, job_deadline_fn())
            return d

        dep_res = await self.compiler.compile_dag(
            dag=lease.external_dag,
            src_root=src_root,
            out_root=out_root,
            base_olean_dirs=base_olean_dirs,
            limits=cur_lim,
            log_fn=log_line,
            progress_fn=_on_dep_progress,
            profile_fn=_on_dep_profile,
            cancel_event=cancel_event,
            skip_modules=cached_ext_modules,
            is_dependency_phase=True,
            timeout_s=dep_budget,
            deadline_fn=dep_deadline,
        )
        metrics.dep_compile_ms = dep_res.total_ms
        metrics.peak_mem_mb = max(metrics.peak_mem_mb, dep_res.peak_mem_mb)
        metrics.peak_ram_mb = max(metrics.peak_ram_mb or 0.0, dep_res.peak_ram_mb)
        metrics.peak_swap_mb = max(metrics.peak_swap_mb or 0.0, dep_res.peak_swap_mb)

        def _publish_dep_artifacts() -> list[tuple[str, Path, ArtifactDescriptor]]:
            published: list[tuple[str, Path, ArtifactDescriptor]] = []
            olean_upload_dir = out_root.parent / "_olean_upload"
            for mod, cm in dep_res.compiled.items():
                if precomputed_olean_digests is not None:
                    precomputed_olean_digests.update(cm.olean_part_digests)
                ckey = ext_keys[mod]
                pre_d = cm.olean_part_digests.get(str(cm.olean_path))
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
                published.append(
                    (
                        ckey,
                        up_path,
                        ArtifactDescriptor(
                            cache_key=ckey,
                            module=mod,
                            kind=ArtifactKind.OLEAN,
                            size_bytes=up_size,
                            sha256=up_sha,
                            md5_b64=up_md5,
                            is_dep_rebuild=True,
                            compression=up_comp,
                        ),
                    )
                )
            return published

        for ckey, cached_p, desc in await asyncio.to_thread(_publish_dep_artifacts):
            artifact_paths[(ckey, ArtifactKind.OLEAN)] = cached_p
            new_artifacts.append(desc)
            metrics.dep_rebuilt_count += 1

        if not dep_res.ok:
            metrics.failure_phase = JobPhase.COMPILING_DEPS.value
            return JobResultRequest(
                lease_token=lease.lease_token,
                verdict=Verdict.ERROR,
                error_code=dep_res.error_code or "dep_compile_error",
                diagnostic=dep_res.diagnostic,
                metrics=metrics,
                new_artifacts=new_artifacts,
            )
        return None
