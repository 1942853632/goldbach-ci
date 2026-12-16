"""Pathway 2 & 3: Worker API (/api/worker/v1/*) and Local Storage endpoints."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse

from .. import __version__
from ..shared.hashing import sign_local_storage_url, verify_local_storage_sig
from ..shared.policy import is_grh_import
from ..shared.protocol import (
    ArchiveStatus,
    ArtifactKind,
    CacheGetRequest,
    CacheGetResponse,
    CacheUploadedRequest,
    CacheUploadedResponse,
    JobKind,
    JobLogAppendRequest,
    JobLogAppendResponse,
    JobMetrics,
    JobPhase,
    JobPhaseUpdateRequest,
    JobPhaseUpdateResponse,
    JobResultRequest,
    JobResultResponse,
    SourceGrant,
    TrustLevel,
    Verdict,
    WorkerHeartbeatRequest,
    WorkerHeartbeatResponse,
    WorkerJwtClaims,
    WorkerLeaseRequest,
    WorkerLeaseResponse,
)
from .db import utc_now
from .routes_deps import MasterContext
from .scheduler import PROM_JOBS_FINISHED
from .storage import LocalStorage

LOG = logging.getLogger("goldbach_ci.master")




def build_worker_router(ctx: MasterContext) -> APIRouter:
    router = APIRouter()
    cfg = ctx.cfg
    master_store = ctx.store
    master_storage = ctx.storage
    master_repo = ctx.repo
    runtime = ctx.runtime
    require_worker = ctx.require_worker
    _attach_worker_points = ctx.attach_worker_points
    _attach_job_points = ctx.attach_job_points
    _attach_detail_points = ctx.attach_detail_points
    _apply_timeout_boost_common = ctx.apply_timeout_boost
    _list_jobs_filtered = ctx.list_jobs_filtered

    # ── Pathway 2: Worker <-> Master (/api/worker/v1/*) ───────────────

    @router.post("/api/worker/v1/heartbeat", response_model=WorkerHeartbeatResponse)
    async def worker_heartbeat(
        req: WorkerHeartbeatRequest,
        claims: WorkerJwtClaims = Depends(require_worker),
    ) -> WorkerHeartbeatResponse:
        cancel_jobs, drain = master_store.record_heartbeat(claims, req, lease_timeout_s=cfg.lease_timeout_s)
        if req.oss_traffic_delta:
            master_store.record_oss_traffic("worker", claims.sub, req.oss_traffic_delta)
        active_job_limits: dict[str, Any] = {}
        for aj in req.active_jobs:
            if aj.job_id in cancel_jobs:
                continue
            jrow = master_store.get_job_row(aj.job_id)
            if jrow is None or jrow.get("lease_token") != aj.lease_token or jrow.get("worker_id") != claims.sub:
                continue
            ec = int(jrow.get("extra_compile_timeout_s") or 0)
            er = int(jrow.get("extra_replay_timeout_s") or 0)
            if ec > 0 or er > 0:
                active_job_limits[aj.job_id] = runtime.effective_limits(
                    claims.tier,
                    req.worker_cpu_limit,
                    req.worker_mem_limit_mb,
                    submitter=str(jrow.get("submitter") or ""),
                    extra_compile_timeout_s=ec,
                    extra_replay_timeout_s=er,
                )
        target_snap = master_store.get_target_base_snapshot()
        if target_snap is not None and req.base_snapshot_id != target_snap.snapshot_id:
            snap_key = f"snapshots/base/{target_snap.snapshot_id}.tar.zst"
            grant = master_storage.presign_get(
                snap_key,
                cache_key=target_snap.snapshot_id,
                kind=ArtifactKind.BASE_SNAPSHOT,
                size_bytes=target_snap.size_bytes,
                sha256=target_snap.sha256,
                ttl_s=cfg.storage.presign_ttl_seconds,
            )
            target_snap = target_snap.model_copy(update={"get_url": grant.url})
        evict_keys, evict_cursor = master_store.list_cache_evictions_since(req.cache_eviction_cursor)
        return WorkerHeartbeatResponse(
            server_time=utc_now(),
            lease_extended_s=cfg.lease_timeout_s,
            cancel_jobs=cancel_jobs,
            active_job_limits=active_job_limits,
            drain=drain,
            target_base_snapshot=target_snap,
            master_version=__version__,
            evict_cache_keys=evict_keys,
            cache_eviction_cursor=evict_cursor,
        )

    @router.post("/api/worker/v1/jobs/lease")
    async def worker_lease(
        req: WorkerLeaseRequest,
        wait: int = Query(default=20, ge=0, le=30),
        claims: WorkerJwtClaims = Depends(require_worker),
    ) -> Response:
        row = await runtime.wait_for_lease(
            worker_id=claims.sub,
            tier=claims.tier,
            base_snapshot_id=req.base_snapshot_id,
            wait_seconds=wait,
            supports_bundle_profiles=req.supports_bundle_profiles,
            supports_precompiled=req.supports_precompiled,
        )
        if row is None:
            return Response(status_code=204)

        bundle_url: str | None = None
        if row.get("bundle_key"):
            grant = master_storage.presign_get(
                row["bundle_key"],
                cache_key=row["bundle_sha256"] or row["job_id"],
                sha256=row["bundle_sha256"],
                ttl_s=cfg.storage.presign_ttl_seconds,
            )
            bundle_url = grant.url

        limits = runtime.effective_limits(
            claims.tier,
            req.max_cpus,
            req.max_memory_mb,
            submitter=str(row.get("submitter") or ""),
            extra_compile_timeout_s=int(row.get("extra_compile_timeout_s") or 0),
            extra_replay_timeout_s=int(row.get("extra_replay_timeout_s") or 0),
        )
        lease_exp = datetime.fromtimestamp(float(row["lease_expires_at"]), tz=UTC)
        statement_imports = json.loads(row["statement_imports_json"] or "[]")
        submission_dag = json.loads(row["submission_dag_json"] or "{}")
        external_dag = json.loads(row["external_dag_json"] or "{}")
        raw_uses_grh = row.get("uses_grh")
        lease_uses_grh: bool | None = bool(raw_uses_grh) if raw_uses_grh is not None else None
        if lease_uses_grh is None and row["kind"] in (
            JobKind.VERIFY_PROOF.value,
            JobKind.REFUTE.value,
            JobKind.CHECK_STATEMENT.value,
        ):
            if any(is_grh_import(imp) for imp in statement_imports):
                lease_uses_grh = True
            elif not external_dag:
                lease_uses_grh = False
            else:
                cgraph = master_repo.snapshot.community_graph
                if all(mod in cgraph for mod in external_dag):
                    lease_uses_grh = any(
                        is_grh_import(imp)
                        for mod in external_dag
                        for imp in cgraph.get(mod, ())
                    )
        resp = WorkerLeaseResponse(
            job_id=row["job_id"],
            attempt=int(row["attempt"]),
            kind=JobKind(row["kind"]),
            task_id=row["task_id"],
            tier=row["tier"],
            uses_grh=lease_uses_grh,
            compile_profile=row.get("compile_profile"),
            bundle_profile=row["bundle_profile"],
            precompiled=bool(row.get("precompiled", 0)),
            lease_token=row["lease_token"],
            lease_expires_at=lease_exp,
            module=row["module"],
            entry_file=row["entry_file"],
            frozen_statement=row["frozen_statement"],
            statement_sha256=row["statement_sha256"],
            statement_imports=statement_imports,
            submission_dag=submission_dag,
            external_dag=external_dag,
            external_sources_sha256=json.loads(row["external_sources_sha256_json"] or "{}"),
            bundle_get_url=bundle_url,
            bundle_sha256=row["bundle_sha256"],
            target_main_sha=row["target_main_sha"],
            resource_limits=limits,
            remote_cache_enabled=cfg.cache.remote_sync,
        )
        return JSONResponse(status_code=200, content=resp.model_dump(mode="json"))

    @router.post("/api/worker/v1/jobs/{job_id}/cache-get", response_model=CacheGetResponse)
    async def worker_cache_get(
        job_id: str,
        req: CacheGetRequest,
        claims: WorkerJwtClaims = Depends(require_worker),
    ) -> CacheGetResponse:
        row = master_store.get_job_row(job_id)
        if row is None or row["lease_token"] != req.lease_token or row["worker_id"] != claims.sub:
            raise HTTPException(
                status_code=403, detail={"code": "invalid_lease", "message": "Invalid or expired lease"}
            )

        grants = []
        missing_modules: list[str] = []
        seen_missing: set[str] = set()
        want_opportunistic_leck = (
            cfg.cache.remote_sync
            and claims.trust == TrustLevel.TRUSTED
            and row["kind"] != JobKind.CHECK_STATEMENT.value
        )

        lookup_pairs: list[tuple[str, ArtifactKind]] = []
        if cfg.cache.remote_sync:
            for item in req.items:
                if item.kind in (ArtifactKind.LECK_RECORD, ArtifactKind.LECK_OBJECT) and claims.trust != TrustLevel.TRUSTED:
                    continue
                lookup_pairs.append((item.cache_key, item.kind))
                if item.kind == ArtifactKind.OLEAN and want_opportunistic_leck:
                    lookup_pairs.append((item.cache_key, ArtifactKind.LECK_RECORD))
        cached_map = await asyncio.to_thread(master_store.lookup_cache_objects, lookup_pairs) if lookup_pairs else {}

        for item in req.items:
            if item.kind in (ArtifactKind.LECK_RECORD, ArtifactKind.LECK_OBJECT) and claims.trust != TrustLevel.TRUSTED:
                continue
            cached = cached_map.get((item.cache_key, item.kind))
            if cached is not None:
                grants.append(
                    master_storage.presign_get(
                        cached["storage_key"],
                        cache_key=item.cache_key,
                        kind=item.kind,
                        size_bytes=int(cached["size_bytes"]),
                        sha256=cached["sha256"],
                        compression=str(cached.get("compression") or ""),
                        ttl_s=cfg.storage.presign_ttl_seconds,
                    )
                )
                # Opportunistically attach paired Leck replay bundle right next to .olean for trusted workers
                # (skip for check_statement jobs which only run `leck goal` and never replay proof records)
                if item.kind == ArtifactKind.OLEAN and want_opportunistic_leck:
                    leck_cached = cached_map.get((item.cache_key, ArtifactKind.LECK_RECORD))
                    if leck_cached is not None:
                        grants.append(
                            master_storage.presign_get(
                                leck_cached["storage_key"],
                                cache_key=item.cache_key,
                                kind=ArtifactKind.LECK_RECORD,
                                size_bytes=int(leck_cached["size_bytes"]),
                                sha256=leck_cached["sha256"],
                                compression=str(leck_cached.get("compression") or ""),
                                ttl_s=cfg.storage.presign_ttl_seconds,
                            )
                        )
            elif item.kind == ArtifactKind.OLEAN and item.module not in seen_missing:
                seen_missing.add(item.module)
                missing_modules.append(item.module)

        job_sha = (row.get("target_main_sha") or "").strip() or None
        expected_hashes: dict[str, str] = json.loads(row.get("external_sources_sha256_json") or "{}")
        missing_sources: list[SourceGrant] = []
        exp = int(time.time()) + cfg.storage.presign_ttl_seconds
        sources_map = (
            await asyncio.to_thread(master_repo.read_modules_sources, missing_modules, commit_sha=job_sha)
            if missing_modules
            else {}
        )
        for mod in missing_modules:
            src = sources_map.get(mod)
            if src is None:
                LOG.warning("Pinned source unavailable for job %s module %s at commit %s", job_id, mod, job_sha)
                continue
            rel, raw, digest = src
            expected_sha = expected_hashes.get(mod)
            if expected_sha and digest != expected_sha:
                LOG.warning(
                    "Pinned source digest mismatch for job %s module %s at commit %s: expected=%s actual=%s",
                    job_id,
                    mod,
                    job_sha,
                    expected_sha,
                    digest,
                )
                continue
            # Sign an on-demand read URL directly served by Master from proof-repo.git at exact pinned commit
            src_key = f"__repo_source__/{job_sha}/{mod}" if job_sha else f"__repo_source__/{mod}"
            url = sign_local_storage_url(
                cfg.public_url,
                cfg.jwt_secret or "dev-local-storage-secret",
                method="GET",
                storage_key=src_key,
                expires_at_ts=exp,
            )
            missing_sources.append(
                SourceGrant(
                    module=mod,
                    relpath=rel,
                    sha256=digest,
                    size_bytes=len(raw),
                    url=url,
                    expires_at=datetime.fromtimestamp(exp, tz=UTC),
                )
            )
        return CacheGetResponse(grants=grants, missing_sources=missing_sources)

    @router.post("/api/worker/v1/jobs/{job_id}/phase", response_model=JobPhaseUpdateResponse)
    async def worker_update_phase(
        job_id: str,
        req: JobPhaseUpdateRequest,
        claims: WorkerJwtClaims = Depends(require_worker),
    ) -> JobPhaseUpdateResponse:
        row, err = master_store.update_job_phase(
            job_id=job_id,
            worker_id=claims.sub,
            lease_token=req.lease_token,
            phase=req.phase,
            detail=req.detail,
            lease_timeout_s=cfg.lease_timeout_s,
        )
        if err or row is None:
            raise HTTPException(status_code=403, detail={"code": err or "invalid_lease", "message": err or "invalid lease"})

        # Emit a lightweight milestone webhook when Lean compilation succeeds (before Leck replay)
        if req.phase == JobPhase.COMPILED:
            partial = JobMetrics(
                cache_fetch_ms=req.cache_fetch_ms or 0,
                dep_compile_ms=req.dep_compile_ms or 0,
                compile_ms=req.compile_ms or 0,
                peak_mem_mb=req.peak_mem_mb or 0.0,
                file_count=int(row["file_count"]),
            )
            runtime.enqueue_job_event(row, "phase", partial_metrics=partial)

        return JobPhaseUpdateResponse(
            accepted=True,
            phase=req.phase,
            lease_extended_s=cfg.lease_timeout_s,
        )

    @router.post("/api/worker/v1/jobs/{job_id}/logs", response_model=JobLogAppendResponse)
    async def worker_append_log(
        job_id: str,
        req: JobLogAppendRequest,
        claims: WorkerJwtClaims = Depends(require_worker),
    ) -> JobLogAppendResponse:
        accepted_offset, truncated, err = master_store.append_job_log(
            job_id=job_id,
            worker_id=claims.sub,
            lease_token=req.lease_token,
            offset=req.offset,
            chunk=req.chunk,
            max_bytes=cfg.max_job_log_bytes,
        )
        if err:
            raise HTTPException(status_code=403, detail={"code": err, "message": err})
        return JobLogAppendResponse(accepted_offset=accepted_offset, truncated=truncated)

    @router.post("/api/worker/v1/jobs/{job_id}/result", response_model=JobResultResponse)
    async def worker_result(
        job_id: str,
        req: JobResultRequest,
        claims: WorkerJwtClaims = Depends(require_worker),
    ) -> JobResultResponse:
        row, err, transitioned = master_store.record_job_result(
            job_id=job_id,
            worker_id=claims.sub,
            lease_token=req.lease_token,
            verdict=req.verdict,
            error_code=req.error_code,
            diagnostic=req.diagnostic,
            manifest=req.manifest,
            metrics=req.metrics,
        )
        if err or row is None:
            raise HTTPException(
                status_code=403, detail={"code": err or "invalid_lease", "message": err or "invalid lease"}
            )
        if not transitioned:
            return JobResultResponse(recorded=False, upload_grants=[])

        PROM_JOBS_FINISHED.labels(tier=row["tier"], verdict=req.verdict.value).inc()
        if (
            req.new_base_snapshot is not None
            and row["kind"] == JobKind.BUILD_BASE_SNAPSHOT.value
            and req.verdict == Verdict.ACCEPTED
        ):
            master_store.set_kv(f"pending_base_snap:{job_id}", req.new_base_snapshot.model_dump_json())

        grants = runtime.issue_upload_grants_for_result(
            job_row=row,
            verdict=req.verdict,
            artifacts=req.new_artifacts,
            trust=claims.trust,
        )
        runtime.enqueue_job_event(row, "completed")
        if (
            int(row.get("extra_compile_timeout_s") or 0) > 0
            or int(row.get("extra_replay_timeout_s") or 0) > 0
            or int(row.get("priority") or 0) > 0
        ):
            runtime.notify_all_tiers()
        # NOTE: Do NOT cancel competing submitters' queued/running jobs on ACCEPTED!
        # Goldbach Desk runs a 1-hour shared reward pool window after the first ACCEPTED proof;
        # other submitters who are already queued/compiling/replaying must finish and receive shared points.
        return JobResultResponse(recorded=True, upload_grants=grants)

    @router.post("/api/worker/v1/jobs/{job_id}/cache-uploaded", response_model=CacheUploadedResponse)
    async def worker_cache_uploaded(
        job_id: str,
        req: CacheUploadedRequest,
        claims: WorkerJwtClaims = Depends(require_worker),
    ) -> CacheUploadedResponse:
        row = master_store.get_job_row(job_id)
        if row is None or row["lease_token"] != req.lease_token or row["worker_id"] != claims.sub:
            raise HTTPException(status_code=403, detail={"code": "invalid_lease", "message": "Invalid lease"})

        snap_id = master_store.get_kv("target_base_snapshot_id") or ""
        registered = 0
        failed: list[str] = []
        sem = asyncio.Semaphore(16)

        async def _verify_item(item: Any) -> tuple[Any, str, str, str, bool]:
            mod_name = item.module or row["module"]
            comp = str(getattr(item, "compression", "") or "")
            if not comp and item.kind == ArtifactKind.LECK_RECORD:
                comp = "gzip:1"
            if comp.startswith("zstd"):
                skey = runtime.cache_storage_key(item.kind, item.cache_key, item.module, compression=comp)
            else:
                skey = runtime.cache_storage_key(item.kind, item.cache_key, item.module)
            async with sem:
                try:
                    exists, size = await master_storage.head(skey)
                except Exception as exc:
                    LOG.warning("HEAD failed during cache-uploaded for %s (%s): %s", skey, job_id, exc)
                    return item, mod_name, skey, comp, False
            return item, mod_name, skey, comp, bool(exists and size == item.size_bytes)

        is_conflict_job = row.get("archive_status") == ArchiveStatus.CONFLICT.value
        conflict_delete_keys: list[str] = []
        to_register: list[dict[str, Any]] = []
        results = await asyncio.gather(*(_verify_item(item) for item in req.uploaded))
        for item, mod_name, skey, comp, ok in results:
            if not ok:
                failed.append(item.cache_key)
                continue
            if is_conflict_job and master_store.is_cache_artifact_conflict_only(job_id, item.cache_key, item.kind):
                # Merge train already marked this job `conflict` while the upload was in flight:
                # do NOT register dead cache; delete from storage and emit a local eviction tombstone.
                conflict_delete_keys.append(skey)
                master_store.record_cache_eviction(item.cache_key, item.kind.value, reason="conflict_late_upload")
                continue
            to_register.append(
                {
                    "cache_key": item.cache_key,
                    "kind": item.kind,
                    "module": mod_name,
                    "base_snapshot_id": snap_id,
                    "storage_key": skey,
                    "size_bytes": item.size_bytes,
                    "sha256": item.sha256,
                    "compression": comp,
                }
            )
        if to_register:
            if hasattr(master_store, "register_cache_objects"):
                await asyncio.to_thread(master_store.register_cache_objects, to_register)
            else:
                for rec in to_register:
                    master_store.register_cache_object(**rec)
            registered = len(to_register)
        if req.uploaded and hasattr(runtime, "release_inflight_uploads"):
            runtime.release_inflight_uploads([(item.cache_key, item.kind) for item in req.uploaded])
        if conflict_delete_keys:
            async def _del_late(skey: str) -> None:
                async with sem:
                    try:
                        await master_storage.delete(skey)
                    except Exception as exc:
                        LOG.warning("Failed deleting late-uploaded conflict cache %s (%s): %s", skey, job_id, exc)

            await asyncio.gather(*(_del_late(sk) for sk in conflict_delete_keys))
            LOG.info(
                "Dropped & deleted %d late-uploaded cache artifact(s) for already-conflicted job %s",
                len(conflict_delete_keys),
                job_id,
            )

        if req.activated_base_snapshot_id and row["kind"] == JobKind.BUILD_BASE_SNAPSHOT.value:
            raw_snap = master_store.get_kv(f"pending_base_snap:{job_id}")
            if raw_snap:
                from ..shared.protocol import BaseSnapshotRef

                ref = BaseSnapshotRef.model_validate_json(raw_snap)
                if ref.snapshot_id == req.activated_base_snapshot_id:
                    master_store.set_target_base_snapshot(ref)
        return CacheUploadedResponse(registered=registered, failed=failed)

    # ── Pathway 3: Local Storage & On-Demand Repo Source (/api/storage/v1/obj/*) ──

    @router.get("/api/storage/v1/obj/{key:path}")
    async def local_storage_get(key: str, exp: int = Query(...), sig: str = Query(...)) -> Response:
        secret = cfg.jwt_secret or "dev-local-storage-secret"
        if not verify_local_storage_sig(secret, method="GET", storage_key=key, exp=exp, sig=sig):
            raise HTTPException(
                status_code=403, detail={"code": "invalid_signature", "message": "Invalid or expired URL"}
            )
        if key.startswith("__repo_source__/"):
            rest = key.removeprefix("__repo_source__/")
            if "/" in rest:
                commit_sha, mod = rest.split("/", 1)
                src = await asyncio.to_thread(master_repo.read_module_source, mod, commit_sha=commit_sha)
            else:
                mod = rest
                src = await asyncio.to_thread(master_repo.read_module_source, mod)
            if src is None:
                raise HTTPException(status_code=404, detail={"code": "source_not_found", "message": f"missing {rest}"})
            return Response(content=src[1], media_type="text/plain; charset=utf-8")
        if not isinstance(master_storage, LocalStorage):
            raise HTTPException(
                status_code=404, detail={"code": "not_local_storage", "message": "Local storage disabled"}
            )
        try:
            data = await master_storage.get_bytes(key, emit_telemetry=False)
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail={"code": "object_not_found", "message": f"missing {key}"})
        return Response(content=data, media_type="application/octet-stream")

    @router.put("/api/storage/v1/obj/{key:path}")
    async def local_storage_put(
        key: str,
        request: Request,
        exp: int = Query(...),
        size: int = Query(...),
        sig: str = Query(...),
    ) -> dict[str, Any]:
        if not isinstance(master_storage, LocalStorage):
            raise HTTPException(
                status_code=404, detail={"code": "not_local_storage", "message": "Local storage disabled"}
            )
        if not master_storage.verify_request("PUT", key, exp, sig, size):
            raise HTTPException(
                status_code=403, detail={"code": "invalid_signature", "message": "Invalid or expired PUT URL"}
            )
        body = await request.body()
        if len(body) != size:
            raise HTTPException(
                status_code=400, detail={"code": "size_mismatch", "message": f"expected {size}, got {len(body)}"}
            )
        await master_storage.put_bytes(key, body, emit_telemetry=False)
        return {"stored": True, "size_bytes": len(body)}


    return router
