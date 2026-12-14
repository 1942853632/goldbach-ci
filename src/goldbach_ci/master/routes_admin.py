"""Pathway 4: Admin UI Control Plane (/api/admin/v1/*) routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query

from ..shared.protocol import (
    AdminOverviewResponse,
    AdminStorageTelemetryResponse,
    AdminWorkloadAnalyticsResponse,
    BaseSnapshotRefreshRequest,
    IssueTokenRequest,
    IssueTokenResponse,
    JobCancelRequest,
    JobCancelResponse,
    JobDetailResponse,
    JobListResponse,
    JobLogReadResponse,
    JobPhase,
    JobStatus,
    JobTimeoutBoostRequest,
    JobTimeoutBoostResponse,
    MaintenanceStatusResponse,
    MaintenanceUpdateRequest,
    TierTimeoutUpdateRequest,
    TimeoutBoostPolicyResponse,
    TimeoutBoostPolicyUpdateRequest,
    WorkerDrainRequest,
    WorkerView,
)
from .jwt_auth import issue_worker_jwt
from .routes_deps import MasterContext


def build_admin_router(ctx: MasterContext) -> APIRouter:
    router = APIRouter()
    cfg = ctx.cfg
    master_store = ctx.store
    runtime = ctx.runtime
    require_admin = ctx.require_admin
    _attach_worker_points = ctx.attach_worker_points
    _attach_job_points = ctx.attach_job_points
    _attach_detail_points = ctx.attach_detail_points
    _apply_timeout_boost_common = ctx.apply_timeout_boost
    _list_jobs_filtered = ctx.list_jobs_filtered

    # ── Pathway 4: Admin UI API (/api/admin/v1/*) ─────────────────────

    @router.get("/api/admin/v1/overview", dependencies=[Depends(require_admin)], response_model=AdminOverviewResponse)
    async def admin_overview() -> AdminOverviewResponse:
        return master_store.build_status(list(cfg.tiers.keys()), admin=True)

    @router.get("/api/admin/v1/workers", dependencies=[Depends(require_admin)], response_model=list[WorkerView])
    async def admin_workers() -> list[WorkerView]:
        return await _attach_worker_points(master_store.list_workers(cfg.tiers))

    @router.post("/api/admin/v1/workers/{worker_id}/drain", dependencies=[Depends(require_admin)])
    async def admin_drain_worker(worker_id: str, req: WorkerDrainRequest) -> dict[str, Any]:
        ok = master_store.set_worker_drain(worker_id, req.drain)
        if not ok:
            raise HTTPException(
                status_code=404, detail={"code": "worker_not_found", "message": f"unknown worker {worker_id}"}
            )
        return {"worker_id": worker_id, "drain_requested": req.drain}

    @router.delete("/api/admin/v1/workers/{worker_id}", dependencies=[Depends(require_admin)])
    async def admin_delete_worker(worker_id: str) -> dict[str, Any]:
        outcome = master_store.delete_offline_worker(worker_id)
        if outcome == "not_found":
            raise HTTPException(
                status_code=404, detail={"code": "worker_not_found", "message": f"unknown worker {worker_id}"}
            )
        if outcome == "not_offline":
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "worker_not_offline",
                    "message": f"worker {worker_id} must be offline and idle before deletion",
                },
            )
        return {"worker_id": worker_id, "deleted": True}

    @router.post("/api/admin/v1/tokens/issue", dependencies=[Depends(require_admin)], response_model=IssueTokenResponse)
    async def admin_issue_token(req: IssueTokenRequest) -> IssueTokenResponse:
        if req.tier not in cfg.tiers:
            raise HTTPException(
                status_code=422, detail={"code": "tier_not_found", "message": f"unknown tier {req.tier!r}"}
            )
        return issue_worker_jwt(
            secret=cfg.jwt_secret,
            worker_id=req.worker_id,
            tier=req.tier,
            trust=req.trust,
            days=req.days,
            master_url=cfg.public_url,
        )

    @router.get("/api/admin/v1/jobs", dependencies=[Depends(require_admin)], response_model=JobListResponse)
    async def admin_list_jobs(
        status: str | None = None,
        kind: str | None = None,
        tier: str | None = None,
        worker_id: str | None = None,
        submitter: str | None = None,
        task_id: str | None = None,
        q: str | None = None,
        since_hours: float | None = Query(default=None, gt=0, le=720),
        created_after: str | None = None,
        created_before: str | None = None,
        sort: str = Query(default="created_desc"),
        page: int | None = Query(default=None, ge=1),
        page_size: int | None = Query(default=None, ge=1, le=200),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JobListResponse:
        return await _list_jobs_filtered(
            status=status,
            kind=kind,
            tier=tier,
            worker_id=worker_id,
            submitter=submitter,
            task_id=task_id,
            q=q,
            since_hours=since_hours,
            created_after=created_after,
            created_before=created_before,
            sort=sort,
            page=page,
            page_size=page_size,
            limit=limit,
            offset=offset,
        )

    @router.get("/api/admin/v1/jobs/{job_id}", dependencies=[Depends(require_admin)], response_model=JobDetailResponse)
    async def admin_get_job(job_id: str) -> JobDetailResponse:
        detail = master_store.get_job_detail(job_id)
        if detail is None:
            raise HTTPException(status_code=404, detail={"code": "job_not_found", "message": f"unknown job {job_id}"})
        return await _attach_detail_points(detail)

    @router.get(
        "/api/admin/v1/jobs/{job_id}/log", dependencies=[Depends(require_admin)], response_model=JobLogReadResponse
    )
    async def admin_get_job_log(
        job_id: str,
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=131_072, ge=1, le=524_288),
    ) -> JobLogReadResponse:
        res = master_store.read_job_log(job_id, offset=offset, limit=limit)
        if res is None:
            raise HTTPException(status_code=404, detail={"code": "job_not_found", "message": f"unknown job {job_id}"})
        content, next_offset, total_bytes, finished = res
        return JobLogReadResponse(
            job_id=job_id,
            offset=offset,
            next_offset=next_offset,
            total_bytes=total_bytes,
            content=content,
            finished=finished,
        )

    @router.post(
        "/api/admin/v1/jobs/{job_id}/cancel", dependencies=[Depends(require_admin)], response_model=JobCancelResponse
    )
    async def admin_cancel_job(
        job_id: str,
        req: JobCancelRequest | None = Body(default=None),
    ) -> JobCancelResponse:
        reason = (req.reason if req is not None else "").strip() or "cancelled by admin"
        row, cancelled = master_store.cancel_job(job_id, reason)
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "job_not_found", "message": f"unknown job {job_id}"})
        if cancelled:
            runtime.enqueue_job_event(row, "cancelled")
            if (
                int(row.get("extra_compile_timeout_s") or 0) > 0
                or int(row.get("extra_replay_timeout_s") or 0) > 0
                or int(row.get("priority") or 0) > 0
            ):
                runtime.notify_all_tiers()
        return JobCancelResponse(
            job_id=job_id,
            status=JobStatus(row["status"]),
            phase=JobPhase(row.get("phase") or JobPhase.CANCELLED.value),
            cancelled=cancelled,
        )

    @router.post(
        "/api/admin/v1/jobs/{job_id}/timeout-boost",
        dependencies=[Depends(require_admin)],
        response_model=JobTimeoutBoostResponse,
    )
    async def admin_timeout_boost_job(job_id: str, req: JobTimeoutBoostRequest) -> JobTimeoutBoostResponse:
        return _apply_timeout_boost_common(job_id, req, source="admin", actor="admin")

    @router.get(
        "/api/admin/v1/policy/timeout-boost",
        dependencies=[Depends(require_admin)],
        response_model=TimeoutBoostPolicyResponse,
    )
    async def admin_get_timeout_boost_policy() -> TimeoutBoostPolicyResponse:
        return runtime.build_timeout_boost_policy_response()

    @router.patch(
        "/api/admin/v1/policy/timeout-boost",
        dependencies=[Depends(require_admin)],
        response_model=TimeoutBoostPolicyResponse,
    )
    async def admin_update_timeout_boost_policy(req: TimeoutBoostPolicyUpdateRequest) -> TimeoutBoostPolicyResponse:
        runtime.update_timeout_boost_config(req)
        return runtime.build_timeout_boost_policy_response()

    @router.post("/api/admin/v1/base-snapshot/refresh", dependencies=[Depends(require_admin)])
    async def admin_refresh_base(req: BaseSnapshotRefreshRequest) -> dict[str, Any]:
        row = runtime.trigger_base_snapshot_build(req.reason)
        return {"job_id": row["job_id"], "status": row["status"], "tier": row["tier"]}

    @router.get("/api/admin/v1/tiers", dependencies=[Depends(require_admin)])
    async def admin_tiers() -> dict[str, Any]:
        return {k: v.model_dump(mode="json") for k, v in runtime.get_all_effective_tiers().items()}

    @router.patch(
        "/api/admin/v1/tiers/{tier}/timeouts",
        dependencies=[Depends(require_admin)],
        response_model=TimeoutBoostPolicyResponse,
    )
    async def admin_update_tier_timeouts(tier: str, req: TierTimeoutUpdateRequest) -> TimeoutBoostPolicyResponse:
        if tier not in cfg.tiers:
            raise HTTPException(
                status_code=404, detail={"code": "tier_not_found", "message": f"unknown tier {tier!r}"}
            )
        runtime.update_tier_timeouts(tier, req)
        return runtime.build_timeout_boost_policy_response()

    @router.delete(
        "/api/admin/v1/tiers/{tier}/timeouts",
        dependencies=[Depends(require_admin)],
        response_model=TimeoutBoostPolicyResponse,
    )
    async def admin_reset_tier_timeouts(tier: str) -> TimeoutBoostPolicyResponse:
        if tier not in cfg.tiers:
            raise HTTPException(
                status_code=404, detail={"code": "tier_not_found", "message": f"unknown tier {tier!r}"}
            )
        runtime.reset_tier_timeouts(tier)
        return runtime.build_timeout_boost_policy_response()

    @router.get(
        "/api/admin/v1/maintenance",
        dependencies=[Depends(require_admin)],
        response_model=MaintenanceStatusResponse,
    )
    async def admin_get_maintenance() -> MaintenanceStatusResponse:
        return master_store.build_maintenance_status()

    @router.patch(
        "/api/admin/v1/maintenance",
        dependencies=[Depends(require_admin)],
        response_model=MaintenanceStatusResponse,
    )
    @router.put(
        "/api/admin/v1/maintenance",
        dependencies=[Depends(require_admin)],
        response_model=MaintenanceStatusResponse,
    )
    async def admin_update_maintenance(req: MaintenanceUpdateRequest) -> MaintenanceStatusResponse:
        was_enabled = master_store.is_maintenance_enabled()
        updated = master_store.set_maintenance_state(
            enabled=req.enabled,
            reject_new_jobs=req.reject_new_jobs,
            reason=req.reason,
        )
        if was_enabled and not updated.enabled:
            runtime.notify_all_tiers()
        return master_store.build_maintenance_status()

    @router.get(
        "/api/admin/v1/storage-telemetry",
        dependencies=[Depends(require_admin)],
        response_model=AdminStorageTelemetryResponse,
    )
    async def admin_storage_telemetry() -> AdminStorageTelemetryResponse:
        return master_store.build_admin_storage_telemetry(cfg)

    @router.get(
        "/api/admin/v1/workload-analytics",
        dependencies=[Depends(require_admin)],
        response_model=AdminWorkloadAnalyticsResponse,
    )
    async def admin_workload_analytics() -> AdminWorkloadAnalyticsResponse:
        return master_store.build_admin_workload_analytics(hours=24)

    return router
