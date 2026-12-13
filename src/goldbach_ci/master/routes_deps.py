"""Shared dependencies, auth guards, and helper context for Master API routers."""

from __future__ import annotations

import hmac
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Header, HTTPException
from fastapi.responses import JSONResponse

from ..shared.config import MasterConfig
from ..shared.protocol import (
    ErrorResponse,
    JobDetailResponse,
    JobListResponse,
    JobPhase,
    JobStatus,
    JobTimeoutBoostRequest,
    JobTimeoutBoostResponse,
    WorkerJwtClaims,
    WorkerView,
)
from .db import MasterStore, utc_now
from .git_repo import ProofRepoManager
from .jwt_auth import JwtAuthError, verify_worker_jwt
from .scheduler import MasterRuntime
from .storage import StorageBackend

LOG = logging.getLogger("goldbach_ci.master")

_URL_QUERY_RE = re.compile(r"(https?://[^\s'\"<>?]+)\?[^\s'\"<>]+")
_VALID_JOB_SORTS = {"created_desc", "created_asc", "points_desc", "points_asc"}


def _redact_log_urls(text: str) -> str:
    return _URL_QUERY_RE.sub(r"\1?<redacted>", text) if text else ""


def _extract_bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401, detail={"code": "missing_bearer", "message": "Authorization: Bearer required"}
        )
    return authorization[7:].strip()


def _err(status_code: int, code: str, message: str, details: Any = None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=ErrorResponse(code=code, message=message, details=details).model_dump(mode="json"),
    )


def _normalize_iso_utc(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    s = raw.strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class MasterContext:
    """Shared runtime state, auth guards, and cross-router helpers for a Master app instance."""

    def __init__(
        self,
        cfg: MasterConfig,
        store: MasterStore,
        storage: StorageBackend,
        repo: ProofRepoManager,
        runtime: MasterRuntime,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.storage = storage
        self.repo = repo
        self.runtime = runtime

    def require_web(self, authorization: str | None = Header(default=None)) -> None:
        tok = _extract_bearer(authorization)
        if not self.cfg.web_ingest_token or not hmac.compare_digest(tok, self.cfg.web_ingest_token):
            raise HTTPException(status_code=401, detail={"code": "invalid_web_token", "message": "Invalid Web token"})

    def require_admin(self, authorization: str | None = Header(default=None)) -> None:
        tok = _extract_bearer(authorization)
        if not self.cfg.admin_token or not hmac.compare_digest(tok, self.cfg.admin_token):
            raise HTTPException(
                status_code=401, detail={"code": "invalid_admin_token", "message": "Invalid Admin token"}
            )

    def require_worker(self, authorization: str | None = Header(default=None)) -> WorkerJwtClaims:
        tok = _extract_bearer(authorization)
        try:
            return verify_worker_jwt(tok, self.cfg.jwt_secret)
        except JwtAuthError as exc:
            raise HTTPException(status_code=401, detail={"code": "invalid_worker_jwt", "message": str(exc)}) from exc

    async def attach_worker_points(self, views: list[WorkerView]) -> list[WorkerView]:
        tids = [v.active_job_task_id for v in views if v.active_job_task_id]
        if not tids:
            return views
        pts_map = await self.runtime.resolve_task_points(tids)
        return [
            v.model_copy(update={"active_job_points": pts_map.get(v.active_job_task_id)})
            if v.active_job_task_id and v.active_job_task_id in pts_map
            else v
            for v in views
        ]

    async def attach_job_points(self, resp: JobListResponse) -> JobListResponse:
        tids = [j.task_id for j in resp.items if j.task_id]
        if not tids:
            return resp
        pts_map = await self.runtime.resolve_task_points(tids)
        return resp.model_copy(
            update={
                "items": [
                    j.model_copy(update={"task_points": pts_map.get(j.task_id)}) if j.task_id in pts_map else j
                    for j in resp.items
                ]
            }
        )

    async def attach_detail_points(self, detail: JobDetailResponse) -> JobDetailResponse:
        limits = self.runtime.effective_limits(
            detail.tier,
            None,
            None,
            submitter=detail.submitter,
            extra_compile_timeout_s=detail.extra_compile_timeout_s,
            extra_replay_timeout_s=detail.extra_replay_timeout_s,
            verification_extension_seconds=detail.verification_extension_seconds,
        )
        upd: dict[str, Any] = {
            "effective_compile_timeout_s": limits.compile_timeout_s,
            "effective_replay_timeout_s": limits.replay_timeout_s,
            "effective_job_timeout_s": limits.effective_job_timeout_s(),
        }
        if detail.task_id:
            pts_map = await self.runtime.resolve_task_points([detail.task_id])
            if detail.task_id in pts_map:
                upd["task_points"] = pts_map[detail.task_id]
        return detail.model_copy(update=upd)

    def apply_timeout_boost(
        self,
        job_id: str,
        req: JobTimeoutBoostRequest,
        *,
        source: str,
        actor: str,
    ) -> JobTimeoutBoostResponse:
        if req.extra_compile_timeout_s is not None and req.add_compile_timeout_s > 0:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "invalid_timeout_boost",
                    "message": "specify either add_compile_timeout_s or extra_compile_timeout_s, not both",
                },
            )
        if req.extra_replay_timeout_s is not None and req.add_replay_timeout_s > 0:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "invalid_timeout_boost",
                    "message": "specify either add_replay_timeout_s or extra_replay_timeout_s, not both",
                },
            )
        pol = self.runtime.get_timeout_boost_config()
        if source != "admin" and not pol.enabled:
            raise HTTPException(
                status_code=422,
                detail={"code": "timeout_boost_disabled", "message": "timeout boost is currently disabled by CI policy"},
            )
        existing = self.store.get_job_row(job_id)
        if existing is None:
            raise HTTPException(status_code=404, detail={"code": "job_not_found", "message": f"unknown job {job_id}"})

        tier = str(existing["tier"])
        max_ec, max_er = self.runtime.tier_timeout_boost_bounds(tier, pol)
        row, applied, idem_replay, err_code, err_msg = self.store.apply_job_timeout_boost(
            job_id=job_id,
            source=source,
            actor=actor,
            add_compile_timeout_s=req.add_compile_timeout_s,
            add_replay_timeout_s=req.add_replay_timeout_s,
            extra_compile_timeout_s=req.extra_compile_timeout_s,
            extra_replay_timeout_s=req.extra_replay_timeout_s,
            reason=req.reason,
            idempotency_key=req.idempotency_key,
            max_extra_compile_s=max_ec,
            max_extra_replay_s=max_er,
        )
        if err_code is not None or row is None:
            status_code = (
                404
                if err_code == "job_not_found"
                else 409
                if err_code in ("job_already_terminal", "compile_phase_already_passed")
                else 422
            )
            raise HTTPException(status_code=status_code, detail={"code": err_code, "message": err_msg})

        limits = self.runtime.effective_limits(
            row["tier"],
            None,
            None,
            submitter=str(row.get("submitter") or ""),
            extra_compile_timeout_s=int(row.get("extra_compile_timeout_s") or 0),
            extra_replay_timeout_s=int(row.get("extra_replay_timeout_s") or 0),
            verification_extension_seconds=int(row["verification_extension_seconds"]),
        )
        return JobTimeoutBoostResponse(
            job_id=row["job_id"],
            status=JobStatus(row["status"]),
            phase=JobPhase(row.get("phase") or JobPhase.QUEUED.value),
            applied=applied,
            idempotent_replay=idem_replay,
            extra_compile_timeout_s=int(row.get("extra_compile_timeout_s") or 0),
            extra_replay_timeout_s=int(row.get("extra_replay_timeout_s") or 0),
            effective_compile_timeout_s=limits.compile_timeout_s,
            effective_replay_timeout_s=limits.replay_timeout_s,
            effective_job_timeout_s=limits.effective_job_timeout_s(),
            timeout_boost_reason=str(row.get("timeout_boost_reason") or ""),
        )

    async def list_jobs_filtered(
        self,
        *,
        status: str | None,
        kind: str | None,
        tier: str | None,
        worker_id: str | None,
        submitter: str | None,
        task_id: str | None,
        q: str | None,
        since_hours: float | None,
        created_after: str | None,
        created_before: str | None,
        sort: str,
        page: int | None,
        page_size: int | None,
        limit: int,
        offset: int,
    ) -> JobListResponse:
        eff_limit = page_size if page_size is not None else limit
        eff_offset = ((page - 1) * eff_limit) if page is not None else offset
        eff_sort = sort if sort in _VALID_JOB_SORTS else "created_desc"
        eff_after = _normalize_iso_utc(created_after)
        if eff_after is None and since_hours is not None and since_hours > 0:
            eff_after = (utc_now() - timedelta(hours=since_hours)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        eff_before = _normalize_iso_utc(created_before)
        pts_lookup: dict[str, int] | None = None
        if eff_sort in ("points_desc", "points_asc"):
            pts_lookup = await self.runtime.get_known_task_points()
        res = self.store.list_jobs(
            status=status,
            kind=kind,
            tier=tier,
            worker_id=worker_id,
            submitter=submitter,
            task_id=task_id,
            q=q,
            created_after=eff_after,
            created_before=eff_before,
            sort=eff_sort,
            points_lookup=pts_lookup,
            limit=eff_limit,
            offset=eff_offset,
        )
        return await self.attach_job_points(res)
