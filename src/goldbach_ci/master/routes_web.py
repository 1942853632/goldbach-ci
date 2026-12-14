"""Pathway 1: Web Control Plane <-> Master (/ci/v4/*) routes."""

from __future__ import annotations

import asyncio
import json
import time

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import JSONResponse
from pydantic import TypeAdapter, ValidationError
from starlette.requests import Request

from ..shared.hashing import sha256_bytes, sha256_text
from ..shared.policy import (
    BUNDLE_LIMITS,
    is_grh_import,
    resolve_statement_imports,
    validate_bundle,
    validate_statement_text,
)
from ..shared.protocol import (
    JobCancelRequest,
    JobCancelResponse,
    JobDetailResponse,
    JobKind,
    JobLogReadResponse,
    JobPhase,
    JobStatus,
    JobSubmitMeta,
    JobSubmitResponse,
    JobTimeoutBoostRequest,
    JobTimeoutBoostResponse,
    TimeoutBoostPolicyResponse,
    normalize_compile_profile,
)
from .db import parse_dt, utc_now
from .db_jobs import PaidDispatchRejected
from .routes_deps import MasterContext, _err
from .scheduler import PROM_JOBS_SUBMITTED


def build_web_router(ctx: MasterContext) -> APIRouter:
    router = APIRouter()
    cfg = ctx.cfg
    master_store = ctx.store
    master_storage = ctx.storage
    master_repo = ctx.repo
    runtime = ctx.runtime
    require_web = ctx.require_web
    _attach_worker_points = ctx.attach_worker_points
    _attach_job_points = ctx.attach_job_points
    _attach_detail_points = ctx.attach_detail_points
    _apply_timeout_boost_common = ctx.apply_timeout_boost
    _list_jobs_filtered = ctx.list_jobs_filtered

    # ── Pathway 1: Web <-> Master (/ci/v4/*) ─────────────────────────

    @router.get("/ci/v4/capabilities", dependencies=[Depends(require_web)])
    async def capabilities(submitter: str = "") -> JSONResponse:
        # The Web submits the grh tier; a fast-lane worker may come online before dispatch.
        tiers = {cfg.grh_tier, "grh"} & cfg.tiers.keys()
        if cfg.standard_fast_lane.enabled and cfg.standard_fast_lane.tier in cfg.tiers:
            tiers.add(cfg.standard_fast_lane.tier)
        seconds = 1800 if "grh" in cfg.tiers and all(
            runtime.verification_limits(tier, submitter, 1800) is not None for tier in tiers
        ) else 0
        return JSONResponse(
            {"verification_extension_seconds": seconds, "verification_priority": True, "paid_verification_protocol": 1},
            headers={"Cache-Control": "no-store"},
        )

    def existing_entitlement_conflict(parsed: JobSubmitMeta, row: dict) -> JSONResponse | None:
        priority = bool(row["verification_priority"])
        extension = int(row["verification_extension_seconds"])
        if parsed.verification_priority != priority:
            code, item = "verification_priority_conflict", "priority"
        elif parsed.verification_extension_seconds != extension:
            code, item = "verification_extension_conflict", "extension"
        else:
            return None
        return JSONResponse(status_code=409, content={
            "code": code,
            "message": f"job_id already has a different verification {item}",
            "details": None,
            "job_id": row["job_id"],
            "verification_extension_seconds": extension,
            "verification_priority": priority,
        })

    def replay_existing_job(parsed: JobSubmitMeta, row: dict) -> JSONResponse:
        if conflict := existing_entitlement_conflict(parsed, row):
            return conflict
        limits = runtime.job_limits(row)
        resp = JobSubmitResponse(
            job_id=row["job_id"],
            verification_extension_seconds=int(row["verification_extension_seconds"]),
            verification_priority=bool(row["verification_priority"]),
            status=JobStatus(row["status"]),
            phase=JobPhase(row.get("phase") or JobPhase.QUEUED.value),
            tier=row["tier"],
            priority=int(row.get("priority") or 0),
            bundle_sha256=row["bundle_sha256"],
            file_count=int(row["file_count"]),
            external_imports=sorted(json.loads(row["external_dag_json"] or "{}").keys()),
            extra_compile_timeout_s=int(row.get("extra_compile_timeout_s") or 0),
            extra_replay_timeout_s=int(row.get("extra_replay_timeout_s") or 0),
            effective_compile_timeout_s=limits.compile_timeout_s,
            effective_replay_timeout_s=limits.replay_timeout_s,
            effective_job_timeout_s=limits.effective_job_timeout_s(),
            parse_ms=row["parse_ms"],
            guard_ms=row["guard_ms"],
            queued_at=parse_dt(row["created_at"]) or utc_now(),
        )
        return JSONResponse(status_code=200, content=resp.model_dump(mode="json"))

    def replay_rejection(rejection: PaidDispatchRejected) -> Response:
        return Response(rejection.body_json, status_code=rejection.status_code, media_type="application/json")

    def record_rejection(job_id: str, response: Response) -> dict | PaidDispatchRejected:
        body = json.loads(response.body)
        body.update(job_id=job_id, paid_dispatch_rejected=True)
        return master_store.record_paid_dispatch_rejection(job_id, response.status_code, json.dumps(body))

    job_id_adapter = TypeAdapter(JobSubmitMeta.model_fields["job_id"].rebuild_annotation())

    @router.post("/ci/v4/paid-jobs", dependencies=[Depends(require_web)])
    @router.post("/ci/v4/jobs", dependencies=[Depends(require_web)])
    async def submit_job(
        request: Request,
        meta: str = Form(...),
        bundle: UploadFile | None = File(default=None),
    ) -> Response:
        paid = request.scope["route"].path == "/ci/v4/paid-jobs"
        t0 = time.monotonic()
        try:
            parsed = JobSubmitMeta.model_validate_json(meta)
        except ValidationError as exc:
            response = _err(422, "invalid_meta_json", f"meta must be valid JobSubmitMeta JSON: {exc}")
            if not paid or any(
                error["type"] == "json_invalid" or error["loc"] == ("job_id",) for error in exc.errors()
            ):
                return response
            try:
                raw_meta = json.loads(meta)
                if not isinstance(raw_meta, dict):
                    return response
                job_id = job_id_adapter.validate_python(raw_meta.get("job_id"), strict=True)
            except (ValueError, RecursionError):
                return response
            if rejection := master_store.get_paid_dispatch_rejection(job_id):
                return replay_rejection(rejection)
            outcome = record_rejection(job_id, response)
            return replay_rejection(outcome) if isinstance(outcome, PaidDispatchRejected) else response
        parse_ms = int((time.monotonic() - t0) * 1000)

        if rejection := master_store.get_paid_dispatch_rejection(parsed.job_id):
            return replay_rejection(rejection)
        try:
            response = await submit_job_inner(parsed, bundle, t0, parse_ms)
        except PaidDispatchRejected as rejection:
            return replay_rejection(rejection)

        if not paid or response.status_code not in (400, 409, 413, 422):
            return response
        if response.status_code == 409 and json.loads(response.body)["code"] != "verification_extension_exceeds_limit":
            return response
        outcome = record_rejection(parsed.job_id, response)
        if isinstance(outcome, PaidDispatchRejected):
            return replay_rejection(outcome)
        return replay_existing_job(parsed, outcome)

    async def submit_job_inner(
        parsed: JobSubmitMeta, bundle: UploadFile | None, t0: float, parse_ms: int,
    ) -> Response:
        extension = parsed.verification_extension_seconds
        # A retry returns the stored job before applying current admission rules.
        if existing := master_store.get_job_row(parsed.job_id):
            return replay_existing_job(parsed, existing)

        if parsed.tier not in cfg.tiers:
            if not (cfg.route_all_to_grh and parsed.tier == "standard" and cfg.grh_tier in cfg.tiers):
                return _err(422, "tier_not_found", f"unknown tier {parsed.tier!r}; configured: {sorted(cfg.tiers)}")
        try:
            norm_compile_profile = normalize_compile_profile(parsed.compile_profile)
        except ValueError as exc:
            return _err(422, "invalid_compile_profile", str(exc))

        if parsed.kind not in (JobKind.VERIFY_PROOF.value, JobKind.REFUTE.value):
            if parsed.verification_priority:
                return _err(422, "verification_priority_not_supported", "verification priority requires a proof replay job")
            if extension:
                return _err(422, "verification_extension_not_supported", "verification extension requires a proof replay job")
        if extension and (parsed.extra_compile_timeout_s or parsed.extra_replay_timeout_s):
            return _err(422, "conflicting_timeout_boost", "verification extension cannot be combined with submit-time timeout boost")

        # Optional maintenance ingress rejection: HTTP 422 triggers immediate user-visible rejection in goldbach-web
        maint = master_store.get_maintenance_state()
        if maint.enabled and maint.reject_new_jobs:
            msg = maint.reason.strip() or "CI is currently under scheduled maintenance; please retry shortly."
            return _err(422, "maintenance_mode", msg)

        # Verify statement integrity & static guardrails
        if sha256_text(parsed.frozen_statement) != parsed.statement_sha256.lower():
            return _err(422, "statement_sha256_mismatch", "frozen_statement SHA-256 does not match statement_sha256")
        stmt_viols = validate_statement_text(parsed.frozen_statement)
        if stmt_viols:
            return _err(422, "static_guard_failed", "statement failed static guard", [v.to_dict() for v in stmt_viols])

        bundle_key: str | None = None
        bundle_sha: str | None = None
        file_count = 0
        total_source_bytes = 0
        submission_dag: dict[str, list[str]] = {}
        external_dag: dict[str, list[str]] = {}
        ext_hashes: dict[str, str] = {}
        uses_grh = any(is_grh_import(imp) for imp in parsed.statement_imports)
        has_community_deps = False
        snap = master_repo.snapshot
        target_main_sha = snap.main_sha

        if parsed.kind == "check_statement":
            stmt_res = resolve_statement_imports(parsed.statement_imports, snap.community_graph)
            if not stmt_res.ok:
                if snap.main_sha is None and all(v.code == "unknown_external_import" for v in stmt_res.violations):
                    return _err(
                        503,
                        "repo_unavailable",
                        "proof repository snapshot is not yet ready; retry shortly",
                        [v.to_dict() for v in stmt_res.violations],
                    )
                return _err(
                    422,
                    "static_guard_failed",
                    f"statement_imports failed static guard ({len(stmt_res.violations)} violation(s))",
                    [v.to_dict() for v in stmt_res.violations],
                )
            external_dag = stmt_res.external_dag
            ext_hashes = {mod: snap.module_sha256[mod] for mod in external_dag if mod in snap.module_sha256}
            uses_grh = stmt_res.uses_grh
            has_community_deps = stmt_res.has_community_deps
        elif parsed.kind in ("verify_proof", "refute"):
            if bundle is None:
                return _err(422, "missing_bundle", f"kind={parsed.kind} requires a .tar.gz bundle file")
            archive_limit = BUNDLE_LIMITS[parsed.bundle_profile].max_archive_bytes
            raw_archive = await bundle.read(archive_limit + 1)
            if len(raw_archive) > archive_limit:
                return _err(413, "archive_too_large", f"bundle exceeds {archive_limit} bytes")
            actual_sha = sha256_bytes(raw_archive)
            if parsed.bundle_sha256 and actual_sha != parsed.bundle_sha256.lower():
                return _err(422, "bundle_sha256_mismatch", f"expected {parsed.bundle_sha256}, got {actual_sha}")

            guard = await asyncio.to_thread(
                validate_bundle,
                raw_archive,
                expected_module=parsed.module,
                expected_entry_file=parsed.entry_file,
                main_community_graph=snap.community_graph,
                bundle_profile=parsed.bundle_profile,
            )
            if not guard.ok:
                if snap.main_sha is None and all(v.code == "unknown_external_import" for v in guard.violations):
                    return _err(
                        503,
                        "repo_unavailable",
                        "proof repository snapshot is not yet ready; retry shortly",
                        [v.to_dict() for v in guard.violations],
                    )
                return _err(
                    422,
                    "static_guard_failed",
                    f"bundle failed static guard ({len(guard.violations)} violation(s))",
                    [v.to_dict() for v in guard.violations],
                )
            bundle_sha = actual_sha
            bundle_key = f"bundles/{parsed.job_id}/{actual_sha}.tar.gz"
            file_count = len(guard.files or {})
            total_source_bytes = sum(len(raw) for raw in (guard.files or {}).values())
            submission_dag = guard.submission_dag or {}
            external_dag = dict(guard.external_dag or {})
            uses_grh = uses_grh or guard.uses_grh
            if parsed.statement_imports:
                stmt_res = resolve_statement_imports(parsed.statement_imports, snap.community_graph)
                if not stmt_res.ok:
                    if snap.main_sha is None and all(v.code == "unknown_external_import" for v in stmt_res.violations):
                        return _err(
                            503,
                            "repo_unavailable",
                            "proof repository snapshot is not yet ready; retry shortly",
                            [v.to_dict() for v in stmt_res.violations],
                        )
                    return _err(
                        422,
                        "static_guard_failed",
                        f"statement_imports failed static guard ({len(stmt_res.violations)} violation(s))",
                        [v.to_dict() for v in stmt_res.violations],
                    )
                for mod_k, deps_v in stmt_res.external_dag.items():
                    if mod_k not in external_dag:
                        external_dag[mod_k] = list(deps_v)
                    else:
                        external_dag[mod_k] = list(dict.fromkeys([*external_dag[mod_k], *deps_v]))
                uses_grh = uses_grh or stmt_res.uses_grh
            ext_hashes = {mod: snap.module_sha256[mod] for mod in external_dag if mod in snap.module_sha256}
            has_community_deps = bool(external_dag)

        # Tier routing:
        # 1. check_statement (by actual transitive dependencies):
        #    - Direct or transitive GRH imports (Main/Statements/Lib.*/New.*) -> grh
        #    - Non-GRH community Conjectures.* imports -> standard fast-lane if enabled & online
        #      (exempt from verify_proof's max_external_deps cap because check_statement only loads
        #      cached .oleans and runs `leck goal`), else grh (when route_all_to_grh) or standard
        #    - Pure base imports -> dedicated `statement` tier if configured & online; otherwise
        #      fall back to standard fast-lane (if online) -> grh (when route_all_to_grh) -> standard
        # 2. verify_proof / refute:
        #    - If `standard_fast_lane` is enabled and the submission fits all lightweight criteria
        #      (non-GRH, <=max_files, <=max_source_bytes, <=max_external_deps, non-excluded submitter,
        #      no explicit compile_profile/timeout_boost unless allowed) AND at least one non-draining
        #      worker is online for `standard_fast_lane.tier`, route directly to the fast-lane tier.
        #    - Otherwise, when route_all_to_grh or uses_grh is True, route to grh_tier.
        fl = cfg.standard_fast_lane
        fl_available = fl.enabled and fl.tier in cfg.tiers and master_store.has_online_worker(fl.tier)
        if fl_available and extension:
            fl_available = runtime.has_compatible_worker(fl.tier, bundle_profile=parsed.bundle_profile)
        effective_tier = parsed.tier
        if parsed.kind == "check_statement":
            if uses_grh and not (fl_available and fl.allow_grh) and cfg.grh_tier in cfg.tiers:
                effective_tier = cfg.grh_tier
            elif has_community_deps or uses_grh:
                if fl_available:
                    effective_tier = fl.tier
                elif cfg.route_all_to_grh and cfg.grh_tier in cfg.tiers:
                    effective_tier = cfg.grh_tier
                elif "standard" in cfg.tiers:
                    effective_tier = "standard"
                elif cfg.grh_tier in cfg.tiers:
                    effective_tier = cfg.grh_tier
                else:
                    effective_tier = parsed.tier
            elif cfg.statement_tier in cfg.tiers and master_store.has_online_worker(cfg.statement_tier):
                effective_tier = cfg.statement_tier
            elif fl_available:
                effective_tier = fl.tier
            elif cfg.route_all_to_grh and cfg.grh_tier in cfg.tiers:
                effective_tier = cfg.grh_tier
            elif parsed.tier == cfg.statement_tier and "standard" in cfg.tiers:
                effective_tier = "standard"
            else:
                effective_tier = parsed.tier
        elif (
            parsed.kind in ("verify_proof", "refute")
            and fl_available
            and (fl.allow_grh or not uses_grh)
            and file_count <= fl.max_files
            and total_source_bytes <= fl.max_source_bytes
            and len(external_dag) <= fl.max_external_deps
            and parsed.submitter not in fl.exclude_submitters
            and (fl.allow_compile_profile or norm_compile_profile is None)
            and (
                fl.allow_timeout_boost
                or (parsed.extra_compile_timeout_s == 0 and parsed.extra_replay_timeout_s == 0)
            )
        ):
            effective_tier = fl.tier
        elif (cfg.route_all_to_grh or uses_grh) and cfg.grh_tier in cfg.tiers:
            effective_tier = cfg.grh_tier

        boost_err = runtime.validate_submit_timeout_boost(
            kind=parsed.kind,
            tier=effective_tier,
            extra_compile_timeout_s=parsed.extra_compile_timeout_s,
            extra_replay_timeout_s=parsed.extra_replay_timeout_s,
        )
        if boost_err is not None:
            b_code, b_msg, b_details = boost_err
            return _err(422, b_code, b_msg, b_details or None)

        accepted_limits = runtime.verification_limits(
            effective_tier, parsed.submitter, extension, bundle_profile=parsed.bundle_profile,
        ) if extension else None
        if extension and accepted_limits is None:
            return _err(409, "verification_extension_exceeds_limit", "CI limits cannot reserve 1800s of additional replay and a preparation budget")

        if bundle_key is not None:
            await master_storage.put_bytes(bundle_key, raw_archive)
        if target_main_sha:
            await asyncio.to_thread(master_repo.pin_commit, target_main_sha)

        guard_ms = int((time.monotonic() - t0) * 1000)
        row, created = master_store.create_job(
            job_id=parsed.job_id,
            task_id=parsed.task_id,
            kind=JobKind(parsed.kind),
            tier=effective_tier,
            module=parsed.module,
            entry_file=parsed.entry_file,
            frozen_statement=parsed.frozen_statement,
            statement_sha256=parsed.statement_sha256.lower(),
            statement_imports=parsed.statement_imports,
            submission_dag=submission_dag,
            external_dag=external_dag,
            external_sources_sha256=ext_hashes,
            submitter=parsed.submitter,
            submitter_github_id=parsed.submitter_github_id,
            submitted_at=parsed.submitted_at,
            model=parsed.model,
            harness=parsed.harness,
            harness_version=parsed.harness_version,
            callback_url=parsed.callback_url,
            bundle_key=bundle_key,
            bundle_sha256=bundle_sha,
            file_count=file_count,
            max_attempts=cfg.max_attempts,
            priority=parsed.priority,
            verification_priority=parsed.verification_priority,
            compile_profile=norm_compile_profile,
            bundle_profile=parsed.bundle_profile,
            extra_compile_timeout_s=parsed.extra_compile_timeout_s,
            extra_replay_timeout_s=parsed.extra_replay_timeout_s,
            timeout_boost_reason=parsed.timeout_boost_reason,
            verification_extension_seconds=extension,
            verification_limits_json=accepted_limits.model_dump_json() if accepted_limits else None,
            target_main_sha=target_main_sha,
            parse_ms=parse_ms,
            guard_ms=guard_ms,
        )
        if conflict := existing_entitlement_conflict(parsed, row):
            return conflict
        if created:
            PROM_JOBS_SUBMITTED.labels(tier=effective_tier, kind=parsed.kind).inc()
            if parsed.kind in (JobKind.VERIFY_PROOF.value, JobKind.REFUTE.value) and parsed.task_id:
                superseded_rows = master_store.cancel_superseded_jobs_for_submitter(
                    job_id=parsed.job_id,
                    task_id=parsed.task_id,
                    kind=JobKind(parsed.kind),
                    submitter=parsed.submitter,
                    submitter_github_id=parsed.submitter_github_id,
                    reason=f"superseded_by_new_submission:{parsed.job_id}",
                )
                for srow in superseded_rows:
                    runtime.enqueue_job_event(srow, "cancelled")
            runtime.notify_tier(effective_tier)

        eff_ec = int(row.get("extra_compile_timeout_s") or 0)
        eff_er = int(row.get("extra_replay_timeout_s") or 0)
        eff_lim = runtime.job_limits(row)
        resp = JobSubmitResponse(
            job_id=row["job_id"],
            verification_extension_seconds=int(row["verification_extension_seconds"]),
            verification_priority=bool(row["verification_priority"]),
            status=JobStatus(row["status"]),
            phase=JobPhase(row.get("phase") or JobPhase.QUEUED.value),
            tier=row["tier"],
            priority=int(row.get("priority") or 0),
            uses_grh=uses_grh,
            bundle_sha256=row["bundle_sha256"],
            file_count=int(row["file_count"]),
            external_imports=sorted(json.loads(row["external_dag_json"] or "{}").keys()),
            extra_compile_timeout_s=eff_ec,
            extra_replay_timeout_s=eff_er,
            effective_compile_timeout_s=eff_lim.compile_timeout_s,
            effective_replay_timeout_s=eff_lim.replay_timeout_s,
            effective_job_timeout_s=eff_lim.effective_job_timeout_s(),
            parse_ms=row["parse_ms"],
            guard_ms=row["guard_ms"],
            queued_at=parse_dt(row["created_at"]) or utc_now(),
        )
        return JSONResponse(status_code=202 if created else 200, content=resp.model_dump(mode="json"))

    @router.get("/ci/v4/policy/timeout-boost", dependencies=[Depends(require_web)], response_model=TimeoutBoostPolicyResponse)
    async def web_timeout_boost_policy() -> TimeoutBoostPolicyResponse:
        return runtime.build_timeout_boost_policy_response()

    @router.get("/ci/v4/jobs/{job_id}", dependencies=[Depends(require_web)], response_model=JobDetailResponse)
    async def web_get_job(job_id: str) -> JobDetailResponse:
        detail = master_store.get_job_detail(job_id)
        if detail is None:
            raise HTTPException(status_code=404, detail={"code": "job_not_found", "message": f"unknown job {job_id}"})
        limits = runtime.job_limits(master_store.get_job_row(job_id))
        return detail.model_copy(
            update={
                "effective_compile_timeout_s": limits.compile_timeout_s,
                "effective_replay_timeout_s": limits.replay_timeout_s,
                "effective_job_timeout_s": limits.effective_job_timeout_s(),
            }
        )

    @router.post(
        "/ci/v4/jobs/{job_id}/timeout-boost",
        dependencies=[Depends(require_web)],
        response_model=JobTimeoutBoostResponse,
    )
    async def web_timeout_boost_job(job_id: str, req: JobTimeoutBoostRequest) -> JobTimeoutBoostResponse:
        return _apply_timeout_boost_common(job_id, req, source="web", actor="goldbach-web")

    @router.get("/ci/v4/jobs/{job_id}/log", dependencies=[Depends(require_web)], response_model=JobLogReadResponse)
    async def web_get_job_log(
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

    @router.post("/ci/v4/jobs/{job_id}/cancel", dependencies=[Depends(require_web)], response_model=JobCancelResponse)
    async def web_cancel_job(
        job_id: str,
        req: JobCancelRequest | None = Body(default=None),
    ) -> JobCancelResponse:
        reason = (req.reason if req is not None else "").strip() or "cancelled"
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


    return router
