"""Job lifecycle, leasing, timeout boosts, logs, and query views for MasterStore."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from ..shared.protocol import (
    TERMINAL_JOB_STATUSES,
    ArchiveStatus,
    BundleProfile,
    JobDetailResponse,
    JobKind,
    JobListResponse,
    JobMetrics,
    JobPhase,
    JobStatus,
    JobSummaryView,
    ProofManifest,
    TimeoutBoostAuditEntry,
    Verdict,
)
from .db_schema import (
    _worker_supports_statement_goal,
    parse_dt,
    utc_iso,
    utc_now,
)


class PaidDispatchRejected(Exception):
    def __init__(self, status_code: int, body_json: str) -> None:
        super().__init__(status_code, body_json)
        self.status_code = status_code
        self.body_json = body_json


class JobsMixin:
    # ── jobs ──────────────────────────────────────────────────────────

    def _paid_dispatch_rejection(self, job_id: str) -> PaidDispatchRejected | None:
        row = self._conn.execute(
            "SELECT status_code, body_json FROM paid_dispatch_rejections WHERE job_id = ?", (job_id,),
        ).fetchone()
        return PaidDispatchRejected(row["status_code"], row["body_json"]) if row else None

    def get_paid_dispatch_rejection(self, job_id: str) -> PaidDispatchRejected | None:
        with self._lock:
            return self._paid_dispatch_rejection(job_id)

    def record_paid_dispatch_rejection(
        self, job_id: str, status_code: int, body_json: str,
    ) -> dict[str, Any] | PaidDispatchRejected:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            job = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if job is not None:
                return dict(job)
            if rejection := self._paid_dispatch_rejection(job_id):
                return rejection
            self._conn.execute(
                "INSERT INTO paid_dispatch_rejections (job_id, status_code, body_json) VALUES (?, ?, ?)",
                (job_id, status_code, body_json),
            )
            self._conn.commit()
            return PaidDispatchRejected(status_code, body_json)

    def create_job(
        self,
        *,
        job_id: str,
        task_id: str,
        kind: JobKind,
        tier: str,
        module: str,
        entry_file: str | None,
        frozen_statement: str,
        statement_sha256: str,
        statement_imports: list[str],
        submission_dag: dict[str, list[str]],
        external_dag: dict[str, list[str]],
        external_sources_sha256: dict[str, str],
        submitter: str,
        submitter_github_id: int | None,
        submitted_at: datetime,
        model: str,
        harness: str,
        harness_version: str,
        callback_url: str | None,
        bundle_key: str | None,
        bundle_sha256: str | None,
        file_count: int,
        max_attempts: int = 2,
        target_main_sha: str | None = None,
        priority: int = 0,
        verification_priority: bool = False,
        compile_profile: str | None = None,
        bundle_profile: BundleProfile = BundleProfile.STANDARD,
        extra_compile_timeout_s: int = 0,
        extra_replay_timeout_s: int = 0,
        timeout_boost_reason: str = "",
        verification_extension_seconds: int = 0,
        verification_limits_json: str | None = None,
        parse_ms: int | None = None,
        guard_ms: int | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Insert a new job idempotently. Returns (row_dict, created_bool)."""
        now_iso = utc_iso()
        log_path = str((self.logs_dir / "jobs" / f"{job_id}.log").resolve())
        eff_priority = max(int(verification_priority), min(10, int(priority)))
        extra_c = max(0, int(extra_compile_timeout_s))
        extra_r = max(0, int(extra_replay_timeout_s))
        boost_reason = (timeout_boost_reason or "").strip()[:256]
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            existing = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if existing is not None:
                return dict(existing), False
            if rejection := self._paid_dispatch_rejection(job_id):
                raise rejection
            self._conn.execute(
                """
                INSERT INTO jobs (
                    job_id, task_id, kind, tier, priority, verification_priority, compile_profile, bundle_profile,
                    extra_compile_timeout_s, extra_replay_timeout_s, timeout_boost_reason, verification_extension_seconds,
                    verification_limits_json, module, entry_file,
                    frozen_statement, statement_sha256, statement_imports_json,
                    submission_dag_json, external_dag_json, external_sources_sha256_json,
                    submitter, submitter_github_id, submitted_at,
                    model, harness, harness_version, callback_url,
                    bundle_key, bundle_sha256, file_count, target_main_sha, parse_ms, guard_ms,
                    status, phase, phase_detail, phase_updated_at, attempt, max_attempts, log_path, created_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, '', ?, 0, ?, ?, ?
                )
                """,
                (
                    job_id,
                    task_id,
                    kind.value,
                    tier,
                    eff_priority,
                    verification_priority,
                    compile_profile,
                    bundle_profile.value,
                    extra_c,
                    extra_r,
                    boost_reason,
                    verification_extension_seconds,
                    verification_limits_json,
                    module,
                    entry_file,
                    frozen_statement,
                    statement_sha256,
                    json.dumps(statement_imports),
                    json.dumps(submission_dag),
                    json.dumps(external_dag),
                    json.dumps(external_sources_sha256),
                    submitter,
                    submitter_github_id,
                    utc_iso(submitted_at),
                    model,
                    harness,
                    harness_version,
                    callback_url,
                    bundle_key,
                    bundle_sha256,
                    file_count,
                    target_main_sha,
                    parse_ms,
                    guard_ms,
                    JobStatus.QUEUED.value,
                    JobPhase.QUEUED.value,
                    now_iso,
                    max_attempts,
                    log_path,
                    now_iso,
                ),
            )
            if extra_c > 0 or extra_r > 0:
                self._conn.execute(
                    """
                    INSERT INTO job_timeout_boosts (
                        job_id, actor, source, delta_compile_timeout_s, delta_replay_timeout_s,
                        total_extra_compile_timeout_s, total_extra_replay_timeout_s,
                        reason, idempotency_key, created_at
                    ) VALUES (?, ?, 'submit', ?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        job_id,
                        submitter,
                        extra_c,
                        extra_r,
                        extra_c,
                        extra_r,
                        boost_reason,
                        now_iso,
                    ),
                )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(row), True

    def count_active_boosted_jobs(self) -> tuple[int, int]:
        """Return (running_boosted, queued_boosted) counts excluding official goldbach-assembly."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT status, COUNT(*) AS cnt FROM jobs
                WHERE status IN ('running', 'queued')
                  AND (extra_compile_timeout_s > 0 OR extra_replay_timeout_s > 0)
                  AND submitter != 'goldbach-assembly'
                GROUP BY status
                """
            ).fetchall()
            counts = {str(r["status"]): int(r["cnt"]) for r in rows}
            return counts.get("running", 0), counts.get("queued", 0)

    def list_job_timeout_boosts(self, job_id: str) -> list[TimeoutBoostAuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM job_timeout_boosts WHERE job_id = ? ORDER BY id ASC",
                (job_id,),
            ).fetchall()
        out: list[TimeoutBoostAuditEntry] = []
        for r in rows:
            src = str(r["source"] or "admin")
            if src not in ("submit", "web", "admin"):
                src = "admin"
            out.append(
                TimeoutBoostAuditEntry(
                    id=int(r["id"]),
                    job_id=str(r["job_id"]),
                    actor=str(r["actor"] or ""),
                    source=src,  # type: ignore[arg-type]
                    delta_compile_timeout_s=int(r["delta_compile_timeout_s"]),
                    delta_replay_timeout_s=int(r["delta_replay_timeout_s"]),
                    total_extra_compile_timeout_s=int(r["total_extra_compile_timeout_s"]),
                    total_extra_replay_timeout_s=int(r["total_extra_replay_timeout_s"]),
                    reason=str(r["reason"] or ""),
                    idempotency_key=r["idempotency_key"],
                    created_at=parse_dt(r["created_at"]) or utc_now(),
                )
            )
        return out

    def apply_job_timeout_boost(
        self,
        *,
        job_id: str,
        source: str,
        actor: str,
        add_compile_timeout_s: int = 0,
        add_replay_timeout_s: int = 0,
        extra_compile_timeout_s: int | None = None,
        extra_replay_timeout_s: int | None = None,
        reason: str = "",
        idempotency_key: str | None = None,
        max_extra_compile_s: int = 28800,
        max_extra_replay_s: int = 28800,
    ) -> tuple[dict[str, Any] | None, bool, bool, str | None, str]:
        """Atomically extend/update per-job compile & replay timeout boost.

        Returns `(job_row, applied, idempotent_replay, error_code, error_message)`.
        """
        clean_idem = (idempotency_key or "").strip()[:128] or None
        clean_reason = (reason or "").strip()[:256]
        now_iso = utc_iso()
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return None, False, False, "job_not_found", f"unknown job {job_id}"

            if clean_idem:
                dup = self._conn.execute(
                    "SELECT id FROM job_timeout_boosts WHERE job_id = ? AND idempotency_key = ?",
                    (job_id, clean_idem),
                ).fetchone()
                if dup is not None:
                    return dict(row), False, True, None, ""

            status = JobStatus(row["status"])
            if status in TERMINAL_JOB_STATUSES:
                return (
                    dict(row),
                    False,
                    False,
                    "job_already_terminal",
                    f"job {job_id} is already in terminal status {status.value}",
                )

            if row["kind"] not in (JobKind.VERIFY_PROOF.value, JobKind.REFUTE.value):
                return (
                    dict(row),
                    False,
                    False,
                    "timeout_boost_not_supported",
                    f"timeout boost is only supported for verify_proof/refute jobs (got {row['kind']})",
                )

            old_c = int(row["extra_compile_timeout_s"] or 0)
            old_r = int(row["extra_replay_timeout_s"] or 0)
            new_c = extra_compile_timeout_s if extra_compile_timeout_s is not None else old_c + add_compile_timeout_s
            new_r = extra_replay_timeout_s if extra_replay_timeout_s is not None else old_r + add_replay_timeout_s
            if new_c < 0 or new_r < 0:
                return dict(row), False, False, "invalid_timeout_boost", "timeout boost cannot be negative"

            delta_c = new_c - old_c
            delta_r = new_r - old_r
            if status == JobStatus.RUNNING and (delta_c < 0 or delta_r < 0):
                return (
                    dict(row),
                    False,
                    False,
                    "timeout_boost_cannot_shrink",
                    "cannot shrink timeout boost on an already running job",
                )

            phase = str(row["phase"] or "")
            if status == JobStatus.RUNNING and delta_c > 0 and phase in (JobPhase.COMPILED.value, JobPhase.REPLAYING.value):
                return (
                    dict(row),
                    False,
                    False,
                    "compile_phase_already_passed",
                    f"cannot add compile timeout while job is already in phase {phase}",
                )

            if new_c > max_extra_compile_s:
                return (
                    dict(row),
                    False,
                    False,
                    "timeout_boost_exceeds_limit",
                    f"extra_compile_timeout_s={new_c}s exceeds tier maximum extra {max_extra_compile_s}s",
                )
            if new_r > max_extra_replay_s:
                return (
                    dict(row),
                    False,
                    False,
                    "timeout_boost_exceeds_limit",
                    f"extra_replay_timeout_s={new_r}s exceeds tier maximum extra {max_extra_replay_s}s",
                )

            if delta_c == 0 and delta_r == 0 and not clean_idem:
                return dict(row), False, False, None, ""

            merged_reason = clean_reason or str(row["timeout_boost_reason"] or "")
            self._conn.execute(
                """
                UPDATE jobs
                SET extra_compile_timeout_s = ?, extra_replay_timeout_s = ?, timeout_boost_reason = ?
                WHERE job_id = ?
                """,
                (new_c, new_r, merged_reason, job_id),
            )
            self._conn.execute(
                """
                INSERT INTO job_timeout_boosts (
                    job_id, actor, source, delta_compile_timeout_s, delta_replay_timeout_s,
                    total_extra_compile_timeout_s, total_extra_replay_timeout_s,
                    reason, idempotency_key, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    actor[:128],
                    source,
                    delta_c,
                    delta_r,
                    new_c,
                    new_r,
                    clean_reason,
                    clean_idem,
                    now_iso,
                ),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(updated), True, False, None, ""

    def get_job_row(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(row) if row else None

    def list_active_pinned_shas(self) -> set[str]:
        """Return distinct `target_main_sha` values still referenced by non-terminal jobs."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT target_main_sha FROM jobs "
                "WHERE status IN ('queued', 'running') "
                "AND target_main_sha IS NOT NULL AND target_main_sha != ''"
            ).fetchall()
            return {str(r["target_main_sha"]) for r in rows}

    def freeze_legacy_verification_limits(self, build_limits: Callable[[dict[str, Any]], str | None]) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            rows = self._conn.execute(
                "SELECT * FROM jobs WHERE verification_extension_seconds > 0 "
                "AND verification_limits_json IS NULL AND status IN ('queued', 'running')"
            ).fetchall()
            self._conn.executemany(
                "UPDATE jobs SET verification_limits_json = ? WHERE job_id = ?",
                [(limits, row["job_id"]) for row in rows if (limits := build_limits(dict(row))) is not None],
            )
            self._conn.commit()

    def lease_next_job(
        self,
        *,
        worker_id: str,
        tier: str,
        base_snapshot_id: str | None,
        lease_timeout_s: int,
        max_concurrent_boosted_global: int = 0,
        max_concurrent_boosted_per_submitter: int = 0,
        max_concurrent_priority_global: int = 0,
        max_concurrent_priority_per_submitter: int = 0,
        supports_bundle_profiles: bool = False,
        supports_pre_replay_timeout: bool = False,
        worker_jti: str | None = None,
    ) -> dict[str, Any] | None:
        """Atomically claim the next queued job matching this worker's tier.

        Priority: base snapshot > official goldbach-assembly > descending numeric priority > normal.
        Paid jobs have a priority floor of 1 and follow explicit jobs at the same priority.
        When boosted or priority concurrency limits are configured, temporarily throttled jobs
        are skipped without head-of-line blocking normal jobs behind them.
        """
        now_ts = time.time()
        now_iso = utc_iso()
        with self._lock:
            # Global maintenance mode freezes all new job leases cluster-wide
            if self.is_maintenance_enabled():
                return None

            # Check worker drain state & version capability first
            wrow = self._conn.execute(
                "SELECT drain_requested, worker_version, leck_version, jti, tier, status, last_heartbeat_at "
                "FROM workers WHERE worker_id = ?",
                (worker_id,),
            ).fetchone()
            if wrow and wrow["drain_requested"]:
                return None

            can_run_stmt = (
                _worker_supports_statement_goal(wrow["worker_version"], wrow["leck_version"])
                if wrow is not None
                else True
            )

            match_profile = "" if supports_bundle_profiles else "AND bundle_profile = 'standard' "
            if not (
                supports_pre_replay_timeout and worker_jti is not None and wrow is not None
                and wrow["jti"] == worker_jti and wrow["tier"] == tier and wrow["status"] == "online"
                and now_ts - wrow["last_heartbeat_at"] < lease_timeout_s
            ):
                match_profile += "AND verification_extension_seconds = 0 "
            else:
                match_profile += "AND (verification_extension_seconds = 0 OR verification_limits_json IS NOT NULL) "
            priority_order = (
                "priority DESC, verification_priority ASC, created_at ASC, "
                "CASE WHEN verification_priority = 1 THEN rowid END ASC"
            )
            target_snap = self.get_kv("target_base_snapshot_id")
            if target_snap and base_snapshot_id != target_snap:
                # Only allow claiming build_base_snapshot until synced with target snapshot
                candidates = self._conn.execute(
                    "SELECT * FROM jobs WHERE status = 'queued' AND tier = ? AND kind = 'build_base_snapshot' "
                    f"{match_profile}ORDER BY created_at ASC LIMIT 1",
                    (tier,),
                ).fetchall()
            else:
                candidates = self._conn.execute(
                    "SELECT * FROM jobs WHERE status = 'queued' AND tier = ? "
                    "AND (? OR kind != 'check_statement') "
                    f"{match_profile}ORDER BY CASE "
                    "WHEN kind = 'build_base_snapshot' THEN 0 "
                    "WHEN submitter = 'goldbach-assembly' THEN 1 "
                    f"ELSE 2 END, {priority_order} LIMIT 64",
                    (tier, can_run_stmt),
                ).fetchall()
            if not candidates:
                return None

            def _submitter_key(r: sqlite3.Row) -> str:
                if r["submitter_github_id"] is not None:
                    return f"gh:{int(r['submitter_github_id'])}"
                return f"sub:{str(r['submitter'] or '').strip().lower()}"

            enforce_boost_quota = max_concurrent_boosted_global > 0 or max_concurrent_boosted_per_submitter > 0
            running_boosted_global = 0
            running_boosted_by_sub: dict[str, int] = {}
            if enforce_boost_quota:
                brows = self._conn.execute(
                    """
                    SELECT submitter, submitter_github_id FROM jobs
                    WHERE status = 'running'
                      AND (extra_compile_timeout_s > 0 OR extra_replay_timeout_s > 0)
                      AND submitter != 'goldbach-assembly'
                    """
                ).fetchall()
                running_boosted_global = len(brows)
                for br in brows:
                    k = _submitter_key(br)
                    running_boosted_by_sub[k] = running_boosted_by_sub.get(k, 0) + 1

            enforce_prio_quota = max_concurrent_priority_global > 0 or max_concurrent_priority_per_submitter > 0
            running_prio_global = 0
            running_prio_by_sub: dict[str, int] = {}
            if enforce_prio_quota:
                prows = self._conn.execute(
                    """
                    SELECT submitter, submitter_github_id FROM jobs
                    WHERE status = 'running'
                      AND priority > 0
                      AND kind IN ('verify_proof', 'refute')
                      AND submitter != 'goldbach-assembly'
                    """
                ).fetchall()
                running_prio_global = len(prows)
                for pr in prows:
                    k = _submitter_key(pr)
                    running_prio_by_sub[k] = running_prio_by_sub.get(k, 0) + 1

            def _pick_candidate(pool: list[sqlite3.Row]) -> sqlite3.Row | None:
                for cand in pool:
                    is_user_boosted = (
                        cand["kind"] != JobKind.BUILD_BASE_SNAPSHOT.value
                        and str(cand["submitter"] or "") != "goldbach-assembly"
                        and (int(cand["extra_compile_timeout_s"] or 0) > 0 or int(cand["extra_replay_timeout_s"] or 0) > 0)
                    )
                    if enforce_boost_quota and is_user_boosted:
                        if max_concurrent_boosted_global > 0 and running_boosted_global >= max_concurrent_boosted_global:
                            continue
                        if max_concurrent_boosted_per_submitter > 0:
                            sk = _submitter_key(cand)
                            if running_boosted_by_sub.get(sk, 0) >= max_concurrent_boosted_per_submitter:
                                continue
                    is_user_priority = (
                        cand["kind"] in (JobKind.VERIFY_PROOF.value, JobKind.REFUTE.value)
                        and str(cand["submitter"] or "") != "goldbach-assembly"
                        and int(cand["priority"] or 0) > 0
                    )
                    if enforce_prio_quota and is_user_priority:
                        if max_concurrent_priority_global > 0 and running_prio_global >= max_concurrent_priority_global:
                            continue
                        if max_concurrent_priority_per_submitter > 0:
                            sk = _submitter_key(cand)
                            if running_prio_by_sub.get(sk, 0) >= max_concurrent_priority_per_submitter:
                                continue
                    return cand
                return None

            row = _pick_candidate(candidates)
            if row is None and enforce_prio_quota and not (target_snap and base_snapshot_id != target_snap):
                # Prevent head-of-line starvation when >64 queued priority jobs are throttled by quota:
                # 1) First consider quota-exempt check_statement jobs and unthrottled submitters' priority > 0 jobs
                #    (when global priority quota is not saturated).
                stmt_clause = "" if can_run_stmt else "AND kind != 'check_statement' "
                global_prio_full = (
                    max_concurrent_priority_global > 0
                    and running_prio_global >= max_concurrent_priority_global
                )
                if not global_prio_full and max_concurrent_priority_per_submitter > 0:
                    excl_parts: list[str] = []
                    excl_params: list[Any] = [tier]
                    throttled_gh = [
                        int(k[3:])
                        for k, cnt in running_prio_by_sub.items()
                        if k.startswith("gh:") and cnt >= max_concurrent_priority_per_submitter
                    ]
                    throttled_sub = [
                        k[4:]
                        for k, cnt in running_prio_by_sub.items()
                        if k.startswith("sub:") and cnt >= max_concurrent_priority_per_submitter
                    ]
                    if throttled_gh:
                        ph = ",".join("?" for _ in throttled_gh)
                        excl_parts.append(f"(submitter_github_id IS NOT NULL AND submitter_github_id IN ({ph}))")
                        excl_params.extend(throttled_gh)
                    if throttled_sub:
                        ph = ",".join("?" for _ in throttled_sub)
                        excl_parts.append(
                            f"(submitter_github_id IS NULL AND LOWER(TRIM(COALESCE(submitter, ''))) IN ({ph}))"
                        )
                        excl_params.extend(throttled_sub)
                    unthrottled_clause = f"AND NOT ({' OR '.join(excl_parts)}) " if excl_parts else ""
                    if can_run_stmt:
                        prio_filter = f"(kind = 'check_statement' OR (priority > 0 {unthrottled_clause}))"
                    else:
                        prio_filter = f"(kind != 'check_statement' AND priority > 0 {unthrottled_clause})"
                    prio_fallback = self._conn.execute(
                        f"SELECT * FROM jobs WHERE status = 'queued' AND tier = ? AND {prio_filter} "
                        f"{match_profile}ORDER BY {priority_order} LIMIT 64",
                        tuple(excl_params),
                    ).fetchall()
                    row = _pick_candidate(prio_fallback)
                elif can_run_stmt:
                    stmt_fallback = self._conn.execute(
                        "SELECT * FROM jobs WHERE status = 'queued' AND tier = ? AND kind = 'check_statement' "
                        f"{match_profile}ORDER BY {priority_order} LIMIT 64",
                        (tier,),
                    ).fetchall()
                    row = _pick_candidate(stmt_fallback)

                # 2) Finally fall back to normal (priority = 0) jobs.
                if row is None:
                    fallback_candidates = self._conn.execute(
                        f"SELECT * FROM jobs WHERE status = 'queued' AND tier = ? AND priority = 0 {stmt_clause}"
                        f"{match_profile}ORDER BY created_at ASC LIMIT 64",
                        (tier,),
                    ).fetchall()
                    row = _pick_candidate(fallback_candidates)
            if row is None:
                return None

            lease_token = uuid.uuid4().hex
            new_attempt = int(row["attempt"]) + 1
            lease_exp = now_ts + lease_timeout_s
            has_ext_deps = bool(row["external_dag_json"] and row["external_dag_json"] != "{}")
            init_phase = {
                JobKind.CHECK_STATEMENT.value: (
                    JobPhase.FETCHING_CACHE.value if has_ext_deps else JobPhase.CHECKING_STATEMENT.value
                ),
                JobKind.BUILD_BASE_SNAPSHOT.value: JobPhase.BUILDING_BASE.value,
            }.get(row["kind"], JobPhase.FETCHING_BUNDLE.value)
            log_attempt_base_bytes = 0
            if new_attempt > 1 and row["log_path"]:
                log_file = Path(row["log_path"])
                if log_file.is_file():
                    prev_size = log_file.stat().st_size
                    if prev_size > 0:
                        banner = (
                            f"\n=== Retry attempt {new_attempt} leased by {worker_id} at {now_iso} ===\n"
                        ).encode()
                        with log_file.open("ab") as fh:
                            fh.write(banner)
                        log_attempt_base_bytes = prev_size + len(banner)

            self._conn.execute(
                """
                UPDATE jobs
                SET status = 'running', phase = ?, phase_detail = '', phase_updated_at = ?,
                    attempt = ?, worker_id = ?, lease_token = ?,
                    lease_expires_at = ?, started_at = COALESCE(started_at, ?),
                    log_attempt_base_bytes = ?,
                    log_bytes = MAX(log_bytes, ?)
                WHERE job_id = ? AND status = 'queued'
                """,
                (
                    init_phase,
                    now_iso,
                    new_attempt,
                    worker_id,
                    lease_token,
                    lease_exp,
                    now_iso,
                    log_attempt_base_bytes,
                    log_attempt_base_bytes,
                    row["job_id"],
                ),
            )
            self._conn.execute(
                "UPDATE workers SET active_job_id = ?, active_stage = ?, active_progress = '' WHERE worker_id = ?",
                (row["job_id"], init_phase, worker_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (row["job_id"],)).fetchone()
            return dict(updated)

    def update_job_phase(
        self,
        *,
        job_id: str,
        worker_id: str,
        lease_token: str,
        phase: JobPhase,
        detail: str = "",
        lease_timeout_s: int = 60,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Validate active lease, record fine-grained execution phase, and extend lease."""
        now_ts = time.time()
        now_iso = utc_iso()
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return None, "job_not_found"
            if row["lease_token"] != lease_token or row["worker_id"] != worker_id:
                return None, "invalid_or_stale_lease"
            if row["status"] != JobStatus.RUNNING.value:
                return None, "job_not_running"

            compiled_at = now_iso if phase == JobPhase.COMPILED else row["compiled_at"]
            self._conn.execute(
                """
                UPDATE jobs
                SET phase = ?, phase_detail = ?, phase_updated_at = ?,
                    compiled_at = ?, lease_expires_at = ?
                WHERE job_id = ?
                """,
                (phase.value, detail[:512], now_iso, compiled_at, now_ts + lease_timeout_s, job_id),
            )
            self._conn.execute(
                "UPDATE workers SET active_stage = ?, active_progress = ? WHERE worker_id = ? AND active_job_id = ?",
                (phase.value, detail[:512], worker_id, job_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(updated), None

    def cancel_job(self, job_id: str, reason: str) -> tuple[dict[str, Any] | None, bool]:
        now_iso = utc_iso()
        clean_reason = (reason or "").strip() or "cancelled"
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return None, False
            if JobStatus(row["status"]) in TERMINAL_JOB_STATUSES:
                return dict(row), False
            log_bytes = int(row["log_bytes"] or 0)
            log_path_raw = row["log_path"]
            if log_path_raw:
                try:
                    log_file = Path(log_path_raw)
                    log_file.parent.mkdir(parents=True, exist_ok=True)
                    line = f"[{now_iso}] [CANCEL] {clean_reason[:4096]}\n".encode()
                    with log_file.open("ab") as fh:
                        fh.write(line)
                    log_bytes = log_file.stat().st_size
                except OSError:
                    pass
            self._conn.execute(
                """
                UPDATE jobs
                SET status = 'cancelled', phase = 'cancelled', phase_detail = ?, phase_updated_at = ?,
                    diagnostic = ?, log_bytes = ?, finished_at = ?, lease_expires_at = NULL
                WHERE job_id = ?
                """,
                (clean_reason[:512], now_iso, clean_reason[:4096], log_bytes, now_iso, job_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(updated), True

    def cancel_superseded_jobs_for_submitter(
        self,
        *,
        job_id: str,
        task_id: str,
        kind: JobKind,
        submitter: str,
        submitter_github_id: int | None = None,
        reason: str = "superseded_by_new_submission",
    ) -> list[dict[str, Any]]:
        """Cancel older active (queued/running) jobs for the exact same (submitter, task_id, kind).

        Strictly scoped to the same submitter so different users racing on the same task can
        never interrupt each other.
        """
        if kind not in (JobKind.VERIFY_PROOF, JobKind.REFUTE) or not task_id.strip():
            return []
        clean_sub = (submitter or "").strip()
        if submitter_github_id is not None:
            user_clause = "submitter_github_id = ?"
            user_param: Any = int(submitter_github_id)
        elif clean_sub and clean_sub.lower() not in ("contributor", "anonymous", "unknown"):
            user_clause = "LOWER(submitter) = LOWER(?)"
            user_param = clean_sub
        else:
            return []

        now_iso = utc_iso()
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT job_id FROM jobs
                WHERE task_id = ? AND kind = ? AND job_id != ?
                  AND status IN ('queued', 'running')
                  AND {user_clause}
                """,
                (task_id, kind.value, job_id, user_param),
            ).fetchall()
            if not rows:
                return []
            target_ids = [str(r["job_id"]) for r in rows]
            placeholders = ",".join("?" for _ in target_ids)
            self._conn.execute(
                f"""
                UPDATE jobs
                SET status = 'cancelled', phase = 'cancelled', phase_detail = ?, phase_updated_at = ?,
                    diagnostic = ?, finished_at = ?, lease_expires_at = NULL
                WHERE job_id IN ({placeholders}) AND status IN ('queued', 'running')
                """,
                (reason[:512], now_iso, reason[:4096], now_iso, *target_ids),
            )
            self._conn.commit()
            updated = self._conn.execute(
                f"SELECT * FROM jobs WHERE job_id IN ({placeholders})",
                target_ids,
            ).fetchall()
            return [dict(r) for r in updated if r["status"] == JobStatus.CANCELLED.value]

    def cancel_competing_jobs_for_task(
        self,
        *,
        winner_job_id: str,
        task_id: str,
        reason: str = "task_already_resolved",
    ) -> list[dict[str, Any]]:
        """Cancel all other active proof/refutation jobs for task_id once a proof is ACCEPTED."""
        if not task_id.strip():
            return []
        now_iso = utc_iso()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT job_id FROM jobs
                WHERE task_id = ? AND kind IN ('verify_proof', 'refute')
                  AND job_id != ? AND status IN ('queued', 'running')
                """,
                (task_id, winner_job_id),
            ).fetchall()
            if not rows:
                return []
            target_ids = [str(r["job_id"]) for r in rows]
            placeholders = ",".join("?" for _ in target_ids)
            self._conn.execute(
                f"""
                UPDATE jobs
                SET status = 'cancelled', phase = 'cancelled', phase_detail = ?, phase_updated_at = ?,
                    diagnostic = ?, finished_at = ?, lease_expires_at = NULL
                WHERE job_id IN ({placeholders}) AND status IN ('queued', 'running')
                """,
                (reason[:512], now_iso, reason[:4096], now_iso, *target_ids),
            )
            self._conn.commit()
            updated = self._conn.execute(
                f"SELECT * FROM jobs WHERE job_id IN ({placeholders})",
                target_ids,
            ).fetchall()
            return [dict(r) for r in updated if r["status"] == JobStatus.CANCELLED.value]

    def record_job_result(
        self,
        *,
        job_id: str,
        worker_id: str,
        lease_token: str,
        verdict: Verdict,
        error_code: str | None,
        diagnostic: str,
        manifest: ProofManifest | None,
        metrics: JobMetrics,
    ) -> tuple[dict[str, Any] | None, str | None, bool]:
        """Validate lease_token and finalize a job. Returns (job_row, error_message, transitioned)."""
        now_iso = utc_iso()
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return None, "job_not_found", False
            if row["lease_token"] != lease_token or row["worker_id"] != worker_id:
                return None, "invalid_or_stale_lease", False
            if JobStatus(row["status"]) in TERMINAL_JOB_STATUSES:
                # Already finalized or cancelled while running: clear active worker slot without regressing status.
                self._conn.execute(
                    "UPDATE workers SET active_job_id = CASE WHEN active_job_id = ? THEN NULL ELSE active_job_id END, "
                    "active_stage = CASE WHEN active_job_id = ? THEN '' ELSE active_stage END, "
                    "active_progress = CASE WHEN active_job_id = ? THEN '' ELSE active_progress END "
                    "WHERE worker_id = ?",
                    (job_id, job_id, job_id, worker_id),
                )
                self._conn.commit()
                return dict(row), None, False

            # Special guard: dep_compile_oom on standard -> do not wrongly reject user proof; mark error
            new_status = {
                Verdict.ACCEPTED: JobStatus.ACCEPTED,
                Verdict.REJECTED: JobStatus.REJECTED,
                Verdict.ERROR: JobStatus.ERROR,
            }[verdict]
            kind = JobKind(row["kind"])
            archive_status = (
                ArchiveStatus.PENDING
                if (verdict == Verdict.ACCEPTED and kind in (JobKind.VERIFY_PROOF, JobKind.REFUTE))
                else ArchiveStatus.NONE
            )

            self._conn.execute(
                """
                UPDATE jobs
                SET status = ?, phase = 'completed', phase_detail = ?, phase_updated_at = ?,
                    verdict = ?, error_code = ?, diagnostic = ?,
                    manifest_json = ?, archive_status = ?, finished_at = ?, lease_expires_at = NULL
                WHERE job_id = ?
                """,
                (
                    new_status.value,
                    error_code or verdict.value,
                    now_iso,
                    verdict.value,
                    error_code,
                    diagnostic[:4096],
                    manifest.model_dump_json() if manifest else None,
                    archive_status.value,
                    now_iso,
                    job_id,
                ),
            )
            self._conn.execute(
                """
                INSERT OR REPLACE INTO job_metrics (
                    job_id, attempt, worker_id, tier, verdict,
                    queue_wait_ms, guard_ms, cache_fetch_ms, dep_compile_ms, compile_ms, leck_replay_ms,
                    total_ms, file_count, olean_total_mb, peak_mem_mb, peak_ram_mb, peak_swap_mb,
                    cache_hits, cache_misses, dep_rebuilt_count, observed_sandbox_cpu_usec,
                    compile_modules_total, compile_modules_done, compile_bytes_total, compile_bytes_done,
                    compile_completion_ratio, compile_backoff_steps, compile_final_profile,
                    replay_modules_total, replay_modules_done, replay_bytes_total, replay_bytes_done,
                    replay_completion_ratio, replay_backoff_steps, replay_final_profile,
                    failure_phase, recorded_at
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?
                )
                """,
                (
                    job_id,
                    int(row["attempt"]),
                    worker_id,
                    row["tier"],
                    verdict.value,
                    metrics.queue_wait_ms,
                    row["guard_ms"] if row["guard_ms"] is not None else (metrics.guard_ms or 0),
                    metrics.cache_fetch_ms,
                    metrics.dep_compile_ms,
                    metrics.compile_ms,
                    metrics.leck_replay_ms,
                    metrics.total_ms,
                    metrics.file_count or int(row["file_count"]),
                    metrics.olean_total_mb,
                    metrics.peak_mem_mb,
                    metrics.peak_ram_mb,
                    metrics.peak_swap_mb,
                    metrics.cache_hits,
                    metrics.cache_misses,
                    metrics.dep_rebuilt_count,
                    metrics.observed_sandbox_cpu_usec,
                    metrics.compile_modules_total,
                    metrics.compile_modules_done,
                    metrics.compile_bytes_total,
                    metrics.compile_bytes_done,
                    metrics.compile_completion_ratio,
                    metrics.compile_backoff_steps,
                    metrics.compile_final_profile,
                    metrics.replay_modules_total,
                    metrics.replay_modules_done,
                    metrics.replay_bytes_total,
                    metrics.replay_bytes_done,
                    metrics.replay_completion_ratio,
                    metrics.replay_backoff_steps,
                    metrics.replay_final_profile,
                    metrics.failure_phase,
                    now_iso,
                ),
            )
            if verdict == Verdict.ACCEPTED:
                self._conn.execute(
                    "UPDATE workers SET jobs_completed = jobs_completed + 1, "
                    "active_job_id = CASE WHEN active_job_id = ? THEN NULL ELSE active_job_id END, "
                    "active_stage = '', active_progress = '' WHERE worker_id = ?",
                    (job_id, worker_id),
                )
            else:
                self._conn.execute(
                    "UPDATE workers SET jobs_failed = jobs_failed + 1, "
                    "active_job_id = CASE WHEN active_job_id = ? THEN NULL ELSE active_job_id END, "
                    "active_stage = '', active_progress = '' WHERE worker_id = ?",
                    (job_id, worker_id),
                )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(updated), None, True

    def extend_active_leases(self, grace_seconds: float) -> int:
        """Extend lease_expires_at for all running jobs and refresh online worker heartbeats.

        Called on Master startup and whenever the reaper detects a Master-side event-loop stall,
        so healthy workers are never falsely reaped because Master itself paused or restarted.
        """
        if grace_seconds <= 0:
            return 0
        now_ts = time.time()
        min_exp = now_ts + grace_seconds
        with self._lock:
            cur = self._conn.execute(
                "UPDATE jobs SET lease_expires_at = MAX(COALESCE(lease_expires_at, ?), ?) WHERE status = 'running'",
                (min_exp, min_exp),
            )
            self._conn.execute(
                "UPDATE workers SET last_heartbeat_at = MAX(last_heartbeat_at, ?) WHERE status != 'offline'",
                (now_ts,),
            )
            self._conn.commit()
            return int(cur.rowcount)

    def reap_expired_leases(self, lease_timeout_s: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Mark stale workers offline and recover expired running leases.

        Returns (requeued_jobs, failed_jobs).
        """
        now_ts = time.time()
        now_iso = utc_iso()
        requeued: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        with self._lock:
            self._conn.execute(
                "UPDATE workers SET status = 'offline', active_job_id = NULL, active_stage = '', active_progress = '' "
                "WHERE status != 'offline' AND last_heartbeat_at < ?",
                (now_ts - lease_timeout_s,),
            )
            expired_rows = self._conn.execute(
                "SELECT * FROM jobs WHERE status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?",
                (now_ts,),
            ).fetchall()
            for row in expired_rows:
                if int(row["attempt"]) < int(row["max_attempts"]):
                    self._conn.execute(
                        "UPDATE jobs SET status = 'queued', phase = 'queued', phase_detail = '', "
                        "phase_updated_at = ?, compiled_at = NULL, worker_id = NULL, lease_token = NULL, "
                        "lease_expires_at = NULL WHERE job_id = ?",
                        (now_iso, row["job_id"]),
                    )
                    requeued.append(dict(row))
                else:
                    self._conn.execute(
                        "UPDATE jobs SET status = 'error', phase = 'completed', phase_detail = 'worker_lease_expired', "
                        "phase_updated_at = ?, verdict = 'error', error_code = 'worker_lease_expired', "
                        "diagnostic = 'Worker disconnected repeatedly and exceeded max_attempts', "
                        "finished_at = ?, lease_expires_at = NULL WHERE job_id = ?",
                        (now_iso, now_iso, row["job_id"]),
                    )
                    updated = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (row["job_id"],)).fetchone()
                    failed.append(dict(updated))
            self._conn.commit()
        return requeued, failed

    # ── logs ──────────────────────────────────────────────────────────

    def append_job_log(
        self,
        *,
        job_id: str,
        worker_id: str,
        lease_token: str,
        offset: int,
        chunk: str,
        max_bytes: int,
    ) -> tuple[int, bool, str | None]:
        with self._lock:
            row = self._conn.execute(
                "SELECT worker_id, lease_token, log_path, log_bytes, log_attempt_base_bytes FROM jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is None:
                return 0, False, "job_not_found"
            if row["lease_token"] != lease_token or row["worker_id"] != worker_id:
                return 0, False, "invalid_or_stale_lease"
            log_file = Path(row["log_path"])
            log_file.parent.mkdir(parents=True, exist_ok=True)
            current_size = log_file.stat().st_size if log_file.is_file() else 0
            attempt_base = int(row["log_attempt_base_bytes"] or 0)
            if attempt_base < 0 or attempt_base > current_size:
                attempt_base = 0
            if current_size >= max_bytes:
                return max(0, current_size - attempt_base), True, None
            data = chunk.encode("utf-8")
            # Idempotent offset handling relative to the current attempt's base offset in the shared log file.
            effective_offset = attempt_base + max(0, offset)
            if effective_offset < current_size:
                overlap = current_size - effective_offset
                data = data[overlap:]
            if not data:
                return max(0, current_size - attempt_base), False, None
            truncated = False
            if current_size + len(data) > max_bytes:
                data = data[: max_bytes - current_size]
                truncated = True
            with log_file.open("ab") as fh:
                fh.write(data)
            new_size = current_size + len(data)
            self._conn.execute("UPDATE jobs SET log_bytes = ? WHERE job_id = ?", (new_size, job_id))
            self._conn.commit()
            return max(0, new_size - attempt_base), truncated, None

    def read_job_log(self, job_id: str, offset: int = 0, limit: int = 131_072) -> tuple[str, int, int, bool] | None:
        row = self.get_job_row(job_id)
        if row is None:
            return None
        finished = JobStatus(row["status"]) in TERMINAL_JOB_STATUSES
        log_file = Path(row["log_path"]) if row.get("log_path") else None
        if not log_file or not log_file.is_file():
            return "", 0, 0, finished
        total = log_file.stat().st_size
        start = min(max(0, offset), total)
        with log_file.open("rb") as fh:
            fh.seek(start)
            raw = fh.read(max(1, min(limit, 512 * 1024)))
        return raw.decode("utf-8", errors="replace"), start + len(raw), total, finished

    # ── views & summaries ─────────────────────────────────────────────

    def _row_to_summary(self, r: sqlite3.Row | dict[str, Any]) -> JobSummaryView:
        raw_phase = r["phase"] if "phase" in r.keys() and r["phase"] else JobPhase.QUEUED.value
        return JobSummaryView(
            job_id=r["job_id"],
            task_id=r["task_id"],
            kind=JobKind(r["kind"]),
            tier=r["tier"],
            priority=int(r["priority"] or 0) if "priority" in r.keys() else 0,
            compile_profile=r["compile_profile"] if "compile_profile" in r.keys() else None,
            extra_compile_timeout_s=int(r["extra_compile_timeout_s"] or 0) if "extra_compile_timeout_s" in r.keys() else 0,
            extra_replay_timeout_s=int(r["extra_replay_timeout_s"] or 0) if "extra_replay_timeout_s" in r.keys() else 0,
            module=r["module"],
            submitter=r["submitter"],
            status=JobStatus(r["status"]),
            phase=JobPhase(raw_phase),
            phase_detail=r["phase_detail"] or "",
            phase_updated_at=parse_dt(r["phase_updated_at"]),
            compiled_at=parse_dt(r["compiled_at"]),
            verdict=Verdict(r["verdict"]) if r["verdict"] else None,
            error_code=r["error_code"],
            worker_id=r["worker_id"],
            attempt=int(r["attempt"]),
            file_count=int(r["file_count"]),
            archive_status=ArchiveStatus(r["archive_status"]),
            archive_pr_url=r["archive_pr_url"],
            created_at=parse_dt(r["created_at"]) or utc_now(),
            started_at=parse_dt(r["started_at"]),
            finished_at=parse_dt(r["finished_at"]),
        )

    def get_job_detail(self, job_id: str) -> JobDetailResponse | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if r is None:
                return None
            mrow = self._conn.execute(
                "SELECT * FROM job_metrics WHERE job_id = ? ORDER BY attempt DESC LIMIT 1", (job_id,)
            ).fetchone()
        summary = self._row_to_summary(r)
        metrics = (
            JobMetrics(
                queue_wait_ms=int(mrow["queue_wait_ms"]),
                guard_ms=r["guard_ms"],
                cache_fetch_ms=int(mrow["cache_fetch_ms"]),
                dep_compile_ms=int(mrow["dep_compile_ms"]),
                compile_ms=int(mrow["compile_ms"]),
                leck_replay_ms=int(mrow["leck_replay_ms"]),
                total_ms=int(mrow["total_ms"]),
                file_count=int(mrow["file_count"]),
                olean_total_mb=float(mrow["olean_total_mb"]),
                peak_mem_mb=float(mrow["peak_mem_mb"]),
                peak_ram_mb=mrow["peak_ram_mb"],
                peak_swap_mb=mrow["peak_swap_mb"],
                cache_hits=int(mrow["cache_hits"]),
                cache_misses=int(mrow["cache_misses"]),
                dep_rebuilt_count=int(mrow["dep_rebuilt_count"]),
                observed_sandbox_cpu_usec=mrow["observed_sandbox_cpu_usec"],
                compile_modules_total=mrow["compile_modules_total"],
                compile_modules_done=mrow["compile_modules_done"],
                compile_bytes_total=mrow["compile_bytes_total"],
                compile_bytes_done=mrow["compile_bytes_done"],
                compile_completion_ratio=mrow["compile_completion_ratio"],
                compile_backoff_steps=mrow["compile_backoff_steps"],
                compile_final_profile=mrow["compile_final_profile"],
                replay_modules_total=mrow["replay_modules_total"],
                replay_modules_done=mrow["replay_modules_done"],
                replay_bytes_total=mrow["replay_bytes_total"],
                replay_bytes_done=mrow["replay_bytes_done"],
                replay_completion_ratio=mrow["replay_completion_ratio"],
                replay_backoff_steps=mrow["replay_backoff_steps"],
                replay_final_profile=mrow["replay_final_profile"],
                failure_phase=mrow["failure_phase"],
            )
            if mrow
            else None
        )
        manifest = ProofManifest.model_validate_json(r["manifest_json"]) if r["manifest_json"] else None
        boost_history = self.list_job_timeout_boosts(job_id)
        return JobDetailResponse(
            **summary.model_dump(),
            entry_file=r["entry_file"],
            frozen_statement=r["frozen_statement"],
            statement_sha256=r["statement_sha256"],
            submitter_github_id=r["submitter_github_id"],
            submitted_at=parse_dt(r["submitted_at"]) or summary.created_at,
            model=r["model"],
            harness=r["harness"],
            harness_version=r["harness_version"],
            bundle_sha256=r["bundle_sha256"],
            diagnostic=r["diagnostic"],
            log_bytes=int(r["log_bytes"]),
            timeout_boost_reason=str(r["timeout_boost_reason"] or "") if "timeout_boost_reason" in r.keys() else "",
            verification_extension_seconds=int(r["verification_extension_seconds"]),
            timeout_boost_history=boost_history,
            parse_ms=r["parse_ms"],
            guard_ms=r["guard_ms"],
            manifest=manifest,
            metrics=metrics,
            archive_commit_sha=r["archive_commit_sha"],
            archive_error=r["archive_error"],
            submission_dag=json.loads(r["submission_dag_json"] or "{}"),
            external_dag=json.loads(r["external_dag_json"] or "{}"),
        )

    def list_jobs(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        tier: str | None = None,
        worker_id: str | None = None,
        submitter: str | None = None,
        task_id: str | None = None,
        q: str | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        sort: str = "created_desc",
        points_lookup: dict[str, int] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> JobListResponse:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if tier:
            clauses.append("tier = ?")
            params.append(tier)
        if worker_id:
            clauses.append("worker_id = ?")
            params.append(worker_id)
        if submitter:
            clauses.append("submitter = ?")
            params.append(submitter)
        if task_id:
            clauses.append("task_id = ?")
            params.append(task_id)
        if q and q.strip():
            like = f"%{q.strip()}%"
            clauses.append("(job_id LIKE ? OR task_id LIKE ? OR module LIKE ? OR submitter LIKE ? OR worker_id LIKE ?)")
            params.extend([like, like, like, like, like])
        if created_after:
            clauses.append("created_at >= ?")
            params.append(created_after)
        if created_before:
            clauses.append("created_at <= ?")
            params.append(created_before)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        eff_limit = max(1, min(limit, 200))
        eff_offset = max(0, offset)
        with self._lock:
            total = int(self._conn.execute(f"SELECT COUNT(*) FROM jobs {where}", params).fetchone()[0])
            if sort in ("points_desc", "points_asc") and points_lookup is not None:
                # Cap in-memory sort scan to newest 5000 matching jobs for bounded latency;
                # rows arrive in created_at DESC so Python's stable sort breaks point ties by newest first.
                raw_rows = self._conn.execute(
                    f"SELECT * FROM jobs {where} ORDER BY created_at DESC LIMIT 5000",
                    params,
                ).fetchall()
                if sort == "points_desc":
                    raw_rows.sort(
                        key=lambda r: (
                            (0, -points_lookup[r["task_id"]]) if r["task_id"] in points_lookup else (1, 0)
                        )
                    )
                else:
                    raw_rows.sort(
                        key=lambda r: (
                            (0, points_lookup[r["task_id"]]) if r["task_id"] in points_lookup else (1, 0)
                        )
                    )
                rows = raw_rows[eff_offset : eff_offset + eff_limit]
            else:
                order_sql = "created_at ASC" if sort == "created_asc" else "created_at DESC"
                rows = self._conn.execute(
                    f"SELECT * FROM jobs {where} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                    [*params, eff_limit, eff_offset],
                ).fetchall()
        total_pages = max(1, (total + eff_limit - 1) // eff_limit)
        page = (eff_offset // eff_limit) + 1
        return JobListResponse(
            total=total,
            page=page,
            page_size=eff_limit,
            total_pages=total_pages,
            limit=eff_limit,
            offset=eff_offset,
            items=[self._row_to_summary(r) for r in rows],
        )

