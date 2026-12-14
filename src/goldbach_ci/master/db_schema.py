"""SQLite WAL state store for Goldbach CI Master (5 + 1 clean tables)."""

from __future__ import annotations

import re
import sqlite3
import threading
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..shared.protocol import (
    BaseSnapshotRef,
    HostHistoryPoint,
    MaintenanceState,
    MaintenanceStatusResponse,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS paid_dispatch_rejections (
    job_id      TEXT PRIMARY KEY NOT NULL,
    status_code INTEGER NOT NULL,
    body_json   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id                      TEXT PRIMARY KEY,
    task_id                     TEXT NOT NULL,
    kind                        TEXT NOT NULL,
    tier                        TEXT NOT NULL,
    priority                    INTEGER NOT NULL DEFAULT 0,
    verification_priority       INTEGER NOT NULL DEFAULT 0 CHECK (verification_priority IN (0, 1)),
    compile_profile             TEXT,
    bundle_profile              TEXT NOT NULL DEFAULT 'standard',
    extra_compile_timeout_s     INTEGER NOT NULL DEFAULT 0,
    extra_replay_timeout_s      INTEGER NOT NULL DEFAULT 0,
    timeout_boost_reason        TEXT NOT NULL DEFAULT '',
    verification_extension_seconds INTEGER NOT NULL DEFAULT 0 CHECK (verification_extension_seconds IN (0, 1800)),
    verification_limits_json    TEXT,
    module                      TEXT NOT NULL,
    entry_file                  TEXT,
    frozen_statement            TEXT NOT NULL DEFAULT '',
    statement_sha256            TEXT NOT NULL DEFAULT '',
    statement_imports_json      TEXT NOT NULL DEFAULT '[]',
    submission_dag_json         TEXT NOT NULL DEFAULT '{}',
    external_dag_json           TEXT NOT NULL DEFAULT '{}',
    external_sources_sha256_json TEXT NOT NULL DEFAULT '{}',
    submitter                   TEXT NOT NULL DEFAULT '',
    submitter_github_id         INTEGER,
    submitted_at                TEXT NOT NULL,
    model                       TEXT NOT NULL DEFAULT '',
    harness                     TEXT NOT NULL DEFAULT '',
    harness_version             TEXT NOT NULL DEFAULT '',
    callback_url                TEXT,

    bundle_key                  TEXT,
    bundle_sha256               TEXT,
    file_count                  INTEGER NOT NULL DEFAULT 0,
    target_main_sha             TEXT,
    parse_ms                    INTEGER,
    guard_ms                    INTEGER,

    status                      TEXT NOT NULL,
    phase                       TEXT NOT NULL DEFAULT 'queued',
    phase_detail                TEXT NOT NULL DEFAULT '',
    phase_updated_at            TEXT,
    compiled_at                 TEXT,
    attempt                     INTEGER NOT NULL DEFAULT 0,
    max_attempts                INTEGER NOT NULL DEFAULT 2,
    worker_id                   TEXT,
    lease_token                 TEXT,
    lease_expires_at            REAL,

    verdict                     TEXT,
    error_code                  TEXT,
    diagnostic                  TEXT NOT NULL DEFAULT '',
    log_path                    TEXT,
    log_bytes                   INTEGER NOT NULL DEFAULT 0,
    log_attempt_base_bytes      INTEGER NOT NULL DEFAULT 0,
    manifest_json               TEXT,

    archive_status              TEXT NOT NULL DEFAULT 'none',
    archive_pr_url              TEXT,
    archive_commit_sha          TEXT,
    archive_error               TEXT,

    created_at                  TEXT NOT NULL,
    started_at                  TEXT,
    finished_at                 TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_queue   ON jobs(status, tier, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_lease   ON jobs(status, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_jobs_archive ON jobs(archive_status, finished_at);
CREATE INDEX IF NOT EXISTS idx_jobs_task    ON jobs(task_id, created_at);

CREATE TABLE IF NOT EXISTS job_metrics (
    job_id                   TEXT NOT NULL,
    attempt                  INTEGER NOT NULL,
    worker_id                TEXT NOT NULL,
    tier                     TEXT NOT NULL,
    verdict                  TEXT NOT NULL,
    queue_wait_ms            INTEGER NOT NULL DEFAULT 0,
    guard_ms                 INTEGER NOT NULL DEFAULT 0,
    cache_fetch_ms           INTEGER NOT NULL DEFAULT 0,
    dep_compile_ms           INTEGER NOT NULL DEFAULT 0,
    compile_ms               INTEGER NOT NULL DEFAULT 0,
    leck_replay_ms           INTEGER NOT NULL DEFAULT 0,
    total_ms                 INTEGER NOT NULL DEFAULT 0,
    file_count               INTEGER NOT NULL DEFAULT 0,
    olean_total_mb           REAL NOT NULL DEFAULT 0.0,
    peak_mem_mb              REAL NOT NULL DEFAULT 0.0,
    peak_ram_mb              REAL,
    peak_swap_mb             REAL,
    cache_hits               INTEGER NOT NULL DEFAULT 0,
    cache_misses             INTEGER NOT NULL DEFAULT 0,
    dep_rebuilt_count        INTEGER NOT NULL DEFAULT 0,
    observed_sandbox_cpu_usec INTEGER,
    compile_modules_total    INTEGER,
    compile_modules_done     INTEGER,
    compile_bytes_total      INTEGER,
    compile_bytes_done       INTEGER,
    compile_completion_ratio REAL,
    compile_backoff_steps    INTEGER,
    compile_final_profile    TEXT,
    replay_modules_total     INTEGER,
    replay_modules_done      INTEGER,
    replay_bytes_total       INTEGER,
    replay_bytes_done        INTEGER,
    replay_completion_ratio  REAL,
    replay_backoff_steps     INTEGER,
    replay_final_profile     TEXT,
    failure_phase            TEXT,
    recorded_at              TEXT NOT NULL,
    PRIMARY KEY (job_id, attempt)
);
CREATE INDEX IF NOT EXISTS idx_metrics_recorded ON job_metrics(recorded_at);

CREATE TABLE IF NOT EXISTS workers (
    worker_id           TEXT PRIMARY KEY,
    hostname            TEXT NOT NULL DEFAULT '',
    trust               TEXT NOT NULL,
    tier                TEXT NOT NULL,
    jti                 TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL,
    drain_requested     INTEGER NOT NULL DEFAULT 0,
    lean_version        TEXT NOT NULL DEFAULT '',
    leck_version        TEXT NOT NULL DEFAULT '',
    worker_version      TEXT NOT NULL DEFAULT '',
    zram_used_mb        REAL NOT NULL DEFAULT 0.0,
    zram_total_mb       REAL NOT NULL DEFAULT 0.0,
    zram_phys_mb        REAL NOT NULL DEFAULT 0.0,
    zram_compr_ratio    REAL,
    slice_mem_used_mb   REAL NOT NULL DEFAULT 0.0,
    slice_mem_max_mb    REAL NOT NULL DEFAULT 0.0,
    base_snapshot_id    TEXT,
    cpu_cores           INTEGER NOT NULL DEFAULT 0,
    cpu_pct             REAL NOT NULL DEFAULT 0.0,
    mem_used_mb         INTEGER NOT NULL DEFAULT 0,
    mem_total_mb        INTEGER NOT NULL DEFAULT 0,
    disk_free_gb        REAL NOT NULL DEFAULT 0.0,
    disk_total_gb       REAL NOT NULL DEFAULT 0.0,
    disk_used_gb        REAL NOT NULL DEFAULT 0.0,
    disk_min_free_gb    REAL NOT NULL DEFAULT 0.0,
    cache_total_gb      REAL NOT NULL DEFAULT 0.0,
    cache_max_gb        REAL NOT NULL DEFAULT 0.0,
    cache_low_gb        REAL NOT NULL DEFAULT 0.0,
    cache_small_gb      REAL NOT NULL DEFAULT 0.0,
    cache_small_files   INTEGER NOT NULL DEFAULT 0,
    cache_large_gb      REAL NOT NULL DEFAULT 0.0,
    cache_large_files   INTEGER NOT NULL DEFAULT 0,
    cache_ephemeral_gb  REAL NOT NULL DEFAULT 0.0,
    work_used_gb        REAL NOT NULL DEFAULT 0.0,
    worker_cpu_cores    REAL NOT NULL DEFAULT 0.0,
    worker_mem_mb       REAL NOT NULL DEFAULT 0.0,
    worker_ram_mb       REAL NOT NULL DEFAULT 0.0,
    worker_swap_mb      REAL NOT NULL DEFAULT 0.0,
    worker_peak_mem_mb  REAL NOT NULL DEFAULT 0.0,
    active_sandboxes    INTEGER NOT NULL DEFAULT 0,
    worker_cpu_limit    REAL,
    worker_mem_limit_mb INTEGER,
    worker_swap_limit_mb INTEGER NOT NULL DEFAULT 0,
    active_job_id       TEXT,
    active_stage        TEXT NOT NULL DEFAULT '',
    active_progress     TEXT NOT NULL DEFAULT '',
    jobs_completed      INTEGER NOT NULL DEFAULT 0,
    jobs_failed         INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_at   REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS cache_objects (
    cache_key         TEXT NOT NULL,
    kind              TEXT NOT NULL,
    module            TEXT NOT NULL,
    base_snapshot_id  TEXT NOT NULL DEFAULT '',
    storage_key       TEXT NOT NULL,
    size_bytes        INTEGER NOT NULL,
    sha256            TEXT NOT NULL,
    compression       TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'available',
    hit_count         INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT NOT NULL,
    last_hit_at       TEXT,
    PRIMARY KEY (cache_key, kind)
);
CREATE INDEX IF NOT EXISTS idx_cache_base ON cache_objects(base_snapshot_id, status);

CREATE TABLE IF NOT EXISTS job_cache_artifacts (
    job_id            TEXT NOT NULL,
    cache_key         TEXT NOT NULL,
    kind              TEXT NOT NULL,
    module            TEXT NOT NULL DEFAULT '',
    is_dep_rebuild    INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT NOT NULL,
    PRIMARY KEY (job_id, cache_key, kind)
);
CREATE INDEX IF NOT EXISTS idx_job_cache_artifacts_key ON job_cache_artifacts(cache_key, kind);

CREATE TABLE IF NOT EXISTS cache_evictions (
    seq               INTEGER PRIMARY KEY AUTOINCREMENT,
    cache_key         TEXT NOT NULL,
    kind              TEXT NOT NULL DEFAULT '',
    reason            TEXT NOT NULL DEFAULT 'conflict',
    created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cache_evictions_created ON cache_evictions(created_at);

CREATE TABLE IF NOT EXISTS oss_traffic_hourly (
    bucket_hour       TEXT NOT NULL,
    source_role       TEXT NOT NULL,
    source_id         TEXT NOT NULL,
    category          TEXT NOT NULL,
    get_bytes         INTEGER NOT NULL DEFAULT 0,
    get_ops           INTEGER NOT NULL DEFAULT 0,
    put_bytes         INTEGER NOT NULL DEFAULT 0,
    put_ops           INTEGER NOT NULL DEFAULT 0,
    head_ops          INTEGER NOT NULL DEFAULT 0,
    delete_ops        INTEGER NOT NULL DEFAULT 0,
    local_saved_bytes INTEGER NOT NULL DEFAULT 0,
    local_saved_ops   INTEGER NOT NULL DEFAULT 0,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (bucket_hour, source_role, source_id, category)
);
CREATE INDEX IF NOT EXISTS idx_oss_traffic_hourly_bucket ON oss_traffic_hourly(bucket_hour);

CREATE TABLE IF NOT EXISTS web_outbox (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id          TEXT NOT NULL UNIQUE,
    job_id            TEXT NOT NULL,
    event_type        TEXT NOT NULL,
    target_url        TEXT NOT NULL,
    payload_json      TEXT NOT NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    next_retry_at     REAL NOT NULL,
    delivered_at      TEXT,
    last_error        TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON web_outbox(delivered_at, next_retry_at);

CREATE TABLE IF NOT EXISTS kv_state (
    key               TEXT PRIMARY KEY,
    value             TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_timeout_boosts (
    id                            INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id                        TEXT NOT NULL,
    actor                         TEXT NOT NULL DEFAULT '',
    source                        TEXT NOT NULL DEFAULT 'admin',
    delta_compile_timeout_s       INTEGER NOT NULL DEFAULT 0,
    delta_replay_timeout_s        INTEGER NOT NULL DEFAULT 0,
    total_extra_compile_timeout_s INTEGER NOT NULL DEFAULT 0,
    total_extra_replay_timeout_s  INTEGER NOT NULL DEFAULT 0,
    reason                        TEXT NOT NULL DEFAULT '',
    idempotency_key               TEXT,
    created_at                    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_job_timeout_boosts_job
    ON job_timeout_boosts(job_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_job_timeout_boosts_idem
    ON job_timeout_boosts(job_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND idempotency_key != '';
"""


_SEMVER_RE = re.compile(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")
MIN_STATEMENT_WORKER_VERSION = (4, 2, 6)
MIN_STATEMENT_LECK_VERSION = (0, 4, 0)


def _parse_semver_tuple(raw: str | None) -> tuple[int, int, int] | None:
    if not raw:
        return None
    m = _SEMVER_RE.match(raw)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def _worker_supports_statement_goal(worker_version: str | None, leck_version: str | None) -> bool:
    """Gate `check_statement` jobs so older workers lacking `leck goal` (>= 0.4.0) never false-reject them."""
    wv = _parse_semver_tuple(worker_version)
    if wv is not None and wv < MIN_STATEMENT_WORKER_VERSION:
        return False
    lv = _parse_semver_tuple(leck_version)
    if lv is not None and lv < MIN_STATEMENT_LECK_VERSION:
        return False
    return True


def utc_now() -> datetime:
    return datetime.now(UTC)


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or utc_now()).astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


class _TransactionLock:
    """Re-entrant lock around MasterStore's shared SQLite connection.

    Automatically rolls back any uncommitted transaction when exiting the
    outermost ``with self._lock:`` block (whether due to an exception or an
    early return). Combined with ``isolation_level="IMMEDIATE"``, this prevents
    a transient lock error against an external SQLite writer from leaving a
    dangling DEFERRED transaction that permanently triggers
    ``SQLITE_BUSY_SNAPSHOT`` ("database is locked") on every subsequent write.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._rlock = threading.RLock()
        self._conn = conn
        self._depth = 0

    def __enter__(self) -> _TransactionLock:
        self._rlock.acquire()
        self._depth += 1
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            if self._depth == 1:
                try:
                    if self._conn.in_transaction:
                        self._conn.rollback()
                except sqlite3.Error:
                    pass
        finally:
            self._depth -= 1
            self._rlock.release()


class MasterStoreBase:
    def __init__(self, db_path: Path, logs_dir: Path) -> None:
        self.db_path = db_path
        self.logs_dir = logs_dir
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / "jobs").mkdir(parents=True, exist_ok=True)
        self._host_history: dict[str, deque[HostHistoryPoint]] = {}
        self._host_history_last_ts: dict[str, float] = {}
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
            isolation_level="IMMEDIATE",
        )
        self._conn.row_factory = sqlite3.Row
        self._lock = _TransactionLock(self._conn)
        with self._lock:
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA synchronous = NORMAL;")
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute("PRAGMA busy_timeout = 30000;")
            self._conn.executescript(SCHEMA_SQL)
            self._ensure_columns()
            self._conn.commit()

    def _ensure_columns(self) -> None:
        """Idempotent additive migrations for existing SQLite databases."""
        migrations = [
            ("jobs", "phase", "TEXT NOT NULL DEFAULT 'queued'"),
            ("jobs", "phase_detail", "TEXT NOT NULL DEFAULT ''"),
            ("jobs", "phase_updated_at", "TEXT"),
            ("jobs", "compiled_at", "TEXT"),
            ("jobs", "compile_profile", "TEXT"),
            ("jobs", "bundle_profile", "TEXT NOT NULL DEFAULT 'standard'"),
            ("jobs", "priority", "INTEGER NOT NULL DEFAULT 0"),
            ("jobs", "verification_priority", "INTEGER NOT NULL DEFAULT 0 CHECK (verification_priority IN (0, 1))"),
            ("jobs", "extra_compile_timeout_s", "INTEGER NOT NULL DEFAULT 0"),
            ("jobs", "extra_replay_timeout_s", "INTEGER NOT NULL DEFAULT 0"),
            ("jobs", "timeout_boost_reason", "TEXT NOT NULL DEFAULT ''"),
            (
                "jobs", "verification_extension_seconds",
                "INTEGER NOT NULL DEFAULT 0 CHECK (verification_extension_seconds IN (0, 1800))",
            ),
            ("jobs", "verification_limits_json", "TEXT"),
            ("jobs", "parse_ms", "INTEGER"),
            ("jobs", "guard_ms", "INTEGER"),
            ("jobs", "log_attempt_base_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("job_metrics", "dep_compile_ms", "INTEGER NOT NULL DEFAULT 0"),
            ("job_metrics", "observed_sandbox_cpu_usec", "INTEGER"),
            ("job_metrics", "peak_ram_mb", "REAL"),
            ("job_metrics", "peak_swap_mb", "REAL"),
            ("job_metrics", "compile_modules_total", "INTEGER"),
            ("job_metrics", "compile_modules_done", "INTEGER"),
            ("job_metrics", "compile_bytes_total", "INTEGER"),
            ("job_metrics", "compile_bytes_done", "INTEGER"),
            ("job_metrics", "compile_completion_ratio", "REAL"),
            ("job_metrics", "compile_backoff_steps", "INTEGER"),
            ("job_metrics", "compile_final_profile", "TEXT"),
            ("job_metrics", "replay_modules_total", "INTEGER"),
            ("job_metrics", "replay_modules_done", "INTEGER"),
            ("job_metrics", "replay_bytes_total", "INTEGER"),
            ("job_metrics", "replay_bytes_done", "INTEGER"),
            ("job_metrics", "replay_completion_ratio", "REAL"),
            ("job_metrics", "replay_backoff_steps", "INTEGER"),
            ("job_metrics", "replay_final_profile", "TEXT"),
            ("job_metrics", "failure_phase", "TEXT"),
            ("workers", "hostname", "TEXT NOT NULL DEFAULT ''"),
            ("workers", "worker_cpu_cores", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "worker_mem_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "worker_ram_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "worker_swap_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "worker_peak_mem_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "active_sandboxes", "INTEGER NOT NULL DEFAULT 0"),
            ("workers", "worker_cpu_limit", "REAL"),
            ("workers", "worker_mem_limit_mb", "INTEGER"),
            ("workers", "worker_swap_limit_mb", "INTEGER NOT NULL DEFAULT 0"),
            ("workers", "worker_version", "TEXT NOT NULL DEFAULT ''"),
            ("workers", "zram_used_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "zram_total_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "zram_phys_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "zram_compr_ratio", "REAL"),
            ("workers", "slice_mem_used_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "slice_mem_max_mb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "disk_total_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "disk_used_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "disk_min_free_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "cache_total_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "cache_max_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "cache_low_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "cache_small_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "cache_small_files", "INTEGER NOT NULL DEFAULT 0"),
            ("workers", "cache_large_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "cache_large_files", "INTEGER NOT NULL DEFAULT 0"),
            ("workers", "cache_ephemeral_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("workers", "work_used_gb", "REAL NOT NULL DEFAULT 0.0"),
            ("cache_objects", "compression", "TEXT NOT NULL DEFAULT ''"),
        ]
        added_cache_compression = False
        for table, col, ddl in migrations:
            cols = {r["name"] for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
            if col not in cols:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
                if table == "cache_objects" and col == "compression":
                    added_cache_compression = True
        if added_cache_compression:
            self._conn.execute(
                "UPDATE cache_objects SET compression = 'gzip:1' "
                "WHERE kind = 'leck_record' AND compression = '' AND storage_key LIKE '%.tar.gz'"
            )
            self._conn.execute(
                "UPDATE cache_objects SET compression = 'zstd' "
                "WHERE compression = '' AND storage_key LIKE '%.zst'"
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── kv_state ──────────────────────────────────────────────────────

    def get_kv(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv_state WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else None

    def set_kv(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv_state(key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, value, utc_iso()),
            )
            self._conn.commit()

    def get_target_base_snapshot(self) -> BaseSnapshotRef | None:
        raw = self.get_kv("target_base_snapshot_json")
        if not raw:
            return None
        return BaseSnapshotRef.model_validate_json(raw)

    def set_target_base_snapshot(self, ref: BaseSnapshotRef) -> None:
        self.set_kv("target_base_snapshot_id", ref.snapshot_id)
        self.set_kv("target_base_snapshot_json", ref.model_dump_json())

    # ── Global maintenance / drain switch ─────────────────────────────

    _MAINTENANCE_KV_KEY = "maintenance_mode"

    def get_maintenance_state(self) -> MaintenanceState:
        raw = self.get_kv(self._MAINTENANCE_KV_KEY)
        if not raw:
            return MaintenanceState()
        try:
            return MaintenanceState.model_validate_json(raw)
        except Exception:
            return MaintenanceState()

    def is_maintenance_enabled(self) -> bool:
        return self.get_maintenance_state().enabled

    def set_maintenance_state(
        self,
        *,
        enabled: bool | None = None,
        reject_new_jobs: bool | None = None,
        reason: str | None = None,
    ) -> MaintenanceState:
        with self._lock:
            cur = self.get_maintenance_state()
            next_enabled = cur.enabled if enabled is None else bool(enabled)
            if reject_new_jobs is not None:
                next_reject = bool(reject_new_jobs) and next_enabled
            else:
                next_reject = cur.reject_new_jobs if next_enabled else False
            next_reason = cur.reason if reason is None else reason.strip()
            updated = MaintenanceState(
                enabled=next_enabled,
                reject_new_jobs=next_reject,
                reason=next_reason,
                updated_at=utc_now(),
            )
            self.set_kv(self._MAINTENANCE_KV_KEY, updated.model_dump_json())
            return updated

    def count_active_jobs(self) -> tuple[int, int]:
        """Return `(jobs_running, jobs_queued)` across all tiers."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM jobs WHERE status IN ('running', 'queued') GROUP BY status"
            ).fetchall()
            counts = {str(r["status"]): int(r["cnt"]) for r in rows}
            return counts.get("running", 0), counts.get("queued", 0)

    def build_maintenance_status(self) -> MaintenanceStatusResponse:
        with self._lock:
            st = self.get_maintenance_state()
            running, queued = self.count_active_jobs()
            return MaintenanceStatusResponse(
                enabled=st.enabled,
                reject_new_jobs=st.reject_new_jobs,
                reason=st.reason,
                updated_at=st.updated_at,
                jobs_running=running,
                jobs_queued=queued,
                safe_to_reboot=(running == 0),
            )


