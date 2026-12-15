"""Cache objects, archive merge train state, and web outbox for MasterStore."""

from __future__ import annotations

import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from ..shared.protocol import (
    ArchiveStatus,
    ArtifactKind,
)
from .db_schema import (
    utc_iso,
)


class CacheAndOutboxMixin:
    # ── cache_objects ─────────────────────────────────────────────────

    def lookup_cache_object(self, cache_key: str, kind: ArtifactKind) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM cache_objects WHERE cache_key = ? AND kind = ? AND status = 'available'",
                (cache_key, kind.value),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE cache_objects SET hit_count = hit_count + 1, last_hit_at = ? WHERE cache_key = ? AND kind = ?",
                (utc_iso(), cache_key, kind.value),
            )
            self._conn.commit()
            return dict(row)

    def lookup_cache_objects(
        self,
        items: Sequence[tuple[str, ArtifactKind]],
    ) -> dict[tuple[str, ArtifactKind], dict[str, Any]]:
        """Batch lookup available cache objects in a single SQLite lock + transaction."""
        unique = list(dict.fromkeys(items))
        if not unique:
            return {}
        now_iso = utc_iso()
        hits: dict[tuple[str, ArtifactKind], dict[str, Any]] = {}
        with self._lock:
            hit_params: list[tuple[str, str, str]] = []
            for cache_key, kind in unique:
                row = self._conn.execute(
                    "SELECT * FROM cache_objects WHERE cache_key = ? AND kind = ? AND status = 'available'",
                    (cache_key, kind.value),
                ).fetchone()
                if row is not None:
                    hits[(cache_key, kind)] = dict(row)
                    hit_params.append((now_iso, cache_key, kind.value))
            if hit_params:
                self._conn.executemany(
                    "UPDATE cache_objects SET hit_count = hit_count + 1, last_hit_at = ? "
                    "WHERE cache_key = ? AND kind = ?",
                    hit_params,
                )
                self._conn.commit()
        return hits

    def register_cache_objects(self, records: Sequence[dict[str, Any]]) -> None:
        """Batch upsert available cache objects in a single SQLite lock + transaction."""
        if not records:
            return
        now_iso = utc_iso()
        params = [
            (
                rec["cache_key"],
                rec["kind"].value if isinstance(rec["kind"], ArtifactKind) else str(rec["kind"]),
                rec["module"],
                rec["base_snapshot_id"],
                rec["storage_key"],
                int(rec["size_bytes"]),
                rec["sha256"],
                str(rec.get("compression") or ""),
                now_iso,
            )
            for rec in records
        ]
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO cache_objects (
                    cache_key, kind, module, base_snapshot_id, storage_key, size_bytes, sha256, compression, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'available', ?)
                ON CONFLICT(cache_key, kind) DO UPDATE SET
                    storage_key = excluded.storage_key,
                    size_bytes = excluded.size_bytes,
                    sha256 = excluded.sha256,
                    compression = excluded.compression,
                    status = 'available'
                WHERE cache_objects.status != 'available'
                """,
                params,
            )
            self._conn.commit()

    def register_cache_object(
        self,
        *,
        cache_key: str,
        kind: ArtifactKind,
        module: str,
        base_snapshot_id: str,
        storage_key: str,
        size_bytes: int,
        sha256: str,
        compression: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO cache_objects (
                    cache_key, kind, module, base_snapshot_id, storage_key, size_bytes, sha256, compression, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'available', ?)
                ON CONFLICT(cache_key, kind) DO UPDATE SET
                    storage_key = excluded.storage_key,
                    size_bytes = excluded.size_bytes,
                    sha256 = excluded.sha256,
                    compression = excluded.compression,
                    status = 'available'
                WHERE cache_objects.status != 'available'
                """,
                (cache_key, kind.value, module, base_snapshot_id, storage_key, size_bytes, sha256, compression, utc_iso()),
            )
            self._conn.commit()

    def record_job_cache_artifacts(
        self,
        job_id: str,
        artifacts: Sequence[tuple[str, ArtifactKind, str, bool]],
    ) -> int:
        """Record newly-produced `(cache_key, kind, module, is_dep_rebuild)` provenance for a job.

        Skips any `(cache_key, kind)` that was already `available` in `cache_objects` before this job
        so a later conflicting submission can never claim ownership of a pre-existing `main` artifact.
        """
        if not job_id or not artifacts:
            return 0
        now_iso = utc_iso()
        recorded = 0
        with self._lock:
            for cache_key, kind, module, is_dep_rebuild in artifacts:
                if kind == ArtifactKind.BASE_SNAPSHOT:
                    continue
                existing = self._conn.execute(
                    "SELECT 1 FROM cache_objects WHERE cache_key = ? AND kind = ? AND status = 'available'",
                    (cache_key, kind.value),
                ).fetchone()
                if existing is not None:
                    continue
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO job_cache_artifacts (
                        job_id, cache_key, kind, module, is_dep_rebuild, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (job_id, cache_key, kind.value, module, 1 if is_dep_rebuild else 0, now_iso),
                )
                recorded += int(cur.rowcount or 0)
            self._conn.commit()
        return recorded

    def is_cache_artifact_conflict_only(self, job_id: str, cache_key: str, kind: ArtifactKind) -> bool:
        """Return True if `(cache_key, kind)` belongs only to conflict submission(s) and is not a dep rebuild."""
        with self._lock:
            own = self._conn.execute(
                "SELECT is_dep_rebuild FROM job_cache_artifacts WHERE job_id = ? AND cache_key = ? AND kind = ?",
                (job_id, cache_key, kind.value),
            ).fetchone()
            if own is None or int(own["is_dep_rebuild"]) != 0:
                return False
            other = self._conn.execute(
                """
                SELECT 1
                FROM job_cache_artifacts jca
                JOIN jobs j ON j.job_id = jca.job_id
                WHERE jca.cache_key = ? AND jca.kind = ? AND jca.job_id != ?
                  AND (jca.is_dep_rebuild = 1 OR j.archive_status != 'conflict')
                LIMIT 1
                """,
                (cache_key, kind.value, job_id),
            ).fetchone()
            return other is None

    def record_cache_eviction(self, cache_key: str, kind: str = "", *, reason: str = "conflict") -> int:
        """Append a tombstone so workers evict `cache_key` from their host-local SharedLocalCache."""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO cache_evictions (cache_key, kind, reason, created_at) VALUES (?, ?, ?, ?)",
                (cache_key, kind, reason, utc_iso()),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def reclaim_conflict_job_artifacts(self, job_id: str) -> tuple[list[tuple[str, int]], list[str]]:
        """Mark conflict-exclusive cache artifacts as evicted and enqueue worker local-cache tombstones.

        Never touches `is_dep_rebuild=1` items or any `(cache_key, kind)` also produced by another
        non-conflict job (e.g. a winning archived proof sharing an identical helper module).
        Returns `(storage_keys_and_sizes_to_delete, distinct_evicted_cache_keys)`.
        """
        now_iso = utc_iso()
        storage_to_delete: list[tuple[str, int]] = []
        evicted_keys: list[str] = []
        seen_keys: set[str] = set()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT jca.cache_key, jca.kind
                FROM job_cache_artifacts jca
                WHERE jca.job_id = ?
                  AND jca.is_dep_rebuild = 0
                  AND NOT EXISTS (
                      SELECT 1
                      FROM job_cache_artifacts other
                      JOIN jobs oj ON oj.job_id = other.job_id
                      WHERE other.cache_key = jca.cache_key
                        AND other.kind = jca.kind
                        AND other.job_id != jca.job_id
                        AND (other.is_dep_rebuild = 1 OR oj.archive_status != 'conflict')
                  )
                """,
                (job_id,),
            ).fetchall()
            if not rows:
                return [], []

            for r in rows:
                ck = str(r["cache_key"])
                kd = str(r["kind"])
                co = self._conn.execute(
                    "SELECT storage_key, size_bytes, status FROM cache_objects WHERE cache_key = ? AND kind = ?",
                    (ck, kd),
                ).fetchone()
                if co is not None and co["status"] == "available":
                    self._conn.execute(
                        "UPDATE cache_objects SET status = 'evicted' WHERE cache_key = ? AND kind = ?",
                        (ck, kd),
                    )
                    storage_to_delete.append((str(co["storage_key"]), int(co["size_bytes"] or 0)))
                if ck not in seen_keys:
                    seen_keys.add(ck)
                    evicted_keys.append(ck)
                    self._conn.execute(
                        "INSERT INTO cache_evictions (cache_key, kind, reason, created_at) VALUES (?, ?, 'conflict', ?)",
                        (ck, kd, now_iso),
                    )
            self._conn.commit()
        return storage_to_delete, evicted_keys

    def list_cache_evictions_since(self, cursor: int, *, limit: int = 500) -> tuple[list[str], int]:
        """Return `(distinct_cache_keys, new_cursor)` for worker heartbeat local-cache eviction."""
        with self._lock:
            max_row = self._conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM cache_evictions").fetchone()
            latest_seq = int(max_row["m"] if max_row else 0)
            if latest_seq <= cursor:
                return [], latest_seq
            if cursor <= 0:
                cutoff = (datetime.now(UTC) - timedelta(hours=24)).isoformat().replace("+00:00", "Z")
                rows = self._conn.execute(
                    """
                    SELECT seq, cache_key FROM cache_evictions
                    WHERE created_at >= ?
                    ORDER BY seq ASC
                    LIMIT ?
                    """,
                    (cutoff, limit),
                ).fetchall()
                if not rows:
                    return [], latest_seq
            else:
                rows = self._conn.execute(
                    """
                    SELECT seq, cache_key FROM cache_evictions
                    WHERE seq > ?
                    ORDER BY seq ASC
                    LIMIT ?
                    """,
                    (cursor, limit),
                ).fetchall()
            keys: list[str] = []
            seen: set[str] = set()
            new_cursor = cursor
            for r in rows:
                new_cursor = max(new_cursor, int(r["seq"]))
                ck = str(r["cache_key"])
                if ck and ck not in seen:
                    seen.add(ck)
                    keys.append(ck)
            if len(rows) < limit:
                new_cursor = max(new_cursor, latest_seq)
            return keys, new_cursor

    # ── archive / merge train ─────────────────────────────────────────

    def list_pending_archives(self, limit: int = 16) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM jobs WHERE archive_status = 'pending' ORDER BY finished_at ASC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_job_archived(
        self,
        job_id: str,
        *,
        status: ArchiveStatus,
        commit_sha: str | None = None,
        pr_url: str | None = None,
        error: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            self._conn.execute(
                "UPDATE jobs SET archive_status = ?, archive_commit_sha = ?, archive_pr_url = ?, archive_error = ? "
                "WHERE job_id = ?",
                (status.value, commit_sha, pr_url, error, job_id),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(row) if row else None

    # ── web_outbox ────────────────────────────────────────────────────

    def enqueue_outbox(self, *, job_id: str, event_type: str, target_url: str, payload_json: str) -> str:
        event_id = uuid.uuid4().hex
        now_iso = utc_iso()
        with self._lock:
            if event_type in ("completed", "cancelled"):
                # Terminal event supersedes any undelivered ephemeral running/phase updates for the same job.
                self._conn.execute(
                    """
                    UPDATE web_outbox
                    SET delivered_at = ?, last_error = 'superseded_by_terminal'
                    WHERE job_id = ? AND delivered_at IS NULL AND event_type IN ('running', 'phase')
                    """,
                    (now_iso, job_id),
                )
            elif event_type == "phase":
                # Keep only the latest pending phase update per job.
                self._conn.execute(
                    """
                    UPDATE web_outbox
                    SET delivered_at = ?, last_error = 'superseded_by_newer_phase'
                    WHERE job_id = ? AND delivered_at IS NULL AND event_type = 'phase'
                    """,
                    (now_iso, job_id),
                )
            self._conn.execute(
                """
                INSERT INTO web_outbox (event_id, job_id, event_type, target_url, payload_json, next_retry_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, job_id, event_type, target_url, payload_json, time.time(), now_iso),
            )
            self._conn.commit()
        return event_id

    def coalesce_obsolete_outbox(self) -> int:
        """Retire undelivered running/phase outbox rows for jobs that have already reached a terminal state."""
        now_iso = utc_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE web_outbox
                SET delivered_at = ?, last_error = 'superseded_by_terminal'
                WHERE delivered_at IS NULL
                  AND event_type IN ('running', 'phase')
                  AND job_id IN (
                      SELECT job_id FROM jobs WHERE status IN ('accepted', 'rejected', 'cancelled', 'error')
                  )
                """,
                (now_iso,),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def due_outbox_events(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM web_outbox
                WHERE delivered_at IS NULL AND next_retry_at <= ?
                ORDER BY attempts ASC,
                         CASE event_type
                             WHEN 'completed' THEN 0
                             WHEN 'cancelled' THEN 0
                             WHEN 'archived' THEN 1
                             ELSE 2
                         END ASC,
                         next_retry_at ASC,
                         id ASC
                LIMIT ?
                """,
                (time.time(), limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_outbox_delivered(self, outbox_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE web_outbox SET delivered_at = ?, last_error = '' WHERE id = ?",
                (utc_iso(), outbox_id),
            )
            self._conn.commit()

    def mark_outbox_failed(self, outbox_id: int, attempts: int, error: str) -> None:
        backoff = min(600.0, 2.0 ** min(attempts, 9))
        with self._lock:
            self._conn.execute(
                "UPDATE web_outbox SET attempts = ?, next_retry_at = ?, last_error = ? WHERE id = ?",
                (attempts, time.time() + backoff, error[:1000], outbox_id),
            )
            self._conn.commit()

    def mark_outbox_dead_letter(self, outbox_id: int, attempts: int, error: str) -> None:
        """Terminate an outbox row after a permanent non-retryable 4xx rejection from goldbach-web."""
        with self._lock:
            self._conn.execute(
                "UPDATE web_outbox SET attempts = ?, delivered_at = ?, last_error = ? WHERE id = ?",
                (attempts, utc_iso(), f"dead_letter:{error}"[:1000], outbox_id),
            )
            self._conn.commit()

    def prune_delivered_outbox(self, retention_days: int = 14) -> int:
        """Delete already-delivered (or dead-lettered) outbox rows older than `retention_days`."""
        if retention_days <= 0:
            return 0
        cutoff = utc_iso(datetime.now(UTC) - timedelta(days=retention_days))
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM web_outbox WHERE delivered_at IS NOT NULL AND delivered_at < ?",
                (cutoff,),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def prune_old_cache_evictions(self, retention_days: int = 30) -> int:
        """Delete old cache eviction tombstones while preserving the latest seq so cursors never regress."""
        if retention_days <= 0:
            return 0
        cutoff = utc_iso(datetime.now(UTC) - timedelta(days=retention_days))
        with self._lock:
            max_row = self._conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM cache_evictions").fetchone()
            latest_seq = int(max_row["m"] if max_row else 0)
            if latest_seq <= 1:
                return 0
            cur = self._conn.execute(
                "DELETE FROM cache_evictions WHERE created_at < ? AND seq < ?",
                (cutoff, latest_seq),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def list_expired_job_bundles(self, retention_days: int, *, limit: int = 200) -> list[tuple[str, str]]:
        """Return `(job_id, bundle_key)` for terminal, non-pending-archive jobs past `bundle_retention_days`.

        Strictly restricted to `bundles/%` submission archives; NEVER touches `artifacts/` (`.olean`/`.leck`).
        """
        if retention_days <= 0:
            return []
        cutoff = utc_iso(datetime.now(UTC) - timedelta(days=retention_days))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT job_id, bundle_key
                FROM jobs
                WHERE bundle_key IS NOT NULL
                  AND bundle_key LIKE 'bundles/%'
                  AND status IN ('accepted', 'rejected', 'error', 'cancelled')
                  AND archive_status != 'pending'
                  AND COALESCE(finished_at, created_at) < ?
                ORDER BY COALESCE(finished_at, created_at) ASC
                LIMIT ?
                """,
                (cutoff, limit),
            ).fetchall()
            return [(str(r["job_id"]), str(r["bundle_key"])) for r in rows]

    def clear_job_bundle_key(self, job_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE jobs SET bundle_key = NULL WHERE job_id = ?", (job_id,))
            self._conn.commit()

    def optimize_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA optimize")
