"""Master runtime coordinator: long-poll wakeups, lease reaper, outbox delivery, Git sync & alerts."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2
from prometheus_client import Counter, Gauge, generate_latest

from ..shared.config import MasterConfig, TimeoutBoostConfig
from ..shared.hashing import sign_webhook_body
from ..shared.protocol import (
    ArchiveStatus,
    ArtifactDescriptor,
    ArtifactKind,
    BundleProfile,
    JobKind,
    JobMetrics,
    JobPhase,
    JobStatus,
    PresignedGrant,
    ProofManifest,
    ResourceLimits,
    TierTimeoutBoostView,
    TierTimeoutUpdateRequest,
    TimeoutBoostPolicyResponse,
    TimeoutBoostPolicyUpdateRequest,
    TrustLevel,
    Verdict,
    WebArchivedPayload,
    WebJobEventPayload,
    WorkerJwtClaims,
    WorkerLeaseRequest,
    WorkerStatus,
)
from .db import MasterStore, utc_now
from .git_repo import ProofRepoManager
from .storage import StorageBackend

LOG = logging.getLogger("goldbach_ci.scheduler")

PROM_JOBS_SUBMITTED = Counter("goldbach_ci_jobs_submitted_total", "Jobs accepted by static guard", ["tier", "kind"])
PROM_JOBS_FINISHED = Counter("goldbach_ci_jobs_finished_total", "Jobs finalized", ["tier", "verdict"])
PROM_WORKERS_ONLINE = Gauge("goldbach_ci_workers_online", "Online workers per tier", ["tier"])
PROM_QUEUE_DEPTH = Gauge("goldbach_ci_queue_depth", "Queued jobs per tier", ["tier"])


class MasterRuntime:
    def __init__(
        self,
        cfg: MasterConfig,
        store: MasterStore,
        storage: StorageBackend,
        repo: ProofRepoManager,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.storage = storage
        self.repo = repo
        self._tier_events: dict[str, asyncio.Event] = {}
        self._compatible_polls: dict[str, tuple[str, str, bool, float]] = {}
        self._stop = asyncio.Event()
        self._bg_tasks: list[asyncio.Task[Any]] = []
        self._last_alert_ts: dict[str, float] = {}
        self._task_points_cache: dict[str, tuple[int | None, float]] = {}
        self._task_points_bulk: dict[str, int] = {}
        self._task_points_bulk_expires: float = 0.0
        self._task_points_bulk_lock = asyncio.Lock()
        self._merge_train_has_more: bool = False
        self.store.freeze_legacy_verification_limits(self._legacy_verification_limits_json)

    def _web_origin(self) -> str:
        from urllib.parse import urlsplit

        raw = (self.cfg.web_callback_base_url or "").strip()
        if not raw.startswith(("http://", "https://")):
            return ""
        u = urlsplit(raw)
        if not u.netloc or u.hostname in ("web-mock", "test", "testserver"):
            return ""
        return f"{u.scheme}://{u.netloc}"

    async def _ensure_goldbach_bulk_points(self, origin: str) -> None:
        """Refresh open Goldbach Desk dynamic points in bulk via /api/tasks.

        Avoids hitting the 1 req/s rate-limited /api/task detail endpoint and never
        falls back to stale v3 seed scores on /api/v1/tasks for Goldbach tasks.
        """
        if time.monotonic() < self._task_points_bulk_expires:
            return
        async with self._task_points_bulk_lock:
            if time.monotonic() < self._task_points_bulk_expires:
                return
            fetched: dict[str, int] = {}
            ok = False
            try:
                async def _load_pages() -> bool:
                    got_any_page = False
                    async with httpx2.AsyncClient(timeout=8.0, follow_redirects=True) as client:
                        offset = 0
                        while offset < 2000:
                            r = await client.get(
                                f"{origin}/api/tasks?view=compact&limit=100&offset={offset}&include_challenges=1"
                            )
                            if r.status_code != 200:
                                break
                            data = r.json()
                            if data.get("upgrade_required"):
                                return False
                            got_any_page = True
                            tasks = data.get("tasks") or []
                            for t in tasks:
                                if not isinstance(t, dict):
                                    continue
                                tid = t.get("id")
                                pts = t.get("points")
                                if isinstance(tid, str) and tid and isinstance(pts, (int, float)):
                                    fetched[tid] = int(round(pts))
                            avail = int(data.get("available") or 0)
                            offset += len(tasks)
                            if not tasks or (avail > 0 and offset >= avail):
                                break
                    return got_any_page

                ok = await asyncio.wait_for(_load_pages(), timeout=15.0)
            except Exception:
                ok = False
            now2 = time.monotonic()
            if ok:
                self._task_points_bulk = fetched
                self._task_points_bulk_expires = now2 + 90.0
            else:
                # Keep previous snapshot if any; retry shortly
                self._task_points_bulk_expires = now2 + 20.0

    async def get_known_task_points(self) -> dict[str, int]:
        """Return merged map of live Goldbach bulk points plus cached non-Goldbach points for sorting."""
        origin = self._web_origin()
        if origin:
            await self._ensure_goldbach_bulk_points(origin)
        merged: dict[str, int] = {}
        for tid, (pts, _exp) in self._task_points_cache.items():
            if pts is not None:
                merged[tid] = pts
        merged.update(self._task_points_bulk)
        return merged

    async def resolve_task_points(self, task_ids: list[str]) -> dict[str, int | None]:
        """Best-effort cached lookup of live dynamic task points from goldbach-web."""
        from urllib.parse import quote

        unique = [t for t in dict.fromkeys(task_ids) if t and not t.startswith("internal:")]
        if not unique:
            return {}
        origin = self._web_origin()
        if not origin:
            return {}

        if any(t.startswith("L-goldbach-") for t in unique):
            await self._ensure_goldbach_bulk_points(origin)

        now = time.monotonic()
        result: dict[str, int | None] = {}
        missing_other: list[str] = []
        for tid in unique:
            if tid in self._task_points_bulk:
                result[tid] = self._task_points_bulk[tid]
                continue
            if tid.startswith("L-goldbach-"):
                # Proved/retired Goldbach tasks are absent from /api/tasks and have no active bounty.
                # Never fall back to /api/v1/tasks, which only stores stale v3 seed scores (e.g. 284).
                result[tid] = None
                continue
            cached = self._task_points_cache.get(tid)
            if cached is not None and cached[1] > now:
                result[tid] = cached[0]
            else:
                missing_other.append(tid)

        if not missing_other:
            return result

        sem = asyncio.Semaphore(2)

        async def _fetch_other(client: httpx2.AsyncClient, tid: str) -> tuple[str, int | None, float]:
            prev_val = self._task_points_cache.get(tid, (None, 0.0))[0]
            async with sem:
                q_tid = quote(tid, safe="")
                try:
                    r2 = await client.get(f"{origin}/api/v1/tasks/{q_tid}")
                    if r2.status_code == 200:
                        data2 = r2.json()
                        pts2 = data2.get("points")
                        if isinstance(pts2, (int, float)):
                            return tid, int(round(pts2)), 300.0
                    if r2.status_code == 404:
                        return tid, None, 600.0
                except Exception:
                    return tid, prev_val, 30.0
                return tid, prev_val, 30.0

        try:
            async with httpx2.AsyncClient(timeout=5.0, follow_redirects=True) as client:
                fetched = await asyncio.wait_for(
                    asyncio.gather(*(_fetch_other(client, tid) for tid in missing_other), return_exceptions=True),
                    timeout=8.0,
                )
            now2 = time.monotonic()
            for item in fetched:
                if isinstance(item, tuple) and len(item) == 3:
                    tid, pts, ttl = item
                    self._task_points_cache[tid] = (pts, now2 + ttl)
                    result[tid] = pts
        except Exception:
            pass
        return result

    def _event_for_tier(self, tier: str) -> asyncio.Event:
        ev = self._tier_events.get(tier)
        if ev is None:
            ev = asyncio.Event()
            self._tier_events[tier] = ev
        return ev

    def notify_tier(self, tier: str) -> None:
        ev = self._tier_events.get(tier)
        if ev is not None:
            ev.set()

    def notify_all_tiers(self) -> None:
        for ev in self._tier_events.values():
            ev.set()

    async def start_background_loops(self) -> None:
        self._stop.clear()
        self._bg_tasks = [
            asyncio.create_task(self._reaper_loop(), name="lease-reaper"),
            asyncio.create_task(self._outbox_loop(), name="web-outbox"),
            asyncio.create_task(self._hygiene_loop(), name="disk-hygiene"),
        ]
        if self.cfg.github_sync.enabled:
            self._bg_tasks.append(asyncio.create_task(self._git_poll_loop(), name="git-poll"))
            self._bg_tasks.append(asyncio.create_task(self._merge_train_loop(), name="merge-train"))
        if self.cfg.alerts.enabled:
            self._bg_tasks.append(asyncio.create_task(self._alert_loop(), name="alerts"))

    async def stop_background_loops(self) -> None:
        self._stop.set()
        self.notify_all_tiers()
        for t in self._bg_tasks:
            t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()

    def record_worker_lease_capabilities(self, claims: WorkerJwtClaims, req: WorkerLeaseRequest) -> None:
        if req.supports_pre_replay_timeout:
            expires = min(time.time() + max(30, self.cfg.lease_timeout_s), claims.exp)
            self._compatible_polls[claims.sub] = (claims.jti, claims.tier, req.supports_bundle_profiles, expires)
        else:
            self._compatible_polls.pop(claims.sub, None)

    def has_compatible_worker(self, tier: str, *, bundle_profile: str = BundleProfile.STANDARD) -> bool:
        now = time.time()
        self._compatible_polls = {key: poll for key, poll in self._compatible_polls.items() if poll[3] > now}
        if not self._compatible_polls:
            return False
        for worker in self.store.list_workers():
            poll = self._compatible_polls.get(worker.worker_id)
            if (
                poll is not None
                and poll[:2] == (worker.jti, tier)
                and worker.tier == tier
                and worker.status == WorkerStatus.ONLINE
                and not worker.drain_requested
                and now - worker.last_heartbeat_at.timestamp() < self.cfg.lease_timeout_s
                and (bundle_profile == BundleProfile.STANDARD or poll[2])
            ):
                return True
        return False

    async def wait_for_lease(
        self,
        *,
        worker_id: str,
        tier: str,
        base_snapshot_id: str | None,
        wait_seconds: int,
        supports_bundle_profiles: bool = False,
        supports_pre_replay_timeout: bool = False,
        worker_claims: WorkerJwtClaims | None = None,
    ) -> dict[str, Any] | None:
        """Long-poll for a queued job matching tier with instant asyncio.Event wakeup."""
        clamped_wait = max(0, min(wait_seconds, 30))
        deadline = time.monotonic() + clamped_wait
        while not self._stop.is_set():
            ev = self._event_for_tier(tier)
            ev.clear()
            tb_policy = self.get_timeout_boost_config()
            pq_policy = self.cfg.priority_queue
            row = self.store.lease_next_job(
                worker_id=worker_id,
                tier=tier,
                base_snapshot_id=base_snapshot_id,
                lease_timeout_s=self.cfg.lease_timeout_s,
                supports_bundle_profiles=supports_bundle_profiles,
                supports_pre_replay_timeout=supports_pre_replay_timeout and tier in self.cfg.tiers,
                worker_jti=worker_claims.jti if worker_claims and worker_claims.exp > time.time() else None,
                max_concurrent_boosted_global=tb_policy.max_concurrent_boosted_global,
                max_concurrent_boosted_per_submitter=tb_policy.max_concurrent_boosted_per_submitter,
                max_concurrent_priority_global=pq_policy.max_concurrent_priority_global,
                max_concurrent_priority_per_submitter=pq_policy.max_concurrent_priority_per_submitter,
            )
            if row is not None:
                self.enqueue_job_event(row, "running")
                return row
            if self.store.is_worker_draining(worker_id):
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                await asyncio.wait_for(ev.wait(), timeout=remaining)
            except TimeoutError:
                return None
        return None

    _TIMEOUT_BOOST_KV_KEY = "timeout_boost_policy_override"
    _TIER_TIMEOUTS_KV_KEY = "tier_timeouts_override"
    _TIER_TIMEOUT_FIELDS = (
        "cache_fetch_timeout_s",
        "dep_compile_timeout_s",
        "compile_timeout_s",
        "replay_timeout_s",
        "statement_timeout_s",
        "job_timeout_s",
    )

    def _load_tier_timeout_overrides(self) -> dict[str, dict[str, int]]:
        raw = self.store.get_kv(self._TIER_TIMEOUTS_KV_KEY)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                out: dict[str, dict[str, int]] = {}
                for k, v in data.items():
                    if isinstance(k, str) and isinstance(v, dict):
                        cleaned = {
                            fk: int(fv)
                            for fk, fv in v.items()
                            if fk in self._TIER_TIMEOUT_FIELDS and isinstance(fv, int)
                        }
                        if cleaned:
                            out[k] = cleaned
                return out
        except Exception:
            pass
        return {}

    def get_effective_tier_limits(self, tier: str) -> ResourceLimits:
        """Return effective ResourceLimits for `tier` (TOML base merged with any admin timeout override)."""
        base = self.cfg.tiers.get(tier) or next(iter(self.cfg.tiers.values()))
        overrides = self._load_tier_timeout_overrides().get(tier)
        if not overrides:
            return base
        merged = base.model_dump()
        merged.update(overrides)
        return ResourceLimits.model_validate(merged)

    def get_all_effective_tiers(self) -> dict[str, ResourceLimits]:
        return {name: self.get_effective_tier_limits(name) for name in self.cfg.tiers}

    def update_tier_timeouts(self, tier: str, patch: TierTimeoutUpdateRequest) -> ResourceLimits:
        """Persist runtime default timeout overrides for a tier into kv_state."""
        if tier not in self.cfg.tiers:
            raise KeyError(tier)
        all_ov = self._load_tier_timeout_overrides()
        cur_lim = self.get_effective_tier_limits(tier).model_dump()
        updates = patch.model_dump(exclude_none=True)
        cur_lim.update(updates)
        validated = ResourceLimits.model_validate(cur_lim)
        tier_ov = dict(all_ov.get(tier, {}))
        for k, v in updates.items():
            if k in self._TIER_TIMEOUT_FIELDS:
                tier_ov[k] = int(v)
        if tier_ov:
            all_ov[tier] = tier_ov
        self.store.set_kv(self._TIER_TIMEOUTS_KV_KEY, json.dumps(all_ov, sort_keys=True))
        return validated

    def reset_tier_timeouts(self, tier: str) -> ResourceLimits:
        """Remove persisted runtime default timeout override for `tier`, reverting to TOML config."""
        if tier not in self.cfg.tiers:
            raise KeyError(tier)
        all_ov = self._load_tier_timeout_overrides()
        if tier in all_ov:
            all_ov.pop(tier, None)
            self.store.set_kv(self._TIER_TIMEOUTS_KV_KEY, json.dumps(all_ov, sort_keys=True))
        return self.cfg.tiers[tier]

    def get_timeout_boost_config(self) -> TimeoutBoostConfig:
        """Return effective TimeoutBoostConfig (TOML base merged with any persisted admin override)."""
        base = self.cfg.timeout_boost.model_dump()
        raw = self.store.get_kv(self._TIMEOUT_BOOST_KV_KEY)
        if raw:
            try:
                override = json.loads(raw)
                if isinstance(override, dict):
                    base.update(override)
            except Exception:
                pass
        return TimeoutBoostConfig.model_validate(base)

    def update_timeout_boost_config(self, patch: TimeoutBoostPolicyUpdateRequest) -> TimeoutBoostConfig:
        """Persist runtime admin policy updates into kv_state and wake waiting workers."""
        cur = self.get_timeout_boost_config().model_dump()
        updates = patch.model_dump(exclude_none=True)
        cur.update(updates)
        validated = TimeoutBoostConfig.model_validate(cur)
        self.store.set_kv(self._TIMEOUT_BOOST_KV_KEY, validated.model_dump_json())
        self.notify_all_tiers()
        return validated

    def tier_timeout_boost_bounds(self, tier: str, policy: TimeoutBoostConfig | None = None) -> tuple[int, int]:
        """Return `(max_extra_compile_s, max_extra_replay_s)` allowed for `tier` under policy."""
        pol = policy or self.get_timeout_boost_config()
        base = self.get_effective_tier_limits(tier)
        max_extra_c = max(0, pol.max_compile_timeout_s - base.compile_timeout_s)
        max_extra_r = max(0, pol.max_replay_timeout_s - base.replay_timeout_s)
        return max_extra_c, max_extra_r

    def build_timeout_boost_policy_response(self) -> TimeoutBoostPolicyResponse:
        pol = self.get_timeout_boost_config()
        overrides = self._load_tier_timeout_overrides()
        running_b, queued_b = self.store.count_active_boosted_jobs()
        tiers_view: dict[str, TierTimeoutBoostView] = {}
        for tname in self.cfg.tiers:
            lim = self.get_effective_tier_limits(tname)
            max_ec = max(0, pol.max_compile_timeout_s - lim.compile_timeout_s)
            max_er = max(0, pol.max_replay_timeout_s - lim.replay_timeout_s)
            tiers_view[tname] = TierTimeoutBoostView(
                tier=tname,
                base_cache_fetch_timeout_s=lim.cache_fetch_timeout_s,
                base_dep_compile_timeout_s=lim.dep_compile_timeout_s,
                base_compile_timeout_s=lim.compile_timeout_s,
                base_replay_timeout_s=lim.replay_timeout_s,
                base_statement_timeout_s=lim.statement_timeout_s,
                base_job_timeout_s=lim.effective_job_timeout_s(),
                raw_job_timeout_s=lim.job_timeout_s,
                has_override=bool(overrides.get(tname)),
                max_compile_timeout_s=max(lim.compile_timeout_s, pol.max_compile_timeout_s),
                max_replay_timeout_s=max(lim.replay_timeout_s, pol.max_replay_timeout_s),
                max_extra_compile_timeout_s=max_ec,
                max_extra_replay_timeout_s=max_er,
                max_extra_compile_hours=round(max_ec / 3600.0, 2),
                max_extra_replay_hours=round(max_er / 3600.0, 2),
            )
        return TimeoutBoostPolicyResponse(
            enabled=pol.enabled,
            max_compile_timeout_s=pol.max_compile_timeout_s,
            max_replay_timeout_s=pol.max_replay_timeout_s,
            max_concurrent_boosted_global=pol.max_concurrent_boosted_global,
            max_concurrent_boosted_per_submitter=pol.max_concurrent_boosted_per_submitter,
            active_boosted_running=running_b,
            active_boosted_queued=queued_b,
            tiers=tiers_view,
        )

    def validate_submit_timeout_boost(
        self,
        *,
        kind: str,
        tier: str,
        extra_compile_timeout_s: int,
        extra_replay_timeout_s: int,
    ) -> tuple[str, str, dict[str, Any]] | None:
        """Validate submit-time timeout boost. Returns `(code, message, details)` on error or `None`."""
        if extra_compile_timeout_s <= 0 and extra_replay_timeout_s <= 0:
            return None
        pol = self.get_timeout_boost_config()
        if not pol.enabled:
            return ("timeout_boost_disabled", "timeout boost is currently disabled by CI policy", {})
        if kind not in (JobKind.VERIFY_PROOF.value, JobKind.REFUTE.value):
            return (
                "timeout_boost_not_supported",
                f"timeout boost is only supported for verify_proof/refute jobs (got {kind})",
                {"kind": kind},
            )
        max_ec, max_er = self.tier_timeout_boost_bounds(tier, pol)
        if extra_compile_timeout_s > max_ec:
            return (
                "timeout_boost_exceeds_limit",
                f"extra_compile_timeout_s={extra_compile_timeout_s}s exceeds tier {tier!r} maximum extra {max_ec}s",
                {
                    "tier": tier,
                    "max_compile_timeout_s": pol.max_compile_timeout_s,
                    "max_extra_compile_timeout_s": max_ec,
                },
            )
        if extra_replay_timeout_s > max_er:
            return (
                "timeout_boost_exceeds_limit",
                f"extra_replay_timeout_s={extra_replay_timeout_s}s exceeds tier {tier!r} maximum extra {max_er}s",
                {
                    "tier": tier,
                    "max_replay_timeout_s": pol.max_replay_timeout_s,
                    "max_extra_replay_timeout_s": max_er,
                },
            )
        return None

    def effective_limits(
        self,
        tier: str,
        max_cpus: float | None,
        max_memory_mb: int | None,
        *,
        submitter: str = "",
        extra_compile_timeout_s: int = 0,
        extra_replay_timeout_s: int = 0,
        verification_extension_seconds: int = 0,
    ) -> ResourceLimits:
        base = self.get_effective_tier_limits(tier)
        pol = self.get_timeout_boost_config()
        cpus = min(base.cpus, max_cpus) if max_cpus is not None else base.cpus
        mem = min(base.memory_mb, max_memory_mb) if max_memory_mb is not None else base.memory_mb

        extra_c = max(0, int(extra_compile_timeout_s or 0))
        extra_r = max(0, int(extra_replay_timeout_s or 0))
        compile_cap = max(base.compile_timeout_s, pol.max_compile_timeout_s)
        replay_cap = max(base.replay_timeout_s, pol.max_replay_timeout_s)

        compile_s = min(compile_cap, base.compile_timeout_s + extra_c)
        replay_s = min(replay_cap, base.replay_timeout_s + extra_r)
        if submitter == "goldbach-assembly" and self.cfg.assembly_replay_timeout_s > replay_s:
            replay_s = self.cfg.assembly_replay_timeout_s

        extra_total_s = max(0, compile_s - base.compile_timeout_s) + max(0, replay_s - base.replay_timeout_s)
        job_s = base.job_timeout_s
        if job_s > 0 and extra_total_s > 0:
            job_s = max(base.effective_job_timeout_s() + extra_total_s, job_s + extra_total_s)

        limits = ResourceLimits(
            cpus=max(0.25, cpus),
            memory_mb=max(256, mem),
            cache_fetch_timeout_s=base.cache_fetch_timeout_s,
            dep_compile_timeout_s=base.dep_compile_timeout_s,
            compile_timeout_s=compile_s,
            replay_timeout_s=replay_s,
            statement_timeout_s=base.statement_timeout_s,
            job_timeout_s=job_s,
            fsize_mb=base.fsize_mb,
        )
        if verification_extension_seconds:
            limits.job_timeout_s = limits.effective_job_timeout_s()
            limits.replay_timeout_s = min(max(replay_s, replay_cap), replay_s + verification_extension_seconds)
        return limits

    def verification_limits(
        self, tier: str, submitter: str, seconds: int, *, bundle_profile: str = BundleProfile.STANDARD,
    ) -> ResourceLimits | None:
        if tier not in self.cfg.tiers or not self.has_compatible_worker(tier, bundle_profile=bundle_profile):
            return None
        limits = self.effective_limits(tier, None, None, submitter=submitter)
        replay = limits.replay_timeout_s + seconds
        total = limits.effective_job_timeout_s()
        policy = self.get_timeout_boost_config()
        # Leave time for the frozen-goal preflight and other setup, not just replay.
        preparation = max(300, limits.statement_timeout_s) + 60
        if replay > policy.max_replay_timeout_s or total - replay < preparation:
            return None
        return limits.model_copy(update={
            "replay_timeout_s": replay,
            "job_timeout_s": total,
            "pre_replay_timeout_s": total - replay,
        })

    def _legacy_verification_limits_json(self, row: dict[str, Any]) -> str | None:
        if row["tier"] not in self.cfg.tiers:
            return None
        limits = self.effective_limits(row["tier"], None, None, submitter=row["submitter"])
        replay = limits.replay_timeout_s + row["verification_extension_seconds"]
        preparation = max(300, limits.statement_timeout_s) + 60
        total = max(limits.effective_job_timeout_s(), replay + preparation)
        return limits.model_copy(update={
            "replay_timeout_s": replay,
            "job_timeout_s": total,
            "pre_replay_timeout_s": total - replay,
        }).model_dump_json()

    def job_limits(
        self,
        row: dict[str, Any],
        max_cpus: float | None = None,
        max_memory_mb: int | None = None,
        *,
        worker_tier: str | None = None,
    ) -> ResourceLimits:
        tier = worker_tier or row["tier"]
        extra_compile = int(row.get("extra_compile_timeout_s") or 0)
        extra_replay = int(row.get("extra_replay_timeout_s") or 0)
        current = self.effective_limits(
            tier, max_cpus, max_memory_mb,
            submitter=str(row.get("submitter") or ""),
            extra_compile_timeout_s=extra_compile,
            extra_replay_timeout_s=extra_replay,
            verification_extension_seconds=int(row["verification_extension_seconds"]),
        )
        if not row.get("verification_limits_json"):
            return current
        accepted = ResourceLimits.model_validate_json(row["verification_limits_json"])
        # Explicit post-admission boosts can extend the plan, never reduce it.
        return accepted.model_copy(update={
            "cpus": current.cpus,
            "memory_mb": current.memory_mb,
            "fsize_mb": current.fsize_mb,
            "compile_timeout_s": accepted.compile_timeout_s + extra_compile,
            "replay_timeout_s": accepted.replay_timeout_s + extra_replay,
            "pre_replay_timeout_s": accepted.pre_replay_timeout_s + extra_compile,
            "job_timeout_s": accepted.job_timeout_s + extra_compile + extra_replay,
        })

    def enqueue_job_event(
        self,
        job_row: dict[str, Any],
        event_type: str,
        *,
        partial_metrics: JobMetrics | None = None,
    ) -> None:
        if job_row["kind"] == JobKind.BUILD_BASE_SNAPSHOT.value:
            return
        cb_base = (job_row.get("callback_url") or self.cfg.web_callback_base_url or "").rstrip("/")
        if not cb_base.startswith(("http://", "https://")):
            return
        target = f"{cb_base}/events"
        manifest = ProofManifest.model_validate_json(job_row["manifest_json"]) if job_row.get("manifest_json") else None
        detail = self.store.get_job_detail(job_row["job_id"])
        raw_phase = job_row.get("phase") or JobPhase.QUEUED.value
        from .db import parse_dt

        payload = WebJobEventPayload(
            event_id=uuid.uuid4().hex,
            event_type=event_type,  # type: ignore[arg-type]
            job_id=job_row["job_id"],
            task_id=job_row["task_id"],
            attempt=int(job_row["attempt"]),
            status=JobStatus(job_row["status"]),
            phase=JobPhase(raw_phase),
            phase_detail=job_row.get("phase_detail") or "",
            compiled_at=parse_dt(job_row.get("compiled_at")),
            verdict=Verdict(job_row["verdict"]) if job_row.get("verdict") else None,
            error_code=job_row.get("error_code"),
            diagnostic=job_row.get("diagnostic") or "",
            extra_compile_timeout_s=int(job_row.get("extra_compile_timeout_s") or 0),
            extra_replay_timeout_s=int(job_row.get("extra_replay_timeout_s") or 0),
            manifest=manifest,
            metrics=partial_metrics or (detail.metrics if detail else None),
            trust_level=TrustLevel.TRUSTED,
            worker_id=job_row.get("worker_id"),
            occurred_at=utc_now(),
        )
        self.store.enqueue_outbox(
            job_id=job_row["job_id"],
            event_type=event_type,
            target_url=target,
            payload_json=payload.model_dump_json(),
        )

    def enqueue_archived_event(self, job_row: dict[str, Any]) -> None:
        cb_base = (job_row.get("callback_url") or self.cfg.web_callback_base_url or "").rstrip("/")
        if not cb_base.startswith(("http://", "https://")):
            return
        target = f"{cb_base}/archived"
        payload = WebArchivedPayload(
            event_id=uuid.uuid4().hex,
            job_id=job_row["job_id"],
            task_id=job_row["task_id"],
            module=job_row["module"],
            archive_status=job_row["archive_status"],  # type: ignore[arg-type]
            commit_sha=job_row.get("archive_commit_sha"),
            pr_url=job_row.get("archive_pr_url"),
            error=job_row.get("archive_error"),
            archived_at=utc_now(),
        )
        self.store.enqueue_outbox(
            job_id=job_row["job_id"],
            event_type="archived",
            target_url=target,
            payload_json=payload.model_dump_json(),
        )

    def issue_upload_grants_for_result(
        self,
        *,
        job_row: dict[str, Any],
        verdict: Verdict,
        artifacts: list[ArtifactDescriptor],
        trust: TrustLevel = TrustLevel.TRUSTED,
    ) -> list[PresignedGrant]:
        is_base_job = job_row["kind"] == JobKind.BUILD_BASE_SNAPSHOT.value
        job_id = str(job_row.get("job_id") or "")
        if job_id and verdict == Verdict.ACCEPTED and not is_base_job and artifacts:
            # Record provenance of newly-produced artifacts before issuing grants (even when remote_sync
            # is disabled) so a subsequent merge-train `conflict` can immediately evict dead local/OSS cache.
            self.store.record_job_cache_artifacts(
                job_id,
                [
                    (art.cache_key, art.kind, art.module, bool(art.is_dep_rebuild))
                    for art in artifacts
                    if art.kind != ArtifactKind.BASE_SNAPSHOT
                ],
            )
        if not is_base_job and not self.cfg.cache.remote_sync:
            return []

        max_bytes = self.cfg.cache.max_artifact_upload_mb * 1024 * 1024
        lookup_pairs = [
            (art.cache_key, art.kind)
            for art in artifacts
            if art.kind != ArtifactKind.BASE_SNAPSHOT
        ]
        existing_cache = self.store.lookup_cache_objects(lookup_pairs) if lookup_pairs else {}

        to_grant: list[tuple[ArtifactDescriptor, str]] = []
        for art in artifacts:
            if art.kind != ArtifactKind.BASE_SNAPSHOT:
                # Security boundary: only trusted workers may publish Leck replay records/objects
                if art.kind in (ArtifactKind.LECK_RECORD, ArtifactKind.LECK_OBJECT) and trust != TrustLevel.TRUSTED:
                    continue
                # Only allow uploading if accepted OR it's a rebuilt official dependency
                if verdict != Verdict.ACCEPTED and not art.is_dep_rebuild:
                    continue
                if art.size_bytes > max_bytes:
                    continue
                if (art.cache_key, art.kind) in existing_cache:
                    continue
                storage_key = self.cache_storage_key(
                    art.kind, art.cache_key, art.module, compression=art.compression
                )
            else:
                if not is_base_job or verdict != Verdict.ACCEPTED or trust != TrustLevel.TRUSTED:
                    continue
                storage_key = f"snapshots/base/{art.cache_key}.tar.zst"
            to_grant.append((art, storage_key))

        # Scale upload presigned TTL up for multi-GiB batches so trailing PUTs never expire with HTTP 403
        total_upload_bytes = sum(max(0, int(art.size_bytes)) for art, _ in to_grant)
        upload_ttl = self.cfg.storage.presign_ttl_seconds
        if total_upload_bytes > 4 * 1024**3:
            estimated_ttl = int(total_upload_bytes / (20 * 1024 * 1024)) + 1800
            upload_ttl = max(upload_ttl, min(14400, estimated_ttl))

        grants: list[PresignedGrant] = []
        for art, storage_key in to_grant:
            grants.append(
                self.storage.presign_put(
                    storage_key,
                    cache_key=art.cache_key,
                    kind=art.kind,
                    size_bytes=art.size_bytes,
                    sha256=art.sha256,
                    md5_b64=art.md5_b64,
                    compression=art.compression,
                    ttl_s=upload_ttl,
                )
            )
        return grants

    @staticmethod
    def _module_rel_dir(module: str) -> str:
        parts = [p for p in module.strip().split(".") if p and p.replace("_", "").isalnum()]
        return "/".join(parts)

    @classmethod
    def cache_storage_key(
        cls,
        kind: ArtifactKind,
        cache_key: str,
        module: str = "",
        *,
        compression: str = "",
    ) -> str:
        mod_dir = cls._module_rel_dir(module) if module else ""
        is_zstd = compression.startswith("zstd")
        if kind == ArtifactKind.OLEAN:
            ext = ".olean.zst" if is_zstd else ".olean"
            return f"artifacts/{mod_dir}/{cache_key}{ext}" if mod_dir else f"cache/olean/{cache_key}{ext}"
        if kind == ArtifactKind.LECK_RECORD:
            ext = ".leck.tar.zst" if is_zstd else ".leck.tar.gz"
            return f"artifacts/{mod_dir}/{cache_key}{ext}" if mod_dir else f"cache/leck/records/{cache_key}{ext}"
        if kind == ArtifactKind.LECK_OBJECT:
            return f"artifacts/{mod_dir}/{cache_key}.leck.obj" if mod_dir else f"cache/leck/objects/{cache_key}"
        return f"snapshots/base/{cache_key}.tar.zst"

    def trigger_base_snapshot_build(self, reason: str, target_main_sha: str | None = None) -> dict[str, Any]:
        tier = self.cfg.grh_tier if self.cfg.grh_tier in self.cfg.tiers else next(iter(self.cfg.tiers))
        sha = target_main_sha or self.store.get_kv("current_main_sha") or "HEAD"
        job_id = f"base-snap-{sha[:12]}-{uuid.uuid4().hex[:8]}"
        row, _ = self.store.create_job(
            job_id=job_id,
            task_id="internal:base-snapshot",
            kind=JobKind.BUILD_BASE_SNAPSHOT,
            tier=tier,
            module="BaseSnapshot",
            entry_file=None,
            frozen_statement="",
            statement_sha256="",
            statement_imports=[],
            submission_dag={},
            external_dag={},
            external_sources_sha256={},
            submitter=f"system:{reason}",
            submitter_github_id=None,
            submitted_at=utc_now(),
            model="",
            harness="",
            harness_version="",
            callback_url=None,
            bundle_key=None,
            bundle_sha256=None,
            file_count=0,
            max_attempts=1,
            target_main_sha=sha,
        )
        self.notify_tier(tier)
        return row

    def export_prometheus_metrics(self) -> bytes:
        status = self.store.build_status(list(self.cfg.tiers.keys()))
        for t in status.tiers:
            PROM_WORKERS_ONLINE.labels(tier=t.tier).set(t.workers_online)
            PROM_QUEUE_DEPTH.labels(tier=t.tier).set(t.jobs_queued)
        return generate_latest()

    # ── background loops ──────────────────────────────────────────────

    async def _reaper_loop(self) -> None:
        # On Master startup, grant one full lease window to all currently-running jobs so
        # restarting Master (or recovering from a brief host pause) never mass-reaps healthy workers.
        try:
            extended = self.store.extend_active_leases(self.cfg.lease_timeout_s)
            if extended:
                LOG.info(
                    "Startup lease grace: extended %d active job lease(s) by %ds",
                    extended,
                    self.cfg.lease_timeout_s,
                )
        except Exception:
            LOG.exception("Startup lease grace error")

        stall_threshold_s = max(float(self.cfg.reaper_interval_s) * 2.5, 30.0)
        last_tick = time.monotonic()
        await self._sleep(self.cfg.reaper_interval_s)

        while not self._stop.is_set():
            now_mono = time.monotonic()
            elapsed = now_mono - last_tick
            last_tick = now_mono
            try:
                if elapsed > stall_threshold_s:
                    extended = self.store.extend_active_leases(self.cfg.lease_timeout_s)
                    LOG.warning(
                        "Reaper detected Master event-loop stall (%.1fs > %.1fs); "
                        "extended %d active lease(s) by %ds instead of reaping",
                        elapsed,
                        stall_threshold_s,
                        extended,
                        self.cfg.lease_timeout_s,
                    )
                else:
                    requeued, failed = self.store.reap_expired_leases(self.cfg.lease_timeout_s)
                    for j in requeued:
                        LOG.warning("Requeued expired lease job %s (tier=%s)", j["job_id"], j["tier"])
                        self.notify_tier(j["tier"])
                    for j in failed:
                        LOG.error("Job %s failed permanently after expired worker leases", j["job_id"])
                        self.enqueue_job_event(j, "completed")
            except Exception:
                LOG.exception("Lease reaper error")
            await self._sleep(self.cfg.reaper_interval_s)

    async def _outbox_loop(self) -> None:
        try:
            retired = self.store.coalesce_obsolete_outbox()
            if retired:
                LOG.info("Retired %d obsolete running/phase web_outbox events for terminal jobs", retired)
        except Exception:
            LOG.exception("Failed to coalesce obsolete web_outbox events on startup")
        while not self._stop.is_set():
            delivered = 0
            try:
                delivered = await self.flush_outbox_once()
            except Exception:
                LOG.exception("Web outbox error")
            await self._sleep(0.1 if delivered >= 20 else 2.0)

    async def flush_outbox_once(self) -> int:
        due = self.store.due_outbox_events(limit=20)
        delivered = 0
        if not due:
            return 0
        async with httpx2.AsyncClient(timeout=20.0) as client:
            for item in due:
                raw_body = item["payload_json"].encode("utf-8")
                ts = int(time.time())
                sig = sign_webhook_body(self.cfg.web_callback_secret or "dev", ts, raw_body)
                try:
                    resp = await client.post(
                        item["target_url"],
                        content=raw_body,
                        headers={
                            "Content-Type": "application/json",
                            "X-Goldbach-CI-Timestamp": str(ts),
                            "X-Goldbach-CI-Signature": sig,
                        },
                    )
                    if 200 <= resp.status_code < 300:
                        self.store.mark_outbox_delivered(int(item["id"]))
                        delivered += 1
                    elif resp.status_code in (400, 404, 409, 410, 422):
                        err_msg = f"HTTP {resp.status_code}: {resp.text[:200]}"
                        LOG.warning(
                            "Web outbox id=%s job=%s event=%s permanently rejected (%s); dead-lettering",
                            item["id"],
                            item["job_id"],
                            item["event_type"],
                            err_msg,
                        )
                        self.store.mark_outbox_dead_letter(int(item["id"]), int(item["attempts"]) + 1, err_msg)
                    else:
                        self.store.mark_outbox_failed(
                            int(item["id"]), int(item["attempts"]) + 1, f"HTTP {resp.status_code}: {resp.text[:200]}"
                        )
                except Exception as exc:
                    err_text = str(exc).strip() or type(exc).__name__
                    self.store.mark_outbox_failed(int(item["id"]), int(item["attempts"]) + 1, err_text)
        return delivered

    async def _git_poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                sha, changed, base_changed = await asyncio.to_thread(self.repo.sync_and_scan)
                if sha and changed:
                    self.store.set_kv("current_main_sha", sha)
                    if base_changed:
                        LOG.info("Base layer changed at %s, queueing build_base_snapshot", sha[:12])
                        self.trigger_base_snapshot_build("main-base-changed", target_main_sha=sha)
            except Exception:
                LOG.exception("Git poll error")
            await self._sleep(self.cfg.github_sync.poll_interval_s)

    async def _merge_train_loop(self) -> None:
        while not self._stop.is_set():
            self._merge_train_has_more = False
            try:
                await self.run_merge_train_once()
            except Exception:
                self._merge_train_has_more = False
                LOG.exception("Merge train error")
            sleep_s = (
                min(self.cfg.github_sync.merge_backlog_interval_s, self.cfg.github_sync.merge_interval_s)
                if self._merge_train_has_more
                else self.cfg.github_sync.merge_interval_s
            )
            await self._sleep(sleep_s)

    async def reclaim_conflict_job_cache(self, job_id: str) -> tuple[int, int]:
        """Reclaim OSS/local dead-cache artifacts produced exclusively by a conflict job.

        Returns `(deleted_remote_count, evicted_local_key_count)`.
        """
        storage_items, evicted_keys = self.store.reclaim_conflict_job_artifacts(job_id)
        if not storage_items and not evicted_keys:
            return 0, 0
        deleted_remote = 0
        freed_bytes = 0
        if storage_items:
            sem = asyncio.Semaphore(16)

            async def _del_one(skey: str, sz: int) -> tuple[bool, int]:
                async with sem:
                    try:
                        await self.storage.delete(skey)
                        return True, sz
                    except Exception as exc:
                        LOG.warning("Failed deleting conflict cache object %s for job %s: %s", skey, job_id, exc)
                        return False, 0

            results = await asyncio.gather(*(_del_one(skey, sz) for skey, sz in storage_items))
            for ok, sz in results:
                if ok:
                    deleted_remote += 1
                    freed_bytes += sz
        LOG.info(
            "Reclaimed conflict dead-cache for job %s: local_evict_keys=%d remote_deleted=%d/%.1f MiB",
            job_id,
            len(evicted_keys),
            deleted_remote,
            freed_bytes / (1024 * 1024),
        )
        return deleted_remote, len(evicted_keys)

    async def run_merge_train_once(self) -> int:
        batch_size = max(1, int(self.cfg.github_sync.merge_batch_size))
        raw_pending = self.store.list_pending_archives(limit=batch_size + 1)
        has_more = len(raw_pending) > batch_size
        pending = raw_pending[:batch_size]
        self._merge_train_has_more = has_more
        if not pending:
            return 0

        # Fetch submission bundles concurrently (up to 8 in flight) while keeping
        # original FIFO ordering for deterministic merge-train commits.
        fetch_sem = asyncio.Semaphore(8)

        async def _fetch_one(job: dict[str, Any]) -> tuple[dict[str, Any], bytes | None, Exception | None]:
            if not job.get("bundle_key"):
                return job, None, None
            async with fetch_sem:
                try:
                    blob = await self.storage.get_bytes(job["bundle_key"])
                    return job, blob, None
                except Exception as exc:
                    return job, None, exc

        fetched = await asyncio.gather(*(_fetch_one(job) for job in pending))
        payloads: list[tuple[dict[str, Any], bytes]] = []
        for job, blob, exc in fetched:
            if exc is not None:
                updated = self.store.mark_job_archived(
                    job["job_id"], status=ArchiveStatus.CONFLICT, error=f"missing bundle: {exc}"
                )
                if updated:
                    self.enqueue_archived_event(updated)
                    await self.reclaim_conflict_job_cache(job["job_id"])
            elif blob is not None:
                payloads.append((job, blob))
        if not payloads:
            return 0
        outcomes = await self.repo.merge_batch(payloads)
        archived_count = 0
        for out in outcomes:
            st = ArchiveStatus.ARCHIVED if out["status"] == "archived" else ArchiveStatus.CONFLICT
            updated = self.store.mark_job_archived(
                out["job_id"],
                status=st,
                commit_sha=out.get("commit_sha"),
                pr_url=out.get("pr_url"),
                error=out.get("error"),
            )
            if updated:
                self.enqueue_archived_event(updated)
            if st == ArchiveStatus.ARCHIVED:
                archived_count += 1
            elif st == ArchiveStatus.CONFLICT:
                await self.reclaim_conflict_job_cache(out["job_id"])
        if archived_count:
            await asyncio.to_thread(self.repo.sync_and_scan)
        return archived_count

    def prune_unused_pins(self) -> int:
        """Prune bare-git commit pins no longer referenced by any active job."""
        active = self.store.list_active_pinned_shas()
        return self.repo.prune_pins(active)

    def prune_expired_logs(self) -> int:
        """Delete job logs older than `log_retention_days` (0 = retain permanently)."""
        if self.cfg.log_retention_days <= 0:
            return 0
        cutoff = time.time() - self.cfg.log_retention_days * 86400
        logs_dir = Path(self.cfg.logs_dir) / "jobs"
        if not logs_dir.is_dir():
            return 0
        removed = 0
        for f in logs_dir.glob("*.log"):
            try:
                if f.stat().st_mtime < cutoff:
                    f.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                pass
        return removed

    async def prune_expired_bundles(self, *, batch_limit: int = 200) -> int:
        """Delete expired submission `.tar.gz` bundles (`bundles/%`) past `bundle_retention_days`.

        Only deletes terminal, non-pending-archive job bundles; never touches `artifacts/` (`.olean`/`.leck`).
        """
        if self.cfg.bundle_retention_days <= 0:
            return 0
        candidates = self.store.list_expired_job_bundles(self.cfg.bundle_retention_days, limit=batch_limit)
        if not candidates:
            return 0
        removed = 0
        for job_id, bundle_key in candidates:
            if not bundle_key.startswith("bundles/"):
                continue
            try:
                await self.storage.delete(bundle_key)
                self.store.clear_job_bundle_key(job_id)
                removed += 1
            except Exception as exc:
                LOG.warning("Failed pruning expired bundle %s for job %s: %s", bundle_key, job_id, exc)
        return removed

    async def _hygiene_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.prune_expired_logs()
                pruned_bundles = await self.prune_expired_bundles()
                if pruned_bundles:
                    LOG.info("Pruned %d expired submission bundle(s) (>%dd)", pruned_bundles, self.cfg.bundle_retention_days)
                pruned_outbox = self.store.prune_delivered_outbox(14)
                if pruned_outbox:
                    LOG.info("Pruned %d delivered web_outbox row(s) (>14d)", pruned_outbox)
                self.store.prune_old_cache_evictions(30)
                self.store.prune_old_oss_traffic(90)
                self.store.optimize_db()
                pruned = await asyncio.to_thread(self.prune_unused_pins)
                if pruned:
                    LOG.info("Pruned %d unused commit pin ref(s) from proof-repo mirror", pruned)
            except Exception:
                LOG.exception("Disk hygiene error")
            await self._sleep(3600)

    async def _alert_loop(self) -> None:
        while not self._stop.is_set():
            try:
                status = self.store.build_status(list(self.cfg.tiers.keys()))
                total_queued = sum(t.jobs_queued for t in status.tiers)
                if total_queued >= self.cfg.alerts.queue_backlog_threshold:
                    await self._send_alert(
                        "queue_backlog", f"Goldbach CI queue backlog high: {total_queued} queued jobs"
                    )
            except Exception:
                LOG.exception("Alert loop error")
            await self._sleep(self.cfg.alerts.check_interval_s)

    async def _send_alert(self, rule: str, text: str) -> None:
        now = time.time()
        if now - self._last_alert_ts.get(rule, 0) < self.cfg.alerts.cooldown_seconds:
            return
        self._last_alert_ts[rule] = now
        if not self.cfg.alerts.webhook_url:
            return
        body: dict[str, Any]
        if self.cfg.alerts.webhook_kind == "feishu":
            body = {"msg_type": "text", "content": {"text": text}}
        elif self.cfg.alerts.webhook_kind == "dingtalk":
            body = {"msgtype": "text", "text": {"content": text}}
        else:
            body = {"rule": rule, "text": text, "at": datetime.now(UTC).isoformat()}
        try:
            async with httpx2.AsyncClient(timeout=8.0) as client:
                await client.post(self.cfg.alerts.webhook_url, json=body)
        except Exception as exc:
            LOG.warning("Failed to send alert %s: %s", rule, exc)

    async def _sleep(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except TimeoutError:
            pass
