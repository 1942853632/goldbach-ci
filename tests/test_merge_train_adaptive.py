"""Tests for adaptive merge-train backlog draining and configurable batch sizing."""

from __future__ import annotations

import asyncio
from typing import Any

from goldbach_ci.master.scheduler import MasterRuntime
from goldbach_ci.shared.config import GitHubSyncConfig, MasterConfig
from goldbach_ci.shared.protocol import ArchiveStatus


class _FakeStore:
    def __init__(self, pending_jobs: list[dict[str, Any]]) -> None:
        self.pending = list(pending_jobs)
        self.archived: list[tuple[str, ArchiveStatus, str | None]] = []
        self.kv: dict[str, str] = {}

    def get_kv(self, key: str) -> str | None:
        return self.kv.get(key)

    def set_kv(self, key: str, value: str) -> None:
        self.kv[key] = value

    def list_pending_archives(self, limit: int = 16) -> list[dict[str, Any]]:
        return self.pending[:limit]

    def mark_job_archived(
        self,
        job_id: str,
        *,
        status: ArchiveStatus,
        commit_sha: str | None = None,
        pr_url: str | None = None,
        error: str | None = None,
    ) -> dict[str, Any] | None:
        self.archived.append((job_id, status, error))
        self.pending = [j for j in self.pending if j["job_id"] != job_id]
        return None


class _FakeStorage:
    def __init__(self, fail_keys: set[str] | None = None) -> None:
        self.fail_keys = fail_keys or set()

    async def get_bytes(self, key: str) -> bytes:
        await asyncio.sleep(0)
        if key in self.fail_keys:
            raise FileNotFoundError(key)
        return f"blob:{key}".encode()


class _FakeRepo:
    def __init__(self, *, sync_results: list[tuple[str | None, bool, bool]] | None = None) -> None:
        self.batches: list[list[str]] = []
        self.synced = 0
        self._sync_results = list(sync_results or [])

    async def merge_batch(self, payloads: list[tuple[dict[str, Any], bytes]]) -> list[dict[str, Any]]:
        self.batches.append([job["job_id"] for job, _ in payloads])
        sha = f"{len(self.batches):040x}"
        return [
            {
                "job_id": job["job_id"],
                "status": "archived",
                "commit_sha": sha,
                "pr_url": "https://github.com/example/repo/pull/1",
            }
            for job, _ in payloads
        ]

    def sync_and_scan(self) -> tuple[str | None, bool, bool]:
        self.synced += 1
        if self._sync_results:
            return self._sync_results.pop(0)
        return (f"{self.synced:040x}", True, False)


def _make_runtime(
    pending_count: int,
    *,
    batch_size: int = 4,
    fail_keys: set[str] | None = None,
    sync_results: list[tuple[str | None, bool, bool]] | None = None,
) -> tuple[MasterRuntime, _FakeStore, _FakeRepo]:
    jobs = [
        {"job_id": f"job_{i:02d}", "bundle_key": f"bundles/job_{i:02d}.tar.gz"}
        for i in range(pending_count)
    ]
    cfg = MasterConfig(
        db_path="master.sqlite",
        logs_dir="logs",
        github_sync=GitHubSyncConfig(
            enabled=True,
            merge_interval_s=120,
            merge_backlog_interval_s=5,
            merge_batch_size=batch_size,
        ),
    )
    store = _FakeStore(jobs)
    storage = _FakeStorage(fail_keys=fail_keys)
    repo = _FakeRepo(sync_results=sync_results)
    rt = MasterRuntime(cfg, store, storage, repo)  # type: ignore[arg-type]
    return rt, store, repo


def test_run_merge_train_once_sets_has_more_and_preserves_order() -> None:
    rt, store, repo = _make_runtime(pending_count=6, batch_size=4)

    async def _run() -> None:
        n1 = await rt.run_merge_train_once()
        assert n1 == 4
        assert rt._merge_train_has_more is True
        assert repo.batches == [["job_00", "job_01", "job_02", "job_03"]]
        assert repo.synced == 1

        n2 = await rt.run_merge_train_once()
        assert n2 == 2
        assert rt._merge_train_has_more is False
        assert repo.batches[1] == ["job_04", "job_05"]
        assert repo.synced == 2
        assert store.pending == []

    asyncio.run(_run())


def test_run_merge_train_once_handles_missing_bundle_in_concurrent_fetch() -> None:
    rt, store, repo = _make_runtime(pending_count=3, batch_size=4, fail_keys={"bundles/job_01.tar.gz"})

    async def _run() -> None:
        n = await rt.run_merge_train_once()
        assert n == 2
        assert rt._merge_train_has_more is False
        assert repo.batches == [["job_00", "job_02"]]
        conflicts = [row for row in store.archived if row[1] == ArchiveStatus.CONFLICT]
        assert len(conflicts) == 1
        assert conflicts[0][0] == "job_01"

    asyncio.run(_run())


def test_merge_train_loop_uses_short_sleep_when_backlog_exists() -> None:
    rt, _store, _repo = _make_runtime(pending_count=5, batch_size=3)
    sleeps: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) >= 2:
            rt._stop.set()

    rt._sleep = _fake_sleep  # type: ignore[method-assign]

    asyncio.run(rt._merge_train_loop())
    # First batch took 3 of 5 -> backlog remains -> short sleep (5s)
    # Second batch took 2 of 2 -> drained -> normal merge_interval_s (120s)
    assert sleeps == [5, 120]


def test_run_merge_train_once_updates_current_main_sha_and_base_snapshot() -> None:
    new_sha = "b" * 40
    rt, store, _repo = _make_runtime(
        pending_count=2,
        batch_size=4,
        sync_results=[(new_sha, True, True)],
    )
    triggered: list[tuple[str, str | None]] = []

    def _fake_trigger(reason: str, target_main_sha: str | None = None) -> dict[str, Any]:
        triggered.append((reason, target_main_sha))
        return {"job_id": "base-snap-test"}

    rt.trigger_base_snapshot_build = _fake_trigger  # type: ignore[method-assign]

    async def _run() -> None:
        n = await rt.run_merge_train_once()
        assert n == 2
        assert store.get_kv("current_main_sha") == new_sha
        assert triggered == [("main-base-changed", new_sha)]

    asyncio.run(_run())


def test_sync_repo_and_record_heals_stale_current_main_sha_even_when_unchanged() -> None:
    stale_sha = "1" * 40
    actual_sha = "2" * 40
    rt, store, _repo = _make_runtime(
        pending_count=0,
        sync_results=[(actual_sha, False, False)],
    )
    store.set_kv("current_main_sha", stale_sha)

    async def _run() -> None:
        sha, changed, base_changed = await rt.sync_repo_and_record()
        assert (sha, changed, base_changed) == (actual_sha, False, False)
        assert store.get_kv("current_main_sha") == actual_sha

    asyncio.run(_run())
