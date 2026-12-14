"""Tests for CI v4 priority queue ordering, system precedence, and anti-starvation quotas."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.shared.config import MasterConfig, PriorityQueueConfig, StandardFastLaneConfig, StorageConfig
from goldbach_ci.shared.hashing import sha256_text
from goldbach_ci.shared.protocol import BundleProfile, JobKind, ResourceLimits, TrustLevel


def _make_tar_gz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in sorted(files.items()):
            raw = content.encode("utf-8")
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def _insert_job(
    store: MasterStore,
    job_id: str,
    *,
    submitter: str = "alice",
    kind: JobKind = JobKind.VERIFY_PROOF,
    tier: str = "grh",
    priority: int = 0,
    verification_priority: bool = False,
    verification_extension_seconds: int = 0,
    bundle_profile: BundleProfile = BundleProfile.STANDARD,
    submitted_at: datetime | None = None,
) -> dict:
    ts = submitted_at or datetime.now(UTC)
    row, created = store.create_job(
        job_id=job_id,
        task_id=f"L-task-{job_id}",
        kind=kind,
        tier=tier,
        module=f"Conjectures.Cuts.{job_id}",
        entry_file=f"Conjectures/Cuts/{job_id}.lean" if kind != JobKind.CHECK_STATEMENT else None,
        frozen_statement="theorem t : True := by trivial",
        statement_sha256=sha256_text("theorem t : True := by trivial"),
        statement_imports=[],
        submission_dag={},
        external_dag={},
        external_sources_sha256={},
        submitter=submitter,
        submitter_github_id=None,
        submitted_at=ts,
        model="test",
        harness="cli",
        harness_version="1.0",
        callback_url=None,
        bundle_key=None,
        bundle_sha256=None,
        file_count=1,
        priority=priority,
        verification_priority=verification_priority,
        verification_extension_seconds=verification_extension_seconds,
        bundle_profile=bundle_profile,
    )
    assert created is True
    return row


def test_priority_ordering_and_system_precedence(tmp_path: Path) -> None:
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    try:
        t0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)
        _insert_job(store, "norm_1", submitter="bob", priority=0, submitted_at=t0)
        _insert_job(store, "norm_2", submitter="carol", priority=0, submitted_at=t0 + timedelta(seconds=1))
        _insert_job(store, "prio_1", submitter="alice", priority=10, submitted_at=t0 + timedelta(seconds=2))
        _insert_job(store, "prio_mid", submitter="dave", priority=5, submitted_at=t0 + timedelta(seconds=3))
        _insert_job(
            store,
            "asm_1",
            submitter="goldbach-assembly",
            priority=0,
            submitted_at=t0 + timedelta(seconds=4),
        )
        _insert_job(
            store,
            "base_1",
            submitter="system",
            kind=JobKind.BUILD_BASE_SNAPSHOT,
            priority=0,
            submitted_at=t0 + timedelta(seconds=5),
        )

        order = []
        for i in range(6):
            leased = store.lease_next_job(
                worker_id=f"w-{i}",
                tier="grh",
                base_snapshot_id=None,
                lease_timeout_s=60,
            )
            assert leased is not None
            order.append(leased["job_id"])

        assert order == ["base_1", "asm_1", "prio_1", "prio_mid", "norm_1", "norm_2"]
    finally:
        store.close()


def test_priority_anti_starvation_quotas_and_head_of_line_fallback(tmp_path: Path) -> None:
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    try:
        # Enqueue 70 priority jobs for alice (> LIMIT 64 candidate window), plus a quota-exempt
        # check_statement, another submitter's priority job, and a normal job.
        for i in range(70):
            _insert_job(store, f"alice_p_{i:02d}", submitter="alice", priority=10)
        _insert_job(
            store,
            "stmt_prio",
            submitter="alice",
            kind=JobKind.CHECK_STATEMENT,
            priority=10,
        )
        _insert_job(store, "charlie_prio", submitter="charlie", priority=10)
        _insert_job(store, "bob_norm", submitter="bob", priority=0)

        # Worker 1 gets alice's first priority proof (alice now at per_submitter=1, global=1)
        first = store.lease_next_job(
            worker_id="w-1",
            tier="grh",
            base_snapshot_id=None,
            lease_timeout_s=60,
            max_concurrent_priority_global=2,
            max_concurrent_priority_per_submitter=1,
        )
        assert first is not None and first["job_id"] == "alice_p_00"

        # Worker 2: alice's remaining 69 proofs exceed LIMIT 64; fallback picks exempt check_statement first
        second = store.lease_next_job(
            worker_id="w-2",
            tier="grh",
            base_snapshot_id=None,
            lease_timeout_s=60,
            max_concurrent_priority_global=2,
            max_concurrent_priority_per_submitter=1,
        )
        assert second is not None and second["job_id"] == "stmt_prio"

        # Worker 3: global priority cap=2 still has 1 slot; fallback picks unthrottled charlie_prio (global=2)
        third = store.lease_next_job(
            worker_id="w-3",
            tier="grh",
            base_snapshot_id=None,
            lease_timeout_s=60,
            max_concurrent_priority_global=2,
            max_concurrent_priority_per_submitter=1,
        )
        assert third is not None and third["job_id"] == "charlie_prio"

        # Worker 4: global priority cap=2 is now full; fallback picks bob_norm (priority=0)
        fourth = store.lease_next_job(
            worker_id="w-4",
            tier="grh",
            base_snapshot_id=None,
            lease_timeout_s=60,
            max_concurrent_priority_global=2,
            max_concurrent_priority_per_submitter=1,
        )
        assert fourth is not None and fourth["job_id"] == "bob_norm"
    finally:
        store.close()


@pytest.mark.parametrize("priority_only", [False, True])
def test_legacy_worker_filters_paid_extensions_before_quota_fallback_limit(tmp_path: Path, priority_only: bool) -> None:
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    try:
        def lease(worker_id: str):
            return store.lease_next_job(
                worker_id=worker_id, tier="grh", base_snapshot_id=None, lease_timeout_s=60,
                max_concurrent_priority_global=2 if priority_only else 1,
                max_concurrent_priority_per_submitter=1,
            )

        for i in range(65):
            _insert_job(store, f"blocked_{i:02d}", priority=10)
        assert lease("running")["job_id"] == "blocked_00"

        for i in range(65):
            _insert_job(
                store, f"paid_{i:02d}", submitter="bob", priority=9 if priority_only else 0,
                verification_extension_seconds=1800,
            )
        _insert_job(store, "compatible", submitter="carol", verification_priority=priority_only)

        assert lease("legacy")["job_id"] == "compatible"
        assert lease("legacy-idle") is None
    finally:
        store.close()


def test_priority_global_quota_lets_normal_job_run(tmp_path: Path) -> None:
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    try:
        _insert_job(store, "p1", submitter="alice", priority=10)
        _insert_job(store, "p2", submitter="dave", priority=10)
        _insert_job(store, "n1", submitter="bob", priority=0)

        j1 = store.lease_next_job(
            worker_id="w-1",
            tier="grh",
            base_snapshot_id=None,
            lease_timeout_s=60,
            max_concurrent_priority_global=1,
            max_concurrent_priority_per_submitter=2,
        )
        assert j1 is not None and j1["job_id"] == "p1"

        # Global priority limit = 1 is now saturated -> normal job n1 must be claimed instead of p2!
        j2 = store.lease_next_job(
            worker_id="w-2",
            tier="grh",
            base_snapshot_id=None,
            lease_timeout_s=60,
            max_concurrent_priority_global=1,
            max_concurrent_priority_per_submitter=2,
        )
        assert j2 is not None and j2["job_id"] == "n1"
    finally:
        store.close()


@pytest.mark.asyncio
async def test_legacy_paid_budget_is_frozen_at_startup(tmp_path: Path) -> None:
    cfg = MasterConfig(
        db_path=str(tmp_path / "master.sqlite"), logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        tiers={"grh": ResourceLimits(cpus=4, memory_mb=1024, compile_timeout_s=3600, replay_timeout_s=3600)},
    )
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    try:
        _insert_job(store, "legacy-paid", verification_extension_seconds=1800, bundle_profile=BundleProfile.EXTENDED)
        _insert_job(store, "retired-tier-paid", tier="retired", verification_extension_seconds=1800)
        create_app(cfg, store=store, start_loops=False)
        assert store.get_job_row("legacy-paid")["verification_limits_json"]
        assert store.get_job_row("retired-tier-paid")["verification_limits_json"] is None
        cfg.tiers["grh"].replay_timeout_s = 120
        app = create_app(cfg, store=store, start_loops=False)
        token = issue_worker_jwt(
            secret=cfg.jwt_secret, worker_id="worker", tier="grh", trust=TrustLevel.TRUSTED,
            days=7, master_url=cfg.public_url,
        ).jwt
        headers = {"Authorization": f"Bearer {token}"}
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
            endpoint = "/api/worker/v1/jobs/lease?wait=0"
            compatible = {"supports_pre_replay_timeout": True, "supports_bundle_profiles": True}
            assert (await client.post(endpoint, headers=headers, json=compatible)).status_code == 204
            assert (await client.post(
                "/api/worker/v1/heartbeat", headers=headers, json={"hostname": "worker"},
            )).status_code == 200
            with store._lock:
                store._conn.execute("UPDATE workers SET last_heartbeat_at = 0 WHERE worker_id = ?", ("worker",))
                store._conn.commit()
            assert (await client.post(endpoint, headers=headers, json=compatible)).status_code == 204
            assert not app.state.runtime.has_compatible_worker("grh")
            assert (await client.post(
                "/api/worker/v1/heartbeat", headers=headers, json={"hostname": "worker"},
            )).status_code == 200
            assert (await client.post(
                endpoint, headers=headers, json={"supports_bundle_profiles": True},
            )).status_code == 204
            assert (await client.post(
                endpoint, headers=headers, json={"supports_pre_replay_timeout": True},
            )).status_code == 204
            assert app.state.runtime.has_compatible_worker("grh")
            assert not app.state.runtime.has_compatible_worker("grh", bundle_profile="extended")
            assert not app.state.runtime.has_compatible_worker("standard")
            response = await client.post(endpoint, headers=headers, json=compatible)
            assert response.status_code == 200, response.text
            assert response.json()["job_id"] == "legacy-paid"
            limits = ResourceLimits.model_validate(response.json()["resource_limits"])
            assert limits.replay_timeout_s == 5400
            assert limits.pre_replay_timeout_s + limits.replay_timeout_s == limits.job_timeout_s
            retired_token = issue_worker_jwt(
                secret=cfg.jwt_secret, worker_id="retired-worker", tier="retired", trust=TrustLevel.TRUSTED,
                days=7, master_url=cfg.public_url,
            ).jwt
            retired = {"Authorization": f"Bearer {retired_token}"}
            assert (await client.post(
                "/api/worker/v1/heartbeat", headers=retired, json={"hostname": "retired-worker"},
            )).status_code == 200
            assert (await client.post(endpoint, headers=retired, json=compatible)).status_code == 204
    finally:
        store.close()


@pytest.mark.asyncio
async def test_submit_api_accepts_priority_and_validates_bounds(tmp_path: Path) -> None:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        web_callback_base_url="http://web-mock/api/v1/ci-v4",
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        route_all_to_grh=True,
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        priority_queue=PriorityQueueConfig(
            max_concurrent_priority_global=4,
            max_concurrent_priority_per_submitter=2,
        ),
        tiers={
            "grh": ResourceLimits(
                cpus=16.0,
                memory_mb=65536,
                compile_timeout_s=10800,
                replay_timeout_s=10800,
                job_timeout_s=28800,
            ),
        },
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    stmt = "1 + 1 = 2"
    archive = _make_tar_gz(
        {"lean/Conjectures/Cuts/PrioTest.lean": "import Mathlib\n\ntheorem Conjectures.Cuts.PrioTest : 1 + 1 = 2 := rfl\n"}
    )

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        headers = {"Authorization": f"Bearer {cfg.web_token}"}
        # 1. Explicit priority = 10
        meta_hi = {
            "job_id": "job_prio_hi_01",
            "task_id": "L-prio-01",
            "kind": "verify_proof",
            "tier": "grh",
            "priority": 10,
            "module": "Conjectures.Cuts.PrioTest",
            "entry_file": "lean/Conjectures/Cuts/PrioTest.lean",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "submitter": "publisher-1",
            "submitted_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        }
        r1 = await client.post(
            "/ci/v4/jobs",
            headers=headers,
            data={"meta": json.dumps(meta_hi)},
            files={"bundle": ("bundle.tar.gz", archive, "application/gzip")},
        )
        assert r1.status_code == 202, r1.text
        assert r1.json()["priority"] == 10

        # 2. Backward-compatible omission defaults to priority = 0
        meta_norm = dict(meta_hi, job_id="job_prio_norm_01")
        meta_norm.pop("priority")
        r2 = await client.post(
            "/ci/v4/jobs",
            headers=headers,
            data={"meta": json.dumps(meta_norm)},
            files={"bundle": ("bundle.tar.gz", archive, "application/gzip")},
        )
        assert r2.status_code == 202, r2.text
        assert r2.json()["priority"] == 0

        # 3. Out-of-bounds priority rejected with 422
        meta_bad = dict(meta_hi, job_id="job_prio_bad_01", priority=99)
        r3 = await client.post(
            "/ci/v4/jobs",
            headers=headers,
            data={"meta": json.dumps(meta_bad)},
            files={"bundle": ("bundle.tar.gz", archive, "application/gzip")},
        )
        assert r3.status_code == 422

        # 4. Detail endpoint surfaces priority
        rd = await client.get("/ci/v4/jobs/job_prio_hi_01", headers=headers)
        assert rd.status_code == 200
        assert rd.json()["priority"] == 10


@pytest.mark.asyncio
async def test_verification_priority_contract_and_worker_leases(tmp_path: Path) -> None:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        web_callback_base_url="http://web-mock/api/v1/ci-v4",
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        route_all_to_grh=True,
        standard_fast_lane=StandardFastLaneConfig(enabled=True),
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        priority_queue=PriorityQueueConfig(
            max_concurrent_priority_global=6, max_concurrent_priority_per_submitter=1,
        ),
        tiers={
            tier: ResourceLimits(cpus=4, memory_mb=16384, compile_timeout_s=3600, replay_timeout_s=3600)
            for tier in ("grh", "standard")
        },
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    web = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    stmt = "1 + 1 = 2"
    archive = _make_tar_gz(
        {"lean/Conjectures/Cuts/PrioTest.lean": "import Mathlib\n\ntheorem Conjectures.Cuts.PrioTest : 1 + 1 = 2 := rfl\n"}
    )

    def worker(worker_id: str, tier: str = "grh") -> dict[str, str]:
        token = issue_worker_jwt(
            secret=cfg.jwt_secret, worker_id=worker_id, tier=tier, trust=TrustLevel.TRUSTED,
            days=7, master_url=cfg.public_url,
        ).jwt
        return {"Authorization": f"Bearer {token}"}

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=cfg.public_url) as client:
        async def submit(job_id: str, headers: dict[str, str] = web, **overrides):
            meta = {
                "job_id": job_id, "task_id": f"L-task-{job_id}", "kind": "verify_proof", "tier": "grh",
                "module": "Conjectures.Cuts.PrioTest", "entry_file": "lean/Conjectures/Cuts/PrioTest.lean",
                "frozen_statement": stmt, "statement_sha256": sha256_text(stmt),
                "submitter": job_id, "submitted_at": "2026-12-12T10:00:00Z", **overrides,
            }
            return await client.post(
                "/ci/v4/jobs", headers=headers, data={"meta": json.dumps(meta)},
                files={"bundle": ("bundle.tar.gz", archive, "application/gzip")},
            )

        async def lease(worker_id: str, expected: str, tier: str = "grh"):
            response = await client.post("/api/worker/v1/jobs/lease?wait=0", json={}, headers=worker(worker_id, tier))
            assert response.status_code == 200, response.text
            assert response.json()["job_id"] == expected
            return response.json()

        assert (await client.get("/ci/v4/capabilities")).status_code == 401
        capabilities = await client.get("/ci/v4/capabilities", headers=web)
        assert capabilities.json().get("verification_priority") is True
        assert (await submit("unauthorized", {}, verification_priority=True)).status_code == 401
        for value in ("true", "false", 0, 1, 1.0, None, [], {}):
            invalid = await submit("invalid", verification_priority=value)
            assert (invalid.status_code, invalid.json()["code"]) == (422, "invalid_meta_json")
        statement = await submit("statement", kind="check_statement", verification_priority=True)
        assert (statement.status_code, statement.json()["code"]) == (422, "verification_priority_not_supported")

        assert (await submit("already-running")).status_code == 202
        running = await lease("grh-running", "already-running")
        for job_id, options in [
            ("normal-first", {}), ("normal-second", {"verification_priority": False}),
            ("paid-first", {"verification_priority": True, "submitter": "alice", "submitter_github_id": 123}),
            ("paid-alice-next", {"verification_priority": True, "submitter": "renamed", "submitter_github_id": 123}),
            ("paid-refute", {"verification_priority": True, "kind": "refute", "priority": 10}),
            ("admin-priority", {"priority": 1}), ("official", {"submitter": "goldbach-assembly"}),
        ]:
            response = await submit(job_id, **options)
            assert response.status_code == 202, response.text
            assert response.json()["tier"] == "grh"
        store = app.state.store
        _insert_job(store, "base", kind=JobKind.BUILD_BASE_SNAPSHOT)
        # Force both per-user and global quota fallback past the 64-row candidate window.
        for i in range(65):
            _insert_job(store, f"paid-blocked-{i}", submitter="blocked-user", verification_priority=True)
        _insert_job(store, "paid-fallback", submitter="another-user", verification_priority=True)

        assert (await submit("normal-first", verification_priority=False)).status_code == 200
        original = store.get_job_row("paid-refute")
        fast_retry = await submit("paid-refute", verification_priority=True, priority=9, tier="retired-tier")
        assert fast_retry.status_code == 200, fast_retry.text
        assert fast_retry.json()["priority"] == 10
        assert original["priority"] == 10
        assert fast_retry.json()["tier"] == "grh"
        assert original["verification_priority"] == 1
        assert store.get_job_row("paid-refute") == original
        with store._lock:
            store._conn.execute(
                "UPDATE jobs SET created_at = ? WHERE job_id IN ('paid-first', 'paid-alice-next', 'paid-refute')",
                ("2026-12-12T10:00:00Z",),
            )
            store._conn.commit()
        for job_id, options in [("paid-refute", {}), ("normal-first", {"verification_priority": True})]:
            conflict = await submit(job_id, **options)
            assert (conflict.status_code, conflict.json()["code"]) == (409, "verification_priority_conflict")

        hb = await client.post(
            "/api/worker/v1/heartbeat", headers=worker("std-online", "standard"), json={"hostname": "std"},
        )
        assert hb.status_code == 200, hb.text
        capabilities = await client.get("/ci/v4/capabilities", headers=web)
        assert capabilities.json()["verification_extension_seconds"] == 0
        unavailable = await submit("no-compatible-worker", verification_extension_seconds=1800)
        assert unavailable.status_code == 409, unavailable.text
        assert app.state.store.get_job_row("no-compatible-worker") is None

        async def advertise(worker_id: str, tier: str, *, supported: bool = True):
            headers = worker(worker_id, tier)
            heartbeat = await client.post("/api/worker/v1/heartbeat", headers=headers, json={"hostname": worker_id})
            assert heartbeat.status_code == 200, heartbeat.text
            poll = await client.post(
                "/api/worker/v1/jobs/lease?wait=0", headers=headers,
                json={"supports_pre_replay_timeout": supported},
            )
            assert poll.status_code in (200, 204), poll.text

        fast = await submit("fast-paid", verification_priority=True)
        assert fast.status_code == 202, fast.text
        assert fast.json()["tier"] == "standard"
        await lease("std-online", "fast-paid", "standard")

        for i, job_id in enumerate([
            "base", "official", "paid-refute", "admin-priority", "paid-first", "paid-blocked-0",
            "paid-fallback", "normal-first", "normal-second",
        ]):
            await lease(f"grh-{i}", job_id)
        unchanged = app.state.store.get_job_row("already-running")
        assert unchanged["status"] == "running"
        assert unchanged["lease_token"] == running["lease_token"]

        await advertise("compatible-grh", "grh")
        assert (await client.get("/ci/v4/capabilities", headers=web)).json()["verification_extension_seconds"] == 0
        fallback = await submit("paid-grh-fallback", verification_extension_seconds=1800)
        assert fallback.status_code == 202, fallback.text
        assert fallback.json()["tier"] == "grh"

        await advertise("compatible-std", "standard")
        assert (await client.get("/ci/v4/capabilities", headers=web)).json()["verification_extension_seconds"] == 1800
        fast_extension = await submit("paid-fast-extension", verification_extension_seconds=1800)
        assert fast_extension.status_code == 202, fast_extension.text
        assert fast_extension.json()["tier"] == "standard"
        assert (await client.post(
            "/api/worker/v1/jobs/lease?wait=0", headers=worker("std-online", "standard"), json={},
        )).status_code == 204

        assert app.state.runtime.has_compatible_worker("grh")
        store.set_worker_drain("compatible-grh", True)
        assert not app.state.runtime.has_compatible_worker("grh")
        await advertise("compatible-std", "standard", supported=False)
        assert not app.state.runtime.has_compatible_worker("standard")
