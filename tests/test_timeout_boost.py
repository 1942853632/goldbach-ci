"""Tests for CI v4 Timeout Boost Control Plane (submit-time, live mid-flight, policy & concurrency quotas)."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import tarfile
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.shared.config import MasterConfig, StorageConfig, TimeoutBoostConfig
from goldbach_ci.shared.hashing import sha256_text
from goldbach_ci.shared.protocol import ResourceLimits, TrustLevel
from goldbach_ci.worker.sandbox import SandboxRunner


def _make_tar_gz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in sorted(files.items()):
            raw = content.encode("utf-8")
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def _make_cfg(tmp_path: Path, **tb_kwargs) -> MasterConfig:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        web_callback_base_url="http://web-mock/api/v1/ci-v4",
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        timeout_boost=TimeoutBoostConfig(**tb_kwargs),
    )
    cfg.ensure_runtime_secrets()
    return cfg


def _proof_payload(
    job_id: str,
    *,
    submitter: str = "alice",
    submitter_github_id: int | None = 1001,
    tier: str = "grh",
    extra_compile_timeout_s: int = 0,
    extra_replay_timeout_s: int = 0,
    timeout_boost_reason: str = "",
) -> tuple[dict, bytes]:
    stmt = "1 + 1 = 2"
    mod = f"Conjectures.Goldbach.Boost{job_id.replace('-', '')}"
    entry = f"lean/Conjectures/Goldbach/Boost{job_id.replace('-', '')}.lean"
    bundle = _make_tar_gz({entry: f"import Mathlib\ntheorem {mod} : 1 + 1 = 2 := rfl\n"})
    meta = {
        "job_id": job_id,
        "task_id": f"L-goldbach-{job_id}",
        "kind": "verify_proof",
        "tier": tier,
        "extra_compile_timeout_s": extra_compile_timeout_s,
        "extra_replay_timeout_s": extra_replay_timeout_s,
        "timeout_boost_reason": timeout_boost_reason,
        "module": mod,
        "entry_file": entry,
        "frozen_statement": stmt,
        "statement_sha256": sha256_text(stmt),
        "submitter": submitter,
        "submitter_github_id": submitter_github_id,
        "submitted_at": datetime.now(UTC).isoformat(),
    }
    return meta, bundle


@pytest.mark.parametrize("value", [-1800, 1, 1799, 1801, "1800", 1800.0, False, True, None])
def test_points_extension_rejects_invalid_metadata(value: object) -> None:
    from goldbach_ci.shared.protocol import JobSubmitMeta

    meta, _ = _proof_payload("invalid-points")
    meta["verification_extension_seconds"] = value
    with pytest.raises(ValueError, match="verification_extension_seconds"):
        JobSubmitMeta.model_validate_json(json.dumps(meta))


@pytest.mark.asyncio
@pytest.mark.parametrize("job_timeout_s", [0, 6660, 12600])
async def test_points_extension_only_extends_replay_and_survives_retry(tmp_path: Path, job_timeout_s: int) -> None:
    cfg = _make_cfg(tmp_path)
    cfg.tiers["grh"].job_timeout_s = job_timeout_s
    base = cfg.tiers["grh"]
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    web = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    token = issue_worker_jwt(
        secret=cfg.jwt_secret, worker_id="grh-1", tier="grh", trust=TrustLevel.TRUSTED,
        days=7, master_url=cfg.public_url,
    ).jwt
    worker = {"Authorization": f"Bearer {token}"}
    meta, bundle = _proof_payload("paid-points")
    paid = dict(meta, verification_extension_seconds=1800, verification_priority=True)
    files = {"bundle": ("bundle.tar.gz", bundle, "application/gzip")}
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.get("/ci/v4/capabilities")).status_code == 401
        assert (await client.post("/api/worker/v1/heartbeat", headers=worker, json={"hostname": "test-host"})).status_code == 200
        assert (await client.post(
            "/api/worker/v1/jobs/lease?wait=0", headers=worker, json={"supports_pre_replay_timeout": True},
        )).status_code == 204
        capabilities = await client.get("/ci/v4/capabilities", headers=web)
        assert capabilities.status_code == 200
        assert capabilities.json() == {
            "verification_extension_seconds": 1800, "verification_priority": True, "paid_verification_protocol": 1,
        }
        assert type(capabilities.json()["paid_verification_protocol"]) is int
        for path, headers, status in [("paid-jobs", {}, 401), ("paid-jobs", web, 202), ("jobs", web, 200)]:
            response = await client.post(f"/ci/v4/{path}", data={"meta": json.dumps(paid)}, files=files, headers=headers)
            assert response.status_code == status, response.text
            if status != 401:
                ack = response.json()
                assert ack["job_id"] == meta["job_id"]
                assert type(ack["verification_extension_seconds"]) is int
                assert ack["verification_extension_seconds"] == 1800
                assert ack["verification_priority"] is True
                assert ack["effective_replay_timeout_s"] == base.replay_timeout_s + 1800
                assert ack["effective_job_timeout_s"] == base.effective_job_timeout_s()
        for altered, code in [
            (dict(paid, verification_extension_seconds=0), "verification_extension_conflict"),
            (dict(paid, verification_priority=False), "verification_priority_conflict"),
        ]:
            mismatch = await client.post("/ci/v4/paid-jobs", data={"meta": json.dumps(altered)}, files=files, headers=web)
            assert mismatch.status_code == 409
            conflict = mismatch.json()
            assert conflict["code"] == code
            assert conflict["job_id"] == meta["job_id"]
            assert type(conflict["verification_extension_seconds"]) is int
            assert conflict["verification_extension_seconds"] == 1800
            assert conflict["verification_priority"] is True
        # A later configuration reduction applies only to new sales, not these retries or leases.
        accepted_total = base.effective_job_timeout_s()
        base.job_timeout_s = 5000
        assert (await client.get("/ci/v4/capabilities", headers=web)).json()["verification_extension_seconds"] == 0
        retry = await client.post("/ci/v4/jobs", data={"meta": json.dumps(paid)}, files=files, headers=web)
        assert retry.status_code == 200
        assert retry.json()["effective_job_timeout_s"] == accepted_total
        detail = await client.get(f"/ci/v4/jobs/{meta['job_id']}", headers=web)
        assert detail.json()["effective_job_timeout_s"] == accepted_total
        for attempt in (1, 2):
            response = await client.post(
                "/api/worker/v1/jobs/lease?wait=0", json={"supports_pre_replay_timeout": True}, headers=worker,
            )
            assert response.status_code == 200, response.text
            lease = response.json()
            assert lease["attempt"] == attempt
            limits = ResourceLimits.model_validate(lease["resource_limits"])
            assert limits.replay_timeout_s == base.replay_timeout_s + 1800
            assert limits.compile_timeout_s == base.compile_timeout_s
            assert limits.effective_job_timeout_s() == accepted_total
            assert limits.pre_replay_timeout_s + limits.replay_timeout_s == accepted_total
            hb = await client.post(
                "/api/worker/v1/heartbeat", headers=worker,
                json={"hostname": "test-host", "active_jobs": [{
                    "job_id": meta["job_id"], "lease_token": lease["lease_token"], "stage": "replaying",
                }]},
            )
            assert hb.status_code == 200, hb.text
            assert hb.json()["lease_extended_s"] == cfg.lease_timeout_s
            assert hb.json()["active_job_limits"][meta["job_id"]] == lease["resource_limits"]
            if attempt == 1:
                store = app.state.store
                with store._lock:
                    store._conn.execute("UPDATE jobs SET lease_expires_at = 0 WHERE job_id = ?", (meta["job_id"],))
                    store._conn.commit()
                requeued, failed = store.reap_expired_leases(cfg.lease_timeout_s)
                assert [row["job_id"] for row in requeued] == [meta["job_id"]]
                assert not failed


@pytest.mark.asyncio
@pytest.mark.parametrize("cap", ["replay", "job", "no-preparation-headroom"])
async def test_points_extension_respects_caps_without_affecting_normal_jobs(tmp_path: Path, cap: str) -> None:
    cfg = _make_cfg(tmp_path, **({"max_replay_timeout_s": 5000} if cap == "replay" else {}))
    if cap != "replay":
        tier = cfg.tiers["grh"]
        tier.job_timeout_s = tier.replay_timeout_s + (1799 if cap == "job" else 1800)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    web = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    meta, bundle = _proof_payload("cap-points")
    token = issue_worker_jwt(
        secret=cfg.jwt_secret, worker_id="grh-1", tier="grh", trust=TrustLevel.TRUSTED,
        days=7, master_url=cfg.public_url,
    ).jwt
    worker = {"Authorization": f"Bearer {token}"}
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.post("/api/worker/v1/heartbeat", headers=worker, json={"hostname": "test-host"})).status_code == 200
        assert (await client.post(
            "/api/worker/v1/jobs/lease?wait=0", headers=worker, json={"supports_pre_replay_timeout": True},
        )).status_code == 204
        capabilities = await client.get("/ci/v4/capabilities", headers=web)
        assert capabilities.json() == {
            "verification_extension_seconds": 0, "verification_priority": True, "paid_verification_protocol": 1,
        }
        for request_meta, status, code in [
            (dict(meta, verification_extension_seconds=1800, kind="check_statement"), 422, "verification_extension_not_supported"),
            (dict(meta, verification_extension_seconds=1800, extra_compile_timeout_s=10), 422, "conflicting_timeout_boost"),
            (dict(meta, verification_extension_seconds=1800), 409, "verification_extension_exceeds_limit"),
            (meta, 202, None),
        ]:
            response = await client.post(
                "/ci/v4/jobs", data={"meta": json.dumps(request_meta)},
                files={"bundle": ("bundle.tar.gz", bundle, "application/gzip")}, headers=web,
            )
            assert response.status_code == status, response.text
            if code:
                assert response.json()["code"] == code
                assert app.state.store.get_job_row(meta["job_id"]) is None
            else:
                ack = response.json()
                assert ack["job_id"] == meta["job_id"]
                assert type(ack["verification_extension_seconds"]) is int
                assert ack["verification_extension_seconds"] == 0
                assert ack["verification_priority"] is False
                assert ack["effective_replay_timeout_s"] == cfg.tiers["grh"].replay_timeout_s


@pytest.mark.asyncio
async def test_timeout_boost_policy_validation_and_live_extension(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)

    web_h = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    adm_h = {"Authorization": f"Bearer {cfg.admin_token}"}
    tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="grh-1",
        tier="grh",
        trust=TrustLevel.TRUSTED,
        days=7,
        master_url=cfg.public_url,
    ).jwt
    wrk_h = {"Authorization": f"Bearer {tok}"}

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Public & Web policy endpoints expose minimal 8h+8h resource ceilings
        pub_pol = (await client.get("/api/public/v1/policy/timeout-boost")).json()
        assert pub_pol["enabled"] is True
        assert pub_pol["max_compile_timeout_s"] == 28800
        assert pub_pol["max_replay_timeout_s"] == 28800
        assert "points_per_hour" not in pub_pol
        assert "step_seconds" not in pub_pol
        assert pub_pol["tiers"]["grh"]["base_compile_timeout_s"] == 3600
        assert pub_pol["tiers"]["grh"]["max_extra_compile_timeout_s"] == 25200
        assert pub_pol["tiers"]["grh"]["base_replay_timeout_s"] == 4500
        assert pub_pol["tiers"]["grh"]["max_extra_replay_timeout_s"] == 24300

        web_pol = await client.get("/ci/v4/policy/timeout-boost", headers=web_h)
        assert web_pol.status_code == 200

        # 2. Exceeding 8h ceiling rejected with 422
        meta_over, bundle_over = _proof_payload("over-1", extra_compile_timeout_s=28800)  # 3600+28800 > 28800
        r_over = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(meta_over)},
            files={"bundle": ("bundle.tar.gz", bundle_over, "application/gzip")},
            headers=web_h,
        )
        assert r_over.status_code == 422
        assert r_over.json()["code"] == "timeout_boost_exceeds_limit"

        # 3. Boosting check_statement rejected with 422
        stmt_meta = {
            "job_id": "stmt-boost-1",
            "task_id": "L-goldbach-stmt-1",
            "kind": "check_statement",
            "tier": "standard",
            "extra_compile_timeout_s": 3600,
            "module": "Conjectures.Goldbach.StmtBoost",
            "frozen_statement": "1 + 1 = 2",
            "statement_sha256": sha256_text("1 + 1 = 2"),
            "submitter": "alice",
            "submitted_at": datetime.now(UTC).isoformat(),
        }
        r_stmt = await client.post("/ci/v4/jobs", data={"meta": json.dumps(stmt_meta)}, headers=web_h)
        assert r_stmt.status_code == 422
        assert r_stmt.json()["code"] == "timeout_boost_not_supported"

        # 4. Valid submit-time boost (+2h compile, +1h replay)
        meta_ok, bundle_ok = _proof_payload(
            "boost-1",
            extra_compile_timeout_s=7200,
            extra_replay_timeout_s=3600,
            timeout_boost_reason="points:300",
        )
        r_ok = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(meta_ok)},
            files={"bundle": ("bundle.tar.gz", bundle_ok, "application/gzip")},
            headers=web_h,
        )
        assert r_ok.status_code == 202, r_ok.text
        body_ok = r_ok.json()
        assert body_ok["extra_compile_timeout_s"] == 7200
        assert body_ok["extra_replay_timeout_s"] == 3600
        assert body_ok["effective_compile_timeout_s"] == 3600 + 7200
        assert body_ok["effective_replay_timeout_s"] == 4500 + 3600
        assert body_ok["effective_job_timeout_s"] == 12600 + 7200 + 3600

        # 5. Lease job -> Worker receives boosted ResourceLimits
        lease_r = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            json={"base_snapshot_id": None},
            headers=wrk_h,
        )
        assert lease_r.status_code == 200
        lease = lease_r.json()
        assert lease["job_id"] == "boost-1"
        assert lease["resource_limits"]["compile_timeout_s"] == 10800
        assert lease["resource_limits"]["replay_timeout_s"] == 8100
        assert lease["resource_limits"]["job_timeout_s"] == 23400
        lease_token = lease["lease_token"]

        # 6. Live mid-flight additive boost via Web API with idempotency_key
        b1 = await client.post(
            "/ci/v4/jobs/boost-1/timeout-boost",
            json={"add_compile_timeout_s": 3600, "reason": "points:+100", "idempotency_key": "redeem-42"},
            headers=web_h,
        )
        assert b1.status_code == 200, b1.text
        b1_json = b1.json()
        assert b1_json["applied"] is True
        assert b1_json["idempotent_replay"] is False
        assert b1_json["extra_compile_timeout_s"] == 10800
        assert b1_json["effective_compile_timeout_s"] == 14400

        # Idempotent replay must NOT double-add
        b1_dup = await client.post(
            "/ci/v4/jobs/boost-1/timeout-boost",
            json={"add_compile_timeout_s": 3600, "reason": "points:+100", "idempotency_key": "redeem-42"},
            headers=web_h,
        )
        assert b1_dup.status_code == 200
        assert b1_dup.json()["applied"] is False
        assert b1_dup.json()["idempotent_replay"] is True
        assert b1_dup.json()["extra_compile_timeout_s"] == 10800

        # 7. Worker heartbeat receives live updated active_job_limits!
        hb = await client.post(
            "/api/worker/v1/heartbeat",
            json={
                "hostname": "test-host",
                "active_jobs": [
                    {"job_id": "boost-1", "lease_token": lease_token, "stage": "compiling", "progress": "1/2"}
                ],
            },
            headers=wrk_h,
        )
        assert hb.status_code == 200
        hb_json = hb.json()
        assert "boost-1" in hb_json["active_job_limits"]
        assert hb_json["active_job_limits"]["boost-1"]["compile_timeout_s"] == 14400
        assert hb_json["active_job_limits"]["boost-1"]["job_timeout_s"] == 27000

        # 8. Shrinking a running job's boost is rejected
        shrink = await client.post(
            "/api/admin/v1/jobs/boost-1/timeout-boost",
            json={"extra_compile_timeout_s": 0},
            headers=adm_h,
        )
        assert shrink.status_code == 422
        assert shrink.json()["detail"]["code"] == "timeout_boost_cannot_shrink"

        # 9. Once job reaches `replaying`, adding compile time is rejected (409), while adding replay time works!
        ph = await client.post(
            "/api/worker/v1/jobs/boost-1/phase",
            json={"lease_token": lease_token, "phase": "replaying", "detail": "leck match"},
            headers=wrk_h,
        )
        assert ph.status_code == 200

        late_compile = await client.post(
            "/ci/v4/jobs/boost-1/timeout-boost",
            json={"add_compile_timeout_s": 3600},
            headers=web_h,
        )
        assert late_compile.status_code == 409
        assert late_compile.json()["detail"]["code"] == "compile_phase_already_passed"

        live_replay = await client.post(
            "/ci/v4/jobs/boost-1/timeout-boost",
            json={"add_replay_timeout_s": 3600, "reason": "points:+100 replay"},
            headers=web_h,
        )
        assert live_replay.status_code == 200
        assert live_replay.json()["extra_replay_timeout_s"] == 7200
        assert live_replay.json()["effective_replay_timeout_s"] == 4500 + 7200

        # 10. Job detail includes audit history & effective limits
        det = (await client.get("/api/admin/v1/jobs/boost-1", headers=adm_h)).json()
        assert det["extra_compile_timeout_s"] == 10800
        assert det["extra_replay_timeout_s"] == 7200
        assert det["effective_compile_timeout_s"] == 14400
        assert det["effective_replay_timeout_s"] == 11700
        assert len(det["timeout_boost_history"]) == 3
        assert [h["source"] for h in det["timeout_boost_history"]] == ["submit", "web", "web"]

        # 11. Admin PATCH policy updates runtime config & persists across restart
        patch_r = await client.patch(
            "/api/admin/v1/policy/timeout-boost",
            json={"max_compile_timeout_s": 21600, "max_concurrent_boosted_global": 2, "enabled": False},
            headers=adm_h,
        )
        assert patch_r.status_code == 200
        pj = patch_r.json()
        assert pj["enabled"] is False
        assert pj["max_compile_timeout_s"] == 21600
        assert pj["max_concurrent_boosted_global"] == 2

        # Web submit-time boost now rejected while disabled
        m_dis, b_dis = _proof_payload("boost-disabled", extra_compile_timeout_s=3600)
        r_dis = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(m_dis)},
            files={"bundle": ("bundle.tar.gz", b_dis, "application/gzip")},
            headers=web_h,
        )
        assert r_dis.status_code == 422
        assert r_dis.json()["code"] == "timeout_boost_disabled"

    # Re-open app on same SQLite DB -> verify PATCH persisted via kv_state
    app2 = create_app(cfg, repo=repo, start_loops=False)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app2), base_url="http://testserver") as c2:
        pol2 = (await c2.get("/api/admin/v1/policy/timeout-boost", headers=adm_h)).json()
        assert pol2["enabled"] is False
        assert pol2["max_compile_timeout_s"] == 21600
        assert pol2["max_concurrent_boosted_global"] == 2


@pytest.mark.asyncio
async def test_boosted_concurrency_quotas_prevent_head_of_line_blocking(tmp_path: Path) -> None:
    cfg = _make_cfg(
        tmp_path,
        max_concurrent_boosted_global=2,
        max_concurrent_boosted_per_submitter=1,
    )
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)

    web_h = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    workers = [
        {
            "Authorization": f"Bearer {issue_worker_jwt(secret=cfg.jwt_secret, worker_id=f'grh-{i}', tier='grh', trust=TrustLevel.TRUSTED, days=7, master_url=cfg.public_url).jwt}"
        }
        for i in range(1, 5)
    ]

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # Enqueue: alice_b1 (boosted), alice_b2 (boosted), bob_b1 (boosted), carol_b1 (boosted), normal_1 (not boosted)
        specs = [
            ("alice-b1", "alice", 101, 3600),
            ("alice-b2", "alice", 101, 3600),
            ("bob-b1", "bob", 102, 3600),
            ("carol-b1", "carol", 103, 3600),
            ("normal-1", "dave", 104, 0),
        ]
        for jid, sub, uid, ec in specs:
            m, b = _proof_payload(jid, submitter=sub, submitter_github_id=uid, extra_compile_timeout_s=ec)
            r = await client.post(
                "/ci/v4/jobs",
                data={"meta": json.dumps(m)},
                files={"bundle": ("bundle.tar.gz", b, "application/gzip")},
                headers=web_h,
            )
            assert r.status_code == 202, r.text

        # Worker 1 gets alice-b1
        l1 = (await client.post("/api/worker/v1/jobs/lease?wait=0", json={}, headers=workers[0])).json()
        assert l1["job_id"] == "alice-b1"

        # Worker 2 skips alice-b2 (per-submitter cap=1) and gets bob-b1 (global boosted now=2/2)
        l2 = (await client.post("/api/worker/v1/jobs/lease?wait=0", json={}, headers=workers[1])).json()
        assert l2["job_id"] == "bob-b1"

        # Worker 3 skips alice-b2 & carol-b1 (global cap=2/2) and immediately leases normal-1 (no HOL blocking!)
        l3 = (await client.post("/api/worker/v1/jobs/lease?wait=0", json={}, headers=workers[2])).json()
        assert l3["job_id"] == "normal-1"

        # Worker 4 sees 204 because remaining queued jobs are both boosted while global cap is 2/2
        l4 = await client.post("/api/worker/v1/jobs/lease?wait=0", json={}, headers=workers[3])
        assert l4.status_code == 204

        # Finish bob-b1 -> global boosted drops to 1/2 -> Worker 4 leases carol-b1 (alice still at 1/1)
        res_bob = await client.post(
            "/api/worker/v1/jobs/bob-b1/result",
            json={"lease_token": l2["lease_token"], "verdict": "accepted"},
            headers=workers[1],
        )
        assert res_bob.status_code == 200

        l4_after = (await client.post("/api/worker/v1/jobs/lease?wait=0", json={}, headers=workers[3])).json()
        assert l4_after["job_id"] == "carol-b1"


@pytest.mark.asyncio
async def test_admin_tier_default_timeout_override_and_reset(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)

    web_h = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    adm_h = {"Authorization": f"Bearer {cfg.admin_token}"}
    tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="grh-t1",
        tier="grh",
        trust=TrustLevel.TRUSTED,
        days=7,
        master_url=cfg.public_url,
    ).jwt
    wrk_h = {"Authorization": f"Bearer {tok}"}

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # 1. Update grh default timeouts live via Admin API
        r = await client.patch(
            "/api/admin/v1/tiers/grh/timeouts",
            json={
                "compile_timeout_s": 7200,
                "replay_timeout_s": 10800,
                "dep_compile_timeout_s": 5400,
                "cache_fetch_timeout_s": 1200,
                "job_timeout_s": 25200,
            },
            headers=adm_h,
        )
        assert r.status_code == 200, r.text
        pol = r.json()
        grh = pol["tiers"]["grh"]
        assert grh["has_override"] is True
        assert grh["base_compile_timeout_s"] == 7200
        assert grh["base_replay_timeout_s"] == 10800
        assert grh["base_dep_compile_timeout_s"] == 5400
        assert grh["base_cache_fetch_timeout_s"] == 1200
        assert grh["base_job_timeout_s"] == 25200
        assert grh["max_extra_compile_timeout_s"] == 28800 - 7200
        assert grh["max_extra_replay_timeout_s"] == 28800 - 10800

        # 2. Newly leased ordinary job gets the updated tier defaults immediately
        m, b = _proof_payload("tier-ov-1")
        sub_r = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(m)},
            files={"bundle": ("bundle.tar.gz", b, "application/gzip")},
            headers=web_h,
        )
        assert sub_r.status_code == 202
        lease = (await client.post("/api/worker/v1/jobs/lease?wait=0", json={}, headers=wrk_h)).json()
        assert lease["resource_limits"]["compile_timeout_s"] == 7200
        assert lease["resource_limits"]["replay_timeout_s"] == 10800
        assert lease["resource_limits"]["dep_compile_timeout_s"] == 5400
        assert lease["resource_limits"]["cache_fetch_timeout_s"] == 1200
        assert lease["resource_limits"]["job_timeout_s"] == 25200

        # 3. /api/admin/v1/tiers reflects live override
        tiers_resp = (await client.get("/api/admin/v1/tiers", headers=adm_h)).json()
        assert tiers_resp["grh"]["compile_timeout_s"] == 7200
        assert tiers_resp["grh"]["replay_timeout_s"] == 10800

    # 4. Persists across restart, and DELETE cleanly reverts to TOML defaults
    app2 = create_app(cfg, repo=repo, start_loops=False)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app2), base_url="http://testserver") as c2:
        pol2 = (await c2.get("/api/admin/v1/policy/timeout-boost", headers=adm_h)).json()
        assert pol2["tiers"]["grh"]["has_override"] is True
        assert pol2["tiers"]["grh"]["base_compile_timeout_s"] == 7200

        rst = await c2.delete("/api/admin/v1/tiers/grh/timeouts", headers=adm_h)
        assert rst.status_code == 200
        rst_grh = rst.json()["tiers"]["grh"]
        assert rst_grh["has_override"] is False
        assert rst_grh["base_compile_timeout_s"] == 3600
        assert rst_grh["base_replay_timeout_s"] == 4500


@pytest.mark.asyncio
async def test_sandbox_live_deadline_fn_extension(tmp_path: Path) -> None:
    runner = SandboxRunner(mode="subprocess")
    limits = ResourceLimits(cpus=1.0, memory_mb=512, compile_timeout_s=60, replay_timeout_s=60)
    extra = [0.0]
    t0 = time.monotonic()

    async def extend_soon() -> None:
        await asyncio.sleep(0.15)
        extra[0] = 2.0

    ext_task = asyncio.create_task(extend_soon())
    try:
        res = await runner.run(
            [sys.executable, "-c", "import time; time.sleep(0.6); print('ok')"],
            cwd=tmp_path,
            env={},
            limits=limits,
            timeout_s=0.35,
            deadline_fn=lambda: t0 + 0.35 + extra[0],
        )
    finally:
        await ext_task

    assert res.timed_out is False
    assert res.returncode == 0
    assert "ok" in res.stdout
