"""Tests for CI v4 branding/versioning, /ci/v4/* routes, and server-side paginated Admin job history."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import pytest

from goldbach_ci import __version__
from goldbach_ci.master.app import create_app
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.shared.config import MasterConfig, StorageConfig
from goldbach_ci.shared.hashing import sha256_text


def _make_tar_gz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in sorted(files.items()):
            raw = content.encode("utf-8")
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


@pytest.mark.asyncio
async def test_v4_version_routes_and_paginated_jobs(tmp_path: Path) -> None:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Version aligned to 4.5.18 & public status includes high-signal analytics
        st = await client.get("/api/public/v1/status")
        assert st.status_code == 200
        body = st.json()
        assert body["service_version"] == "4.5.18"
        assert __version__ == "4.5.18"
        assert len(body["hourly_24h"]) == 24
        assert body["error_breakdown_24h"] == []
        assert body["cache_pool_objects"] == 0
        assert "compile_p50_ms" in body["stage_latency_24h"]

        # 2. Submit 5 jobs via /ci/v4/jobs
        stmt = "1 + 1 = 2"
        for i in range(5):
            mod = f"Conjectures.Goldbach.PageTest{i}"
            entry = f"lean/Conjectures/Goldbach/PageTest{i}.lean"
            bundle = _make_tar_gz({entry: f"import Mathlib\ntheorem {mod} : 1 + 1 = 2 := rfl\n"})
            meta = {
                "job_id": f"v4-page-{i}",
                "task_id": f"L-goldbach-page-{i}",
                "kind": "verify_proof",
                "tier": "standard",
                "compile_profile": "2j1t" if i == 0 else None,
                "module": mod,
                "entry_file": entry,
                "frozen_statement": stmt,
                "statement_sha256": sha256_text(stmt),
                "submitter": "alice" if i < 3 else "bob",
                "submitted_at": datetime.now(UTC).isoformat(),
            }
            r = await client.post(
                "/ci/v4/jobs",
                data={"meta": json.dumps(meta)},
                files={"bundle": ("bundle.tar.gz", bundle, "application/gzip")},
                headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            )
            assert r.status_code == 202, r.text

        # 3. Verify invalid compile_profile is rejected with 422, and valid compile_profile persists
        bad_meta = {
            "job_id": "v4-bad-profile",
            "task_id": "L-goldbach-page-bad",
            "kind": "verify_proof",
            "tier": "standard",
            "compile_profile": "99j9t",
            "module": "Conjectures.Goldbach.PageBad",
            "entry_file": "lean/Conjectures/Goldbach/PageBad.lean",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "submitter": "alice",
            "submitted_at": datetime.now(UTC).isoformat(),
        }
        bad_r = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(bad_meta)},
            files={"bundle": ("bundle.tar.gz", _make_tar_gz({"lean/Conjectures/Goldbach/PageBad.lean": "import Mathlib\ntheorem Conjectures.Goldbach.PageBad : 1 + 1 = 2 := rfl\n"}), "application/gzip")},
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
        )
        assert bad_r.status_code == 422
        assert bad_r.json()["code"] == "invalid_compile_profile"

        # 3b. Verify server-side pagination & search on /api/admin/v1/jobs
        adm = {"Authorization": f"Bearer {cfg.admin_token}"}
        p1 = (await client.get("/api/admin/v1/jobs?page=1&page_size=2", headers=adm)).json()
        assert p1["total"] == 5
        assert p1["page"] == 1
        assert p1["page_size"] == 2
        assert p1["total_pages"] == 3
        assert len(p1["items"]) == 2
        j0 = (await client.get("/api/admin/v1/jobs/v4-page-0", headers=adm)).json()
        assert j0["compile_profile"] == "2j1t"

        p3 = (await client.get("/api/admin/v1/jobs?page=3&page_size=2", headers=adm)).json()
        assert p3["page"] == 3
        assert len(p3["items"]) == 1

        q_bob = (await client.get("/api/admin/v1/jobs?page=1&page_size=10&q=bob", headers=adm)).json()
        assert q_bob["total"] == 2
        assert all(item["submitter"] == "bob" for item in q_bob["items"])

        q_kind_vp = (await client.get("/api/admin/v1/jobs?page=1&page_size=10&kind=verify_proof", headers=adm)).json()
        assert q_kind_vp["total"] == 5
        q_kind_cs = (await client.get("/api/admin/v1/jobs?page=1&page_size=10&kind=check_statement", headers=adm)).json()
        assert q_kind_cs["total"] == 0

        # Assign worker_id on two jobs and verify worker_id exact filter + q search
        import sqlite3
        with sqlite3.connect(cfg.db_path) as conn:
            conn.execute("UPDATE jobs SET worker_id = 'grh-2' WHERE job_id IN ('v4-page-0', 'v4-page-2')")
            conn.execute("UPDATE jobs SET worker_id = 'std-1' WHERE job_id = 'v4-page-1'")
            conn.commit()
        q_w = (await client.get("/api/admin/v1/jobs?page=1&page_size=10&worker_id=grh-2", headers=adm)).json()
        assert q_w["total"] == 2
        assert {item["job_id"] for item in q_w["items"]} == {"v4-page-0", "v4-page-2"}
        q_w_search = (await client.get("/api/admin/v1/jobs?page=1&page_size=10&q=std-1", headers=adm)).json()
        assert q_w_search["total"] == 1
        assert q_w_search["items"][0]["job_id"] == "v4-page-1"

        # 4. Verify /ci/v4/jobs/{job_id} & /log
        d = await client.get("/ci/v4/jobs/v4-page-0", headers={"Authorization": f"Bearer {cfg.web_ingest_token}"})
        assert d.status_code == 200
        assert d.json()["job_id"] == "v4-page-0"


@pytest.mark.asyncio
async def test_per_worker_and_deduplicated_host_telemetry(tmp_path: Path) -> None:
    from goldbach_ci.master.jwt_auth import issue_worker_jwt
    from goldbach_ci.shared.protocol import TrustLevel

    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)

    std_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-1",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt
    grh_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="grh-1",
        tier="grh",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Both workers live on the same physical host "goldbach-main-ci"
        r1 = await client.post(
            "/api/worker/v1/heartbeat",
            json={
                "hostname": "goldbach-main-ci",
                "cpu_cores": 48,
                "cpu_pct": 12.5,
                "mem_used_mb": 20480,
                "mem_total_mb": 257700,
                "disk_free_gb": 602.2,
                "worker_cpu_cores": 3.45,
                "worker_mem_mb": 4200.5,
                "worker_ram_mb": 3100.5,
                "worker_swap_mb": 1100.0,
                "worker_peak_mem_mb": 5120.0,
                "worker_swap_limit_mb": 32768,
                "active_sandboxes": 2,
                "lean_version": "4.36.0",
                "leck_version": "0.3.6",
            },
            headers={"Authorization": f"Bearer {std_tok}"},
        )
        assert r1.status_code == 200, r1.text

        r2 = await client.post(
            "/api/worker/v1/heartbeat",
            json={
                "hostname": "goldbach-main-ci",
                "cpu_cores": 48,
                "cpu_pct": 13.0,
                "mem_used_mb": 21000,
                "mem_total_mb": 257700,
                "disk_free_gb": 601.9,
                "worker_cpu_cores": 0.02,
                "worker_mem_mb": 48.0,
                "worker_peak_mem_mb": 48.0,
                "active_sandboxes": 0,
                "lean_version": "4.36.0",
                "leck_version": "0.4.0",
                "worker_version": "4.2.6",
                "zram_used_mb": 1024.0,
                "zram_total_mb": 131072.0,
                "zram_phys_mb": 412.5,
                "zram_compr_ratio": 2.75,
                "slice_mem_used_mb": 40960.0,
                "slice_mem_max_mb": 235520.0,
                "disk_total_gb": 984.0,
                "disk_used_gb": 512.0,
                "disk_min_free_gb": 180.0,
                "cache_total_gb": 357.2,
                "cache_max_gb": 420.0,
                "cache_low_gb": 357.0,
                "cache_small_gb": 65.8,
                "cache_small_files": 137000,
                "cache_large_gb": 290.9,
                "cache_large_files": 1850,
                "cache_ephemeral_gb": 0.5,
                "work_used_gb": 42.3,
            },
            headers={"Authorization": f"Bearer {grh_tok}"},
        )
        assert r2.status_code == 200, r2.text

        # Cluster Status deduplicates host telemetry to 1 host & records host_history ring buffer
        pub = (await client.get("/api/public/v1/status")).json()
        assert len(pub["hosts"]) == 1
        assert pub["hosts"][0]["zram_total_mb"] == 131072.0
        assert pub["hosts"][0]["zram_phys_mb"] == 412.5
        assert pub["hosts"][0]["zram_compr_ratio"] == 2.75
        assert pub["hosts"][0]["slice_mem_max_mb"] == 235520.0
        assert pub["hosts"][0]["disk_total_gb"] == 984.0
        assert pub["hosts"][0]["disk_used_gb"] == 512.0
        assert pub["hosts"][0]["disk_min_free_gb"] == 180.0
        assert pub["hosts"][0]["cache_total_gb"] == 357.2
        assert pub["hosts"][0]["cache_max_gb"] == 420.0
        assert pub["hosts"][0]["cache_low_gb"] == 357.0
        assert pub["hosts"][0]["cache_small_gb"] == 65.8
        assert pub["hosts"][0]["cache_small_files"] == 137000
        assert pub["hosts"][0]["cache_large_gb"] == 290.9
        assert pub["hosts"][0]["cache_large_files"] == 1850
        assert pub["hosts"][0]["cache_ephemeral_gb"] == 0.5
        assert pub["hosts"][0]["work_used_gb"] == 42.3
        assert len(pub["host_history"]["goldbach-main-ci"]) >= 1
        last_pt = pub["host_history"]["goldbach-main-ci"][-1]
        assert last_pt["disk_total_gb"] == 984.0
        assert last_pt["disk_used_gb"] == 512.0
        assert last_pt["cache_total_gb"] == 357.2
        assert last_pt["work_used_gb"] == 42.3
        host = pub["hosts"][0]
        assert host["hostname"] == "goldbach-main-ci"
        assert host["workers_online"] == 2
        assert set(host["tiers"]) == {"standard", "grh"}
        assert host["cpu_cores"] == 48
        assert host["cpu_pct"] == 13.0
        assert host["mem_used_mb"] == 21000

        # Admin Workers list shows per-worker live usage + resolved tier quotas
        adm = {"Authorization": f"Bearer {cfg.admin_token}"}
        workers = {w["worker_id"]: w for w in (await client.get("/api/admin/v1/workers", headers=adm)).json()}
        assert workers["std-1"]["hostname"] == "goldbach-main-ci"
        assert workers["std-1"]["worker_cpu_cores"] == 3.45
        assert workers["std-1"]["worker_cpu_limit"] == 6.0
        assert workers["std-1"]["worker_mem_mb"] == 4200.5
        assert workers["std-1"]["worker_ram_mb"] == 3100.5
        assert workers["std-1"]["worker_swap_mb"] == 1100.0
        assert workers["std-1"]["worker_peak_mem_mb"] == 5120.0
        assert workers["std-1"]["worker_mem_limit_mb"] == 32768
        assert workers["std-1"]["worker_swap_limit_mb"] == 32768
        assert workers["std-1"]["active_sandboxes"] == 2

        assert workers["grh-1"]["worker_cpu_cores"] == 0.02
        assert workers["grh-1"]["worker_cpu_limit"] == 8.0
        assert workers["grh-1"]["worker_mem_mb"] == 48.0
        assert workers["grh-1"]["worker_ram_mb"] == 48.0
        assert workers["grh-1"]["worker_swap_mb"] == 0.0
        assert workers["grh-1"]["worker_mem_limit_mb"] == 49152
        assert workers["grh-1"]["active_sandboxes"] == 0

        # Deleting an online worker is rejected (409); deleting once offline succeeds (200), then 404
        r_del_online = await client.delete("/api/admin/v1/workers/std-1", headers=adm)
        assert r_del_online.status_code == 409

        import sqlite3

        with sqlite3.connect(cfg.db_path) as conn:
            conn.execute("UPDATE workers SET status = 'offline', active_job_id = NULL WHERE worker_id = 'std-1'")
            conn.commit()

        r_del_ok = await client.delete("/api/admin/v1/workers/std-1", headers=adm)
        assert r_del_ok.status_code == 200
        assert r_del_ok.json() == {"worker_id": "std-1", "deleted": True}

        r_del_missing = await client.delete("/api/admin/v1/workers/std-1", headers=adm)
        assert r_del_missing.status_code == 404

        remaining_ids = [w["worker_id"] for w in (await client.get("/api/admin/v1/workers", headers=adm)).json()]
        assert remaining_ids == ["grh-1"]


@pytest.mark.asyncio
async def test_check_statement_auto_routes_to_statement_tier_with_fallback(tmp_path: Path) -> None:
    from goldbach_ci.master.jwt_auth import issue_worker_jwt
    from goldbach_ci.shared.protocol import ResourceLimits, TrustLevel

    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.tiers["statement"] = ResourceLimits(cpus=2.0, memory_mb=8192, compile_timeout_s=120, replay_timeout_s=120)
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)

    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    stmt = "∀ n : Nat, n = n"

    def _meta(job_id: str, *, imports: list[str] | None = None) -> dict[str, object]:
        return {
            "job_id": job_id,
            "task_id": f"L-goldbach-{job_id}",
            "kind": "check_statement",
            "tier": "standard",
            "module": "Conjectures.Goldbach.StmtCheck",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "statement_imports": imports or ["Mathlib"],
            "submitter": "publisher",
            "submitted_at": datetime.now(UTC).isoformat(),
        }

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # 1. No online statement worker yet -> falls back to standard / grh
        r_fb_std = await client.post("/ci/v4/jobs", data={"meta": json.dumps(_meta("st-fb-1"))}, headers=web_hdr)
        assert r_fb_std.status_code == 202
        assert (await client.get("/ci/v4/jobs/st-fb-1", headers=web_hdr)).json()["tier"] == "standard"

        r_fb_grh = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_meta("st-fb-2", imports=["Mathlib", "Statements"]))},
            headers=web_hdr,
        )
        assert r_fb_grh.status_code == 202
        assert (await client.get("/ci/v4/jobs/st-fb-2", headers=web_hdr)).json()["tier"] == "grh"

        # 2. Bring stmt-1 online -> pure base check_statement routes to statement tier,
        # while direct GRH check_statement still routes to grh tier!
        stmt_tok = issue_worker_jwt(
            secret=cfg.jwt_secret,
            worker_id="stmt-1",
            tier="statement",
            trust=TrustLevel.TRUSTED,
            days=30,
            master_url=cfg.public_url,
        ).jwt
        hb = await client.post(
            "/api/worker/v1/heartbeat",
            json={"hostname": "goldbach-main-ci", "cpu_cores": 48, "cpu_pct": 1.0, "mem_used_mb": 100, "mem_total_mb": 256000, "disk_free_gb": 500.0},
            headers={"Authorization": f"Bearer {stmt_tok}"},
        )
        assert hb.status_code == 200

        r_ok = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_meta("st-fast-1", imports=["Mathlib"]))},
            headers=web_hdr,
        )
        assert r_ok.status_code == 202
        assert (await client.get("/ci/v4/jobs/st-fast-1", headers=web_hdr)).json()["tier"] == "statement"

        r_grh = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_meta("st-grh-1", imports=["Mathlib", "Statements"]))},
            headers=web_hdr,
        )
        assert r_grh.status_code == 202
        assert (await client.get("/ci/v4/jobs/st-grh-1", headers=web_hdr)).json()["tier"] == "grh"


@pytest.mark.asyncio
async def test_resolve_task_points_uses_bulk_api_and_never_falls_back_for_goldbach(tmp_path, monkeypatch) -> None:
    cfg = MasterConfig(
        data_dir=str(tmp_path / "data"),
        db_path=str(tmp_path / "master.sqlite"),
        public_url="http://testserver",
        web_callback_base_url="https://www.goldbach.tech/api/v1/ci-v4",
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    rt = app.state.runtime

    called_urls: list[str] = []

    class _FakeResp:
        def __init__(self, status_code: int, payload: dict[str, object]) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self) -> dict[str, object]:
            return self._payload

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str) -> _FakeResp:
            called_urls.append(url)
            if "/api/tasks?" in url:
                if "view=compact" not in url:
                    return _FakeResp(200, {"tasks": [], "upgrade_required": True})
                if "offset=0" in url:
                    return _FakeResp(
                        200,
                        {
                            "available": 2,
                            "tasks": [
                                {"id": "L-goldbach-cut-live", "points": 4743},
                                {"id": "L-goldbach-small", "points": 255},
                            ],
                        },
                    )
                return _FakeResp(200, {"available": 2, "tasks": []})
            if url.endswith("/api/v1/tasks/L-erdos-42"):
                return _FakeResp(200, {"id": "L-erdos-42", "points": 610})
            if url.endswith("/api/v1/tasks/L-goldbach-cut-retired"):
                return _FakeResp(200, {"id": "L-goldbach-cut-retired", "points": 284})
            return _FakeResp(404, {})

    import goldbach_ci.master.scheduler as sched_mod

    monkeypatch.setattr(sched_mod.httpx2, "AsyncClient", _FakeAsyncClient)

    pts = await rt.resolve_task_points(
        ["L-goldbach-cut-live", "L-goldbach-small", "L-goldbach-cut-retired", "L-erdos-42"]
    )
    assert pts == {
        "L-goldbach-cut-live": 4743,
        "L-goldbach-small": 255,
        "L-goldbach-cut-retired": None,
        "L-erdos-42": 610,
    }
    assert any("/api/tasks?" in u and "view=compact" in u for u in called_urls)
    assert not any("/api/task?" in u for u in called_urls)
    assert not any("L-goldbach-cut-retired" in u for u in called_urls)


@pytest.mark.asyncio
async def test_public_jobs_sort_by_points_and_time_filter(tmp_path) -> None:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        web_callback_base_url="",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    stmt = "∀ n : Nat, n = n"

    def _meta(job_id: str, task_id: str) -> dict[str, object]:
        return {
            "job_id": job_id,
            "task_id": task_id,
            "kind": "check_statement",
            "tier": "standard",
            "module": f"Conjectures.Goldbach.{job_id}",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "statement_imports": ["Mathlib"],
            "submitter": "tester",
            "submitted_at": datetime.now(UTC).isoformat(),
        }

    # Seed bulk points cache directly in runtime
    app.state.runtime._task_points_bulk = {
        "L-goldbach-cut-high": 4750,
        "L-goldbach-cut-mid": 450,
        "L-goldbach-cut-low": 25,
    }
    app.state.runtime._task_points_bulk_expires = 1e18

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        for jid, tid in [
            ("job_low", "L-goldbach-cut-low"),
            ("job_none", "L-goldbach-cut-none"),
            ("job_high", "L-goldbach-cut-high"),
            ("job_mid", "L-goldbach-cut-mid"),
        ]:
            r = await client.post("/ci/v4/jobs", data={"meta": json.dumps(_meta(jid, tid))}, headers=web_hdr)
            assert r.status_code == 202

        # Manually stagger created_at to verify time filtering and created_asc
        with app.state.store._lock:
            app.state.store._conn.execute(
                "UPDATE jobs SET created_at = '2026-12-01T00:00:00.000000Z' WHERE job_id = 'job_low'"
            )
            app.state.store._conn.execute(
                "UPDATE jobs SET created_at = '2026-12-08T10:00:00.000000Z' WHERE job_id = 'job_none'"
            )
            app.state.store._conn.execute(
                "UPDATE jobs SET created_at = '2026-12-08T12:00:00.000000Z' WHERE job_id = 'job_high'"
            )
            app.state.store._conn.execute(
                "UPDATE jobs SET created_at = '2026-12-08T14:00:00.000000Z' WHERE job_id = 'job_mid'"
            )
            app.state.store._conn.commit()

        # 1. Sort by points_desc -> high (4750), mid (450), low (25), none (null last)
        r_desc = await client.get("/api/public/v1/jobs?sort=points_desc")
        assert r_desc.status_code == 200
        assert [it["job_id"] for it in r_desc.json()["items"]] == ["job_high", "job_mid", "job_low", "job_none"]

        # 2. Sort by points_asc -> low (25), mid (450), high (4750), none (null last)
        r_asc = await client.get("/api/public/v1/jobs?sort=points_asc")
        assert r_asc.status_code == 200
        assert [it["job_id"] for it in r_asc.json()["items"]] == ["job_low", "job_mid", "job_high", "job_none"]

        # 3. Time range filter + points_desc
        r_rng = await client.get(
            "/api/public/v1/jobs?created_after=2026-12-08T11:00:00Z&created_before=2026-12-08T15:00:00Z&sort=points_desc"
        )
        assert r_rng.status_code == 200
        assert [it["job_id"] for it in r_rng.json()["items"]] == ["job_high", "job_mid"]

        # 4. Sort by created_asc
        r_old = await client.get("/api/public/v1/jobs?sort=created_asc")
        assert r_old.status_code == 200
        assert [it["job_id"] for it in r_old.json()["items"]] == ["job_low", "job_none", "job_high", "job_mid"]


@pytest.mark.asyncio
async def test_route_all_to_grh_preserves_statement_tier(tmp_path: Path) -> None:
    from goldbach_ci.shared.protocol import ResourceLimits, TrustLevel

    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        route_all_to_grh=True,
    )
    cfg.ensure_runtime_secrets()
    # Remove `standard` from configured tiers to verify legacy `tier="standard"` still routes cleanly to `grh`.
    cfg.tiers.pop("standard", None)
    cfg.tiers["statement"] = ResourceLimits(
        cpus=2.0,
        memory_mb=8192,
        cache_fetch_timeout_s=60,
        dep_compile_timeout_s=120,
        compile_timeout_s=120,
        replay_timeout_s=120,
        job_timeout_s=300,
        fsize_mb=256,
    )
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    stmt = "1 + 1 = 2"

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # 1. verify_proof with legacy tier="standard" routes to `grh`
        mod = "Conjectures.Goldbach.AllGrhTest"
        entry = "lean/Conjectures/Goldbach/AllGrhTest.lean"
        bundle = _make_tar_gz({entry: f"import Mathlib\ntheorem {mod} : 1 + 1 = 2 := rfl\n"})
        r_proof = await client.post(
            "/ci/v4/jobs",
            data={
                "meta": json.dumps(
                    {
                        "job_id": "v4-all-grh-proof",
                        "task_id": "L-goldbach-all-grh-1",
                        "kind": "verify_proof",
                        "tier": "standard",
                        "module": mod,
                        "entry_file": entry,
                        "frozen_statement": stmt,
                        "statement_sha256": sha256_text(stmt),
                        "submitter": "alice",
                        "submitted_at": datetime.now(UTC).isoformat(),
                    }
                )
            },
            files={"bundle": ("bundle.tar.gz", bundle, "application/gzip")},
            headers=web_hdr,
        )
        assert r_proof.status_code == 202, r_proof.text
        assert r_proof.json()["tier"] == "grh"

        # 2. check_statement falls back to `grh` when no statement worker is online
        r_stmt_fb = await client.post(
            "/ci/v4/jobs",
            data={
                "meta": json.dumps(
                    {
                        "job_id": "v4-all-grh-stmt-fb",
                        "task_id": "L-goldbach-all-grh-2",
                        "kind": "check_statement",
                        "tier": "standard",
                        "module": "Conjectures.Goldbach.AllGrhStmt1",
                        "frozen_statement": stmt,
                        "statement_sha256": sha256_text(stmt),
                        "statement_imports": ["Mathlib"],
                        "submitter": "setter",
                        "submitted_at": datetime.now(UTC).isoformat(),
                    }
                )
            },
            headers=web_hdr,
        )
        assert r_stmt_fb.status_code == 202, r_stmt_fb.text
        assert r_stmt_fb.json()["tier"] == "grh"

        # 3. Once a statement worker is online, check_statement still routes to `statement`
        from goldbach_ci.shared.protocol import WorkerHeartbeatRequest, WorkerJwtClaims

        app.state.store.record_heartbeat(
            WorkerJwtClaims(sub="stmt-1", trust=TrustLevel.TRUSTED, tier="statement", jti="jti-stmt-1", iat=0, exp=9999999999),
            WorkerHeartbeatRequest(
                worker_id="stmt-1",
                lean_version="4.36.0",
                leck_version="0.3.6",
                base_snapshot_id="abc12345",
                cpu_cores=2,
                cpu_pct=0.0,
                mem_used_mb=100,
                mem_total_mb=8192,
                disk_free_gb=50.0,
                hostname="ci-host",
                worker_version="4.2.3",
            ),
            lease_timeout_s=cfg.lease_timeout_s,
        )
        r_stmt = await client.post(
            "/ci/v4/jobs",
            data={
                "meta": json.dumps(
                    {
                        "job_id": "v4-all-grh-stmt-ok",
                        "task_id": "L-goldbach-all-grh-3",
                        "kind": "check_statement",
                        "tier": "standard",
                        "module": "Conjectures.Goldbach.AllGrhStmt2",
                        "frozen_statement": stmt,
                        "statement_sha256": sha256_text(stmt),
                        "statement_imports": ["Mathlib"],
                        "submitter": "setter",
                        "submitted_at": datetime.now(UTC).isoformat(),
                    }
                )
            },
            headers=web_hdr,
        )
        assert r_stmt.status_code == 202, r_stmt.text
        assert r_stmt.json()["tier"] == "statement"


def test_assembly_jobs_prioritized_ahead_of_regular_submissions(tmp_path: Path):
    from goldbach_ci.master.db import MasterStore
    from goldbach_ci.shared.protocol import JobKind

    db = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")

    def _enqueue(job_id: str, submitter: str, kind: JobKind = JobKind.VERIFY_PROOF) -> None:
        db.create_job(
            job_id=job_id,
            task_id=f"L-goldbach-{job_id}",
            kind=kind,
            tier="grh",
            module=f"Conjectures.Cuts.{job_id.replace('-', '')}",
            entry_file=f"lean/Conjectures/Cuts/{job_id.replace('-', '')}.lean",
            frozen_statement="True",
            statement_sha256=sha256_text("True"),
            statement_imports=["Mathlib"],
            submission_dag={},
            external_dag={},
            external_sources_sha256={},
            submitter=submitter,
            submitter_github_id=None,
            submitted_at=datetime.now(UTC),
            model="",
            harness="",
            harness_version="",
            callback_url=None,
            bundle_key=f"bundles/{job_id}.tar.gz",
            bundle_sha256="0" * 64,
            file_count=1,
        )

    _enqueue("regular-first", "alice")
    _enqueue("asm-second", "goldbach-assembly")
    _enqueue("base-third", "system", kind=JobKind.BUILD_BASE_SNAPSHOT)

    j1 = db.lease_next_job(worker_id="grh-1", tier="grh", base_snapshot_id="base-1", lease_timeout_s=60)
    assert j1 is not None and j1["job_id"] == "base-third"

    j2 = db.lease_next_job(worker_id="grh-1", tier="grh", base_snapshot_id="base-1", lease_timeout_s=60)
    assert j2 is not None and j2["job_id"] == "asm-second"

    j3 = db.lease_next_job(worker_id="grh-1", tier="grh", base_snapshot_id="base-1", lease_timeout_s=60)
    assert j3 is not None and j3["job_id"] == "regular-first"


@pytest.mark.asyncio
async def test_outbox_dead_letters_permanent_4xx_and_retries_transient_errors(
    tmp_path: Path, monkeypatch
) -> None:
    """Outbox dead-letters permanent 409/400/404/422 rejections while keeping 401/429/500 retryable."""
    from types import SimpleNamespace

    from goldbach_ci.master import scheduler as sched_mod
    from goldbach_ci.master.db import MasterStore
    from goldbach_ci.master.scheduler import MasterRuntime
    from goldbach_ci.master.storage import build_storage

    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        web_callback_secret="cb-secret",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    repo = ProofRepoManager(cfg.github_sync)
    sched = MasterRuntime(cfg=cfg, store=store, storage=build_storage(cfg), repo=repo)

    store.enqueue_outbox(
        job_id="job_409",
        event_type="archived",
        target_url="https://web.example/archived-409",
        payload_json='{"event_id":"e409"}',
    )
    store.enqueue_outbox(
        job_id="job_500",
        event_type="archived",
        target_url="https://web.example/archived-500",
        payload_json='{"event_id":"e500"}',
    )
    store.enqueue_outbox(
        job_id="job_429",
        event_type="archived",
        target_url="https://web.example/archived-429",
        payload_json='{"event_id":"e429"}',
    )

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

        async def post(self, url: str, **_kw):
            if url.endswith("-409"):
                return SimpleNamespace(status_code=409, text='{"error":"invalid_archive"}')
            if url.endswith("-429"):
                return SimpleNamespace(status_code=429, text="rate limited")
            return SimpleNamespace(status_code=500, text="server error")

    monkeypatch.setattr(sched_mod.httpx2, "AsyncClient", lambda **_kw: _FakeClient())
    delivered = await sched.flush_outbox_once()
    assert delivered == 0

    rows = {
        r["job_id"]: dict(r)
        for r in store._conn.execute("SELECT job_id, attempts, delivered_at, last_error FROM web_outbox").fetchall()
    }
    # 409 is permanently dead-lettered (delivered_at set -> no longer blocks outbox_pending)
    assert rows["job_409"]["delivered_at"] is not None
    assert rows["job_409"]["last_error"].startswith("dead_letter:HTTP 409:")
    # 500 and 429 remain pending for exponential-backoff retry
    assert rows["job_500"]["delivered_at"] is None
    assert rows["job_500"]["attempts"] == 1
    assert rows["job_429"]["delivered_at"] is None
    assert rows["job_429"]["attempts"] == 1


@pytest.mark.asyncio
async def test_admin_storage_and_oss_traffic_telemetry(tmp_path: Path) -> None:
    """OSS traffic telemetry + host storage endpoint is strictly admin-only and aggregates Master + Worker stats."""
    from goldbach_ci.shared.protocol import ArtifactKind
    from goldbach_ci.worker.agent import _OssTrafficAccumulator

    cfg = MasterConfig(
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        storage=StorageConfig(
            backend="local",
            local_dir=str(tmp_path / "storage"),
            oss_bucket="test-bucket",
            oss_prefix="ci-v4",
        ),
        jwt_secret="oss-telemetry-secret-key-32-bytes-min",
        admin_token="oss-admin-secret",
        web_token="oss-web-secret",
        public_url="http://testserver",
    )
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    admin_headers = {"Authorization": "Bearer oss-admin-secret"}

    # Unit check: worker accumulator drain + restore never drops bytes on failed heartbeat
    acc = _OssTrafficAccumulator()
    acc.record_get("olean", 1024)
    acc.record_put("leck_record", 2048)
    acc.record_local_saved("olean", 4096, 2)
    drained = acc.drain()
    assert len(drained) == 2
    assert acc.drain() == []
    acc.restore(drained)
    restored = {it.category: it for it in acc.drain()}
    assert restored["olean"].get_bytes == 1024
    assert restored["olean"].local_saved_bytes == 4096
    assert restored["olean"].local_saved_ops == 2
    assert restored["leck_record"].put_bytes == 2048

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Endpoint requires admin token (401 without token)
        unauth = await client.get("/api/admin/v1/storage-telemetry")
        assert unauth.status_code == 401

        # Public status MUST NOT expose OSS traffic/inventory telemetry
        pub = (await client.get("/api/public/v1/status")).json()
        assert "summary_24h" not in pub
        assert "inventory_by_kind" not in pub
        assert "oss_bucket" not in pub

        # 2. Issue worker token and send heartbeat carrying host storage + oss_traffic_delta
        tok = await client.post(
            "/api/admin/v1/tokens/issue",
            json={"worker_id": "grh-oss-1", "tier": "grh", "trust": "trusted"},
            headers=admin_headers,
        )
        assert tok.status_code == 200
        w_headers = {"Authorization": f"Bearer {tok.json()['jwt']}"}

        hb = await client.post(
            "/api/worker/v1/heartbeat",
            json={
                "hostname": "goldbach-main-ci",
                "cpu_cores": 64,
                "cpu_pct": 25.0,
                "mem_used_mb": 40000,
                "mem_total_mb": 256000,
                "disk_free_gb": 480.0,
                "disk_total_gb": 984.0,
                "disk_used_gb": 504.0,
                "disk_min_free_gb": 100.0,
                "cache_total_gb": 320.0,
                "cache_max_gb": 500.0,
                "cache_low_gb": 400.0,
                "cache_small_gb": 70.0,
                "cache_small_files": 50000,
                "cache_large_gb": 250.0,
                "cache_large_files": 900,
                "work_used_gb": 18.0,
                "oss_traffic_delta": [
                    {
                        "category": "olean",
                        "get_bytes": 10_000_000,
                        "get_ops": 3,
                        "put_bytes": 25_000_000,
                        "put_ops": 5,
                        "local_saved_bytes": 90_000_000,
                        "local_saved_ops": 40,
                    },
                    {
                        "category": "leck_record",
                        "put_bytes": 5_000_000,
                        "put_ops": 5,
                        "local_saved_ops": 40,
                    },
                ],
            },
            headers=w_headers,
        )
        assert hb.status_code == 200

        # 3. Exercise Master-side storage hook (put + head + get + delete) and register cache inventory
        await app.state.storage.put_bytes("bundles/job-1.tar.gz", b"x" * 4096)
        ok, sz = await app.state.storage.head("bundles/job-1.tar.gz")
        assert ok and sz == 4096
        got = await app.state.storage.get_bytes("bundles/job-1.tar.gz")
        assert len(got) == 4096
        await app.state.storage.delete("bundles/job-1.tar.gz")

        app.state.store.register_cache_object(
            cache_key="ck-olean-1",
            kind=ArtifactKind.OLEAN,
            module="Conjectures.Test.M1",
            base_snapshot_id="snap1",
            storage_key="artifacts/ck-olean-1.olean",
            size_bytes=123_456,
            sha256="a" * 64,
        )
        app.state.store.register_cache_object(
            cache_key="ck-leck-1",
            kind=ArtifactKind.LECK_RECORD,
            module="Conjectures.Test.M1",
            base_snapshot_id="snap1",
            storage_key="artifacts/ck-leck-1.leck.tar.gz",
            size_bytes=45_678,
            sha256="b" * 64,
        )

        # 4. Query admin-only /api/admin/v1/storage-telemetry
        res = await client.get("/api/admin/v1/storage-telemetry", headers=admin_headers)
        assert res.status_code == 200
        data = res.json()

        assert len(data["hosts"]) == 1
        assert data["hosts"][0]["hostname"] == "goldbach-main-ci"
        assert data["hosts"][0]["cache_total_gb"] == 320.0
        assert data["inventory_total_available_count"] == 2
        assert data["inventory_total_available_bytes"] == 123_456 + 45_678
        assert len(data["cache_daily_uploads_14d"]) == 14
        assert data["cache_daily_uploads_14d"][-1]["total_bytes"] == 123_456 + 45_678

        s24 = data["summary_24h"]
        assert s24["get_bytes"] == 10_000_000 + 4096
        assert s24["get_ops"] == 4
        assert s24["put_bytes"] == 30_000_000 + 4096
        assert s24["put_ops"] == 11
        assert s24["head_ops"] == 1
        assert s24["delete_ops"] == 1
        assert s24["local_saved_bytes"] == 90_000_000
        assert s24["local_saved_ops"] == 80
        assert s24["local_offload_ratio"] is not None
        assert 0.89 < s24["local_offload_ratio"] < 0.91

        cats = {c["category"]: c for c in data["by_category_24h"]}
        assert cats["olean"]["get_bytes"] == 10_000_000
        assert cats["bundle"]["put_bytes"] == 4096
        assert cats["bundle"]["head_ops"] == 1
        assert cats["bundle"]["delete_ops"] == 1

        srcs = {(s["source_role"], s["source_id"]): s for s in data["by_source_24h"]}
        assert srcs[("worker", "grh-oss-1")]["put_bytes"] == 30_000_000
        assert srcs[("master", "master")]["put_bytes"] == 4096
        assert len(data["hourly_24h"]) == 24
        assert len(data["daily_14d"]) == 14
        assert data["telemetry_started_at"] is not None


@pytest.mark.asyncio
async def test_hygiene_bundle_gc_outbox_prune_and_leck_saved_bytes(tmp_path: Path) -> None:
    """Verify bundle_retention_days only prunes expired `bundles/` (never `artifacts/`), outbox/evictions prune cleanly, and Leck saved bytes persist."""
    from datetime import UTC, datetime, timedelta

    from goldbach_ci.master.db import MasterStore
    from goldbach_ci.master.scheduler import MasterRuntime
    from goldbach_ci.master.storage import LocalStorage
    from goldbach_ci.shared.protocol import ArchiveStatus, ArtifactKind, JobStatus
    from goldbach_ci.worker.cache import SharedLocalCache

    cfg = MasterConfig(
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        jwt_secret="hygiene-test-secret-key-32-bytes-min",
        admin_token="hygiene-admin",
        web_token="hygiene-web",
        bundle_retention_days=7,
    )
    store = MasterStore(Path(cfg.db_path), Path(cfg.logs_dir))
    storage = LocalStorage(Path(cfg.storage.local_dir), cfg.public_url, cfg.jwt_secret)
    repo = ProofRepoManager(cfg.github_sync)
    runtime = MasterRuntime(cfg, store, storage, repo)

    old_iso = (datetime.now(UTC) - timedelta(days=10)).isoformat().replace("+00:00", "Z")
    fresh_iso = (datetime.now(UTC) - timedelta(days=2)).isoformat().replace("+00:00", "Z")

    # Seed 4 storage objects: expired archived bundle, expired pending-archive bundle, fresh bundle, and an accepted .olean artifact
    await storage.put_bytes("bundles/old-archived.tar.gz", b"old-bundle")
    await storage.put_bytes("bundles/old-pending.tar.gz", b"pending-bundle")
    await storage.put_bytes("bundles/fresh-archived.tar.gz", b"fresh-bundle")
    await storage.put_bytes("artifacts/Conjectures/Keep/abc.olean", b"precious-olean")

    with store._lock:
        for jid, bkey, st, ast, fin in (
            ("job_old_done", "bundles/old-archived.tar.gz", JobStatus.ACCEPTED.value, ArchiveStatus.ARCHIVED.value, old_iso),
            ("job_old_pend", "bundles/old-pending.tar.gz", JobStatus.ACCEPTED.value, ArchiveStatus.PENDING.value, old_iso),
            ("job_fresh", "bundles/fresh-archived.tar.gz", JobStatus.ACCEPTED.value, ArchiveStatus.ARCHIVED.value, fresh_iso),
            ("job_weird_art", "artifacts/Conjectures/Keep/abc.olean", JobStatus.ACCEPTED.value, ArchiveStatus.ARCHIVED.value, old_iso),
        ):
            store._conn.execute(
                """
                INSERT INTO jobs (
                    job_id, task_id, kind, tier, module, submitted_at, bundle_key,
                    status, phase, archive_status, created_at, finished_at
                ) VALUES (?, ?, 'verify_proof', 'grh', 'M', ?, ?, ?, 'completed', ?, ?, ?)
                """,
                (jid, f"L-{jid}", fin, bkey, st, ast, fin, fin),
            )
        store._conn.commit()

    pruned_bundles = await runtime.prune_expired_bundles()
    assert pruned_bundles == 1

    # Only expired terminal non-pending `bundles/` was deleted; pending, fresh, and `artifacts/*.olean` remain untouched!
    assert (await storage.head("bundles/old-archived.tar.gz"))[0] is False
    assert (await storage.head("bundles/old-pending.tar.gz"))[0] is True
    assert (await storage.head("bundles/fresh-archived.tar.gz"))[0] is True
    assert (await storage.head("artifacts/Conjectures/Keep/abc.olean"))[0] is True
    assert store.get_job_row("job_old_done")["bundle_key"] is None
    assert store.get_job_row("job_old_pend")["bundle_key"] == "bundles/old-pending.tar.gz"

    # Outbox pruning: deletes delivered rows >14d old, keeps undelivered & recent delivered
    old_outbox_iso = (datetime.now(UTC) - timedelta(days=20)).isoformat().replace("+00:00", "Z")
    with store._lock:
        store._conn.execute(
            "INSERT INTO web_outbox (event_id, job_id, event_type, target_url, payload_json, next_retry_at, delivered_at, created_at) "
            "VALUES ('ev_old', 'j1', 'completed', 'http://x', '{}', 0, ?, ?)",
            (old_outbox_iso, old_outbox_iso),
        )
        store._conn.execute(
            "INSERT INTO web_outbox (event_id, job_id, event_type, target_url, payload_json, next_retry_at, delivered_at, created_at) "
            "VALUES ('ev_fresh', 'j2', 'completed', 'http://x', '{}', 0, ?, ?)",
            (fresh_iso, fresh_iso),
        )
        store._conn.execute(
            "INSERT INTO web_outbox (event_id, job_id, event_type, target_url, payload_json, next_retry_at, delivered_at, created_at) "
            "VALUES ('ev_pend', 'j3', 'completed', 'http://x', '{}', 0, NULL, ?)",
            (old_outbox_iso,),
        )
        store._conn.commit()
    assert store.prune_delivered_outbox(14) == 1
    remaining_evs = {r["event_id"] for r in store._conn.execute("SELECT event_id FROM web_outbox").fetchall()}
    assert remaining_evs == {"ev_fresh", "ev_pend"}

    # cache_evictions pruning keeps latest seq so worker eviction cursors never regress
    old_evict_iso = (datetime.now(UTC) - timedelta(days=40)).isoformat().replace("+00:00", "Z")
    with store._lock:
        store._conn.execute(
            "INSERT INTO cache_evictions (cache_key, kind, reason, created_at) VALUES ('ck1', 'olean', 'conflict', ?)",
            (old_evict_iso,),
        )
        store._conn.execute(
            "INSERT INTO cache_evictions (cache_key, kind, reason, created_at) VALUES ('ck2', 'olean', 'conflict', ?)",
            (old_evict_iso,),
        )
        store._conn.commit()
    assert store.prune_old_cache_evictions(30) == 1
    rem_seq = store._conn.execute("SELECT seq, cache_key FROM cache_evictions").fetchall()
    assert len(rem_seq) == 1 and rem_seq[0]["cache_key"] == "ck2"
    store.optimize_db()
    store.close()

    # Worker Leck installed marker persists exact bundle_bytes for local-cache offload telemetry
    cache = SharedLocalCache(tmp_path / "worker-cache")
    obj_rel = "objects/" + "a" * 64
    obj_file = cache.leck_dir / obj_rel
    obj_file.parent.mkdir(parents=True, exist_ok=True)
    obj_file.write_bytes(b"leck-obj-data")
    ck_with_sz = "1" * 64
    cache.mark_leck_bundle_installed(ck_with_sz, [obj_rel], bundle_bytes=765432)
    assert cache.check_leck_bundle_installed(ck_with_sz) == (True, 765432)
    assert cache.is_leck_bundle_installed(ck_with_sz) is True

    # Legacy marker without bundle_bytes still returns (True, 0) cleanly
    ck_legacy = "2" * 64
    cache.mark_leck_bundle_installed(ck_legacy, [obj_rel])
    assert cache.check_leck_bundle_installed(ck_legacy) == (True, 0)
    assert ArtifactKind.LECK_RECORD.value == "leck_record"


@pytest.mark.asyncio
async def test_admin_workload_analytics_and_public_worker_hours(tmp_path: Path) -> None:
    """Verify public status exposes concise worker-hours summary while deep #2/#3/#4 profiling is strictly admin-only."""
    from datetime import UTC, datetime

    cfg = MasterConfig(
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        jwt_secret="workload-analytics-secret-32-bytes",
        admin_token="workload-admin-tok",
        web_token="workload-web-tok",
        public_url="http://testserver",
    )
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    # Seed 3 distinct workload classes: statement (5s), small proof (20s), heavy cert (3600s = 1.0h, 64 GiB)
    store = app.state.store
    with store._lock:
        for jid, tid, kind, verdict, fc, tot_ms, cmp_ms, rep_ms, dep_ms, mem_mb in (
            ("j_stmt", "L-stmt-1", "check_statement", "accepted", 1, 5_000, 0, 4_500, 0, 1024.0),
            ("j_small", "L-small-1", "verify_proof", "accepted", 1, 20_000, 12_000, 7_000, 0, 2048.0),
            ("j_heavy", "L-cut-heavy", "verify_proof", "rejected", 128, 3_600_000, 2_700_000, 800_000, 50_000, 65536.0),
        ):
            store._conn.execute(
                """
                INSERT INTO jobs (
                    job_id, task_id, kind, tier, module, submitted_at, file_count,
                    status, phase, verdict, submitter, created_at, finished_at
                ) VALUES (?, ?, ?, 'grh', 'M', ?, ?, ?, 'completed', ?, 'alice', ?, ?)
                """,
                (jid, tid, kind, now_iso, fc, verdict, verdict, now_iso, now_iso),
            )
            store._conn.execute(
                """
                INSERT INTO job_metrics (
                    job_id, attempt, worker_id, tier, verdict, cache_fetch_ms, dep_compile_ms,
                    compile_ms, leck_replay_ms, total_ms, file_count, peak_mem_mb, recorded_at
                ) VALUES (?, 1, 'grh-1', 'grh', ?, 500, ?, ?, ?, ?, ?, ?, ?)
                """,
                (jid, verdict, dep_ms, cmp_ms, rep_ms, tot_ms, fc, mem_mb, now_iso),
            )
        store._conn.commit()

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Public status has worker_hours summary (#1), NOT deep scatter/bins
        pub = (await client.get("/api/public/v1/status")).json()
        assert pub["worker_hours_24h"] == 1.01
        assert pub["heavy_jobs_24h_count"] == 1
        assert pub["heavy_jobs_24h_hours"] == 1.0
        assert pub["regular_median_ms_24h"] in (5_000, 20_000)
        assert "scatter_points_24h" not in pub
        assert "duration_bins_24h" not in pub

        # 2. Admin endpoint rejects unauthenticated requests
        unauth = await client.get("/api/admin/v1/workload-analytics")
        assert unauth.status_code == 401

        # 3. Admin endpoint returns full #2/#3/#4 profiling
        res = await client.get(
            "/api/admin/v1/workload-analytics",
            headers={"Authorization": "Bearer workload-admin-tok"},
        )
        assert res.status_code == 200
        wl = res.json()
        assert wl["total_jobs_24h"] == 3
        assert wl["total_worker_hours_24h"] == 1.01
        assert wl["stage_compute_24h"]["dep_compile_jobs"] == 1
        assert len(wl["duration_bins_24h"]) == 7

        classes = {c["key"]: c for c in wl["workload_classes_24h"]}
        assert classes["statement"]["jobs"] == 1
        assert classes["small_proof"]["jobs"] == 1
        assert classes["heavy_cert"]["jobs"] == 1
        assert classes["heavy_cert"]["worker_hours_share"] > 0.98
        assert classes["heavy_cert"]["peak_mem_max_mb"] == 65536.0

        pts = {p["job_id"]: p for p in wl["scatter_points_24h"]}
        assert "j_heavy" in pts
        assert pts["j_heavy"]["verdict"] == "rejected"
        assert pts["j_heavy"]["peak_mem_mb"] == 65536.0


def test_retry_attempt_preserves_and_streams_logs_from_zero_offset(tmp_path: Path) -> None:
    """When a reaped job starts attempt 2, worker offset=0 must append after attempt 1 instead of being dropped."""
    from goldbach_ci.master.db import MasterStore
    from goldbach_ci.shared.protocol import JobKind

    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    try:
        job_id = "job-retry-log-01"
        store.create_job(
            job_id=job_id,
            task_id="L-goldbach-cut-0001",
            kind=JobKind.VERIFY_PROOF,
            tier="grh",
            module="Conjectures.Test.RetryLog",
            entry_file="lean/Conjectures/Test/RetryLog.lean",
            frozen_statement="True",
            statement_sha256="0" * 64,
            statement_imports=[],
            submission_dag={"Conjectures.Test.RetryLog": []},
            external_dag={},
            external_sources_sha256={},
            submitter="alice",
            submitter_github_id=123,
            submitted_at=datetime.now(UTC),
            model="m1",
            harness="codex",
            harness_version="1.0",
            callback_url=None,
            bundle_key="bundles/job-retry-log-01.tar.gz",
            bundle_sha256="a" * 64,
            file_count=1,
            max_attempts=3,
        )
        # Attempt 1 leases job and writes a long log (~140 bytes)
        j1 = store.lease_next_job(worker_id="w-1", tier="grh", base_snapshot_id=None, lease_timeout_s=60)
        assert j1 is not None and j1["attempt"] == 1
        chunk1 = "[1/128] OK AttemptOneLineA\n[2/128] OK AttemptOneLineB\n" + ("x" * 80) + "\n"
        acc1, trunc1, err1 = store.append_job_log(
            job_id=job_id,
            worker_id="w-1",
            lease_token=j1["lease_token"],
            offset=0,
            chunk=chunk1,
            max_bytes=1024 * 1024,
        )
        assert err1 is None and not trunc1
        assert acc1 == len(chunk1.encode("utf-8"))

        # Expire lease so reaper requeues job for attempt 2
        store._conn.execute("UPDATE jobs SET lease_expires_at = 1.0 WHERE job_id = ?", (job_id,))
        store._conn.commit()
        requeued, failed = store.reap_expired_leases(lease_timeout_s=60)
        assert len(requeued) == 1 and not failed

        # Attempt 2 leases job on w-2; worker starts its local log at offset=0
        j2 = store.lease_next_job(worker_id="w-2", tier="grh", base_snapshot_id=None, lease_timeout_s=60)
        assert j2 is not None and j2["attempt"] == 2
        assert j2["log_attempt_base_bytes"] > len(chunk1.encode("utf-8"))

        chunk2a = "[1/128] OK AttemptTwoLineA\n"
        acc2a, trunc2a, err2a = store.append_job_log(
            job_id=job_id,
            worker_id="w-2",
            lease_token=j2["lease_token"],
            offset=0,
            chunk=chunk2a,
            max_bytes=1024 * 1024,
        )
        assert err2a is None and not trunc2a
        # Must return attempt-relative offset so worker advances from 0 -> len(chunk2a), NOT jumping to attempt 1's size!
        assert acc2a == len(chunk2a.encode("utf-8"))

        # Duplicate retry of chunk2a at offset=0 is idempotently ignored
        acc2a_dup, _, err_dup = store.append_job_log(
            job_id=job_id,
            worker_id="w-2",
            lease_token=j2["lease_token"],
            offset=0,
            chunk=chunk2a,
            max_bytes=1024 * 1024,
        )
        assert err_dup is None and acc2a_dup == len(chunk2a.encode("utf-8"))

        # Next chunk at offset=acc2a appends cleanly
        chunk2b = "[2/128] OK AttemptTwoLineB\n"
        acc2b, _, err2b = store.append_job_log(
            job_id=job_id,
            worker_id="w-2",
            lease_token=j2["lease_token"],
            offset=acc2a,
            chunk=chunk2b,
            max_bytes=1024 * 1024,
        )
        assert err2b is None
        assert acc2b == len((chunk2a + chunk2b).encode("utf-8"))

        log_res = store.read_job_log(job_id, offset=0)
        assert log_res is not None
        full_text, _, _, _ = log_res
        assert "AttemptOneLineA" in full_text
        assert "=== Retry attempt 2 leased by w-2" in full_text
        assert full_text.count("AttemptTwoLineA") == 1
        assert "AttemptTwoLineB" in full_text
    finally:
        store.close()
