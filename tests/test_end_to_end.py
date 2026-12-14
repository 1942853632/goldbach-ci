"""End-to-end integration tests: Web -> Master -> Worker -> Cache -> Logs -> Outbox -> Admin SPA."""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import tarfile
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest

from goldbach_ci.master import routes_web
from goldbach_ci.master.app import create_app
from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.master.preflight import run_master_preflight
from goldbach_ci.master.storage import LocalStorage
from goldbach_ci.shared.config import MasterConfig, WorkerConfig
from goldbach_ci.shared.hashing import sha256_bytes, sha256_text
from goldbach_ci.shared.policy import MAX_SINGLE_FILE_BYTES, validate_bundle
from goldbach_ci.shared.protocol import BundleProfile, ResourceLimits, TrustLevel
from goldbach_ci.worker import sandbox
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.preflight import run_worker_preflight


def make_targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def build_test_master(tmp_path: Path, *, remote_cache: bool = True):
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        web_callback_base_url="http://web-mock/web/ci-v2",
        jwt_secret="j" * 40,
        admin_token="admin-secret-token-1234",
        web_ingest_token="web-ingest-token-1234",
        web_callback_secret="web-callback-secret-1234",
        lease_timeout_s=2,
        tiers={
            "standard": ResourceLimits(
                cpus=1,
                memory_mb=4096,
                cache_fetch_timeout_s=30,
                dep_compile_timeout_s=45,
                compile_timeout_s=60,
                replay_timeout_s=60,
                job_timeout_s=240,
            ),
            "grh": ResourceLimits(
                cpus=2,
                memory_mb=8192,
                cache_fetch_timeout_s=60,
                dep_compile_timeout_s=90,
                compile_timeout_s=120,
                replay_timeout_s=120,
            ),
        },
    )
    cfg.storage.backend = "local"
    cfg.storage.local_dir = str(tmp_path / "storage")
    cfg.cache.remote_sync = remote_cache

    store = MasterStore(Path(cfg.db_path), Path(cfg.logs_dir))
    storage = LocalStorage(Path(cfg.storage.local_dir), cfg.public_url, cfg.jwt_secret)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot(
        "a" * 40,
        {
            "Conjectures.Goldbach.ExtLemma": b"import Init\ntheorem Conjectures.Goldbach.ExtLemma : True := trivial\n",
        },
    )
    app = create_app(cfg, store=store, storage=storage, repo=repo, start_loops=False)
    return cfg, store, storage, repo, app


async def test_submission_timings_survive_duplicate_and_lease_retry(tmp_path: Path, monkeypatch) -> None:
    cfg, store, _storage, _repo, app = build_test_master(tmp_path, remote_cache=False)
    clock = iter((10.0, 10.125, 10.5, 20.0, 20.25))
    monkeypatch.setattr(routes_web, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    web_headers = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    token = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="std-1", tier="standard").jwt
    worker_headers = {"Authorization": f"Bearer {token}"}
    meta = {
        "job_id": "job-ingress-timing",
        "task_id": "L-ingress-timing",
        "kind": "check_statement",
        "module": "Conjectures.Cuts.IngressTiming",
        "frozen_statement": "True",
        "statement_sha256": sha256_text("True"),
        "submitter": "alice",
        "submitted_at": datetime.now(UTC).isoformat(),
    }
    job_url = f"/ci/v4/jobs/{meta['job_id']}"
    lease_url = "/api/worker/v1/jobs/lease?wait=0"
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        submitted = await client.post("/ci/v4/jobs", headers=web_headers, data={"meta": json.dumps(meta)})
        assert submitted.status_code == 202, submitted.text
        assert (submitted.json()["parse_ms"], submitted.json()["guard_ms"]) == (125, 500)

        duplicate = await client.post("/ci/v4/jobs", headers=web_headers, data={"meta": json.dumps(meta)})
        assert duplicate.status_code == 200, duplicate.text
        assert (duplicate.json()["parse_ms"], duplicate.json()["guard_ms"]) == (125, 500)

        queued = await client.get(job_url, headers=web_headers)
        assert (queued.json()["parse_ms"], queued.json()["guard_ms"]) == (125, 500)
        first_lease = await client.post(lease_url, headers=worker_headers, json={})
        assert first_lease.status_code == 200, first_lease.text
        with store._lock:
            store._conn.execute("UPDATE jobs SET lease_expires_at = 0 WHERE job_id = ?", (meta["job_id"],))
            store._conn.commit()
        requeued, failed = store.reap_expired_leases(cfg.lease_timeout_s)
        assert len(requeued) == 1 and not failed
        retry = await client.get(job_url, headers=web_headers)
        assert (retry.json()["parse_ms"], retry.json()["guard_ms"]) == (125, 500)

        second_lease = await client.post(lease_url, headers=worker_headers, json={})
        assert second_lease.status_code == 200, second_lease.text
        assert second_lease.json()["attempt"] == 2
        completed = await client.post(
            f"/api/worker/v1/jobs/{meta['job_id']}/result",
            headers=worker_headers,
            json={
                "lease_token": second_lease.json()["lease_token"],
                "verdict": "accepted",
                "metrics": {"guard_ms": 0, "compile_ms": 77, "observed_sandbox_cpu_usec": 0},
            },
        )
        assert completed.status_code == 200 and completed.json()["recorded"], completed.text
        detail = (await client.get(job_url, headers=web_headers)).json()
        assert (detail["parse_ms"], detail["guard_ms"]) == (125, 500)
        assert detail["metrics"]["guard_ms"] == 500
        assert detail["metrics"]["compile_ms"] == 77
        assert detail["metrics"]["observed_sandbox_cpu_usec"] == 0
        assert [tuple(row) for row in store._conn.execute(
            "SELECT attempt, guard_ms, observed_sandbox_cpu_usec FROM job_metrics WHERE job_id = ?",
            (meta["job_id"],),
        )] == [(2, 500, 0)]
    store.close()


def test_legacy_ingress_timings_are_unknown_after_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "master.sqlite"
    logs_dir = tmp_path / "logs"
    store = MasterStore(db_path, logs_dir)
    store.close()
    with sqlite3.connect(db_path) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(jobs)")}
        for column in ("parse_ms", "guard_ms"):
            if column in columns:
                conn.execute(f"ALTER TABLE jobs DROP COLUMN {column}")
        metric_columns = {row[1] for row in conn.execute("PRAGMA table_info(job_metrics)")}
        if "observed_sandbox_cpu_usec" in metric_columns:
            conn.execute("ALTER TABLE job_metrics DROP COLUMN observed_sandbox_cpu_usec")
        conn.execute(
            "INSERT INTO jobs (job_id, task_id, kind, tier, module, status, submitted_at, created_at) "
            "VALUES ('legacy', 'L-old', 'check_statement', 'standard', 'Legacy', 'accepted', ?, ?)",
            ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO job_metrics (job_id, attempt, worker_id, tier, verdict, recorded_at) "
            "VALUES ('legacy', 1, 'std-1', 'standard', 'accepted', '2026-01-01T00:00:01Z')"
        )
    store = MasterStore(db_path, logs_dir)
    try:
        detail = store.get_job_detail("legacy")
        assert detail is not None and detail.metrics is not None
        assert detail.parse_ms is None and detail.guard_ms is None
        assert detail.metrics.guard_ms is None
        assert detail.metrics.observed_sandbox_cpu_usec is None
        assert store._conn.execute("SELECT observed_sandbox_cpu_usec FROM job_metrics").fetchone()[0] is None
    finally:
        store.close()


@pytest.mark.asyncio
async def test_full_e2e_proof_pipeline_with_cold_dep_cache_and_logs(tmp_path: Path, monkeypatch) -> None:
    cfg, store, storage, _repo, app = build_test_master(tmp_path, remote_cache=True)
    transport = httpx2.ASGITransport(app=app)

    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Admin issues a stateless JWT for std-1
        tok_resp = await client.post(
            "/api/admin/v1/tokens/issue",
            headers={"Authorization": f"Bearer {cfg.admin_token}"},
            json={"worker_id": "std-1", "tier": "standard", "trust": "trusted", "days": 30},
        )
        assert tok_resp.status_code == 200
        worker_jwt = tok_resp.json()["jwt"]

        # 2. Web submits a multi-file .tar.gz proof depending on an uncached main module ExtLemma
        stmt = "∀ n : Nat, n = n"
        archive = make_targz(
            {
                "lean/Conjectures/Cuts/TaskDemo/M01.lean": (
                    b"import Conjectures.Goldbach.ExtLemma\ndef helper : Nat := 42\n"
                ),
                "lean/Conjectures/Cuts/TaskDemo.lean": (
                    "import Conjectures.Cuts.TaskDemo.M01\ntheorem Conjectures.Cuts.TaskDemo : ∀ n : Nat, n = n := fun _ => rfl\n".encode()
                ),
            }
        )
        meta = {
            "job_id": "job-e2e-001",
            "task_id": "L-goldbach-cut-demo",
            "kind": "verify_proof",
            "tier": "standard",
            "module": "Conjectures.Cuts.TaskDemo",
            "entry_file": "lean/Conjectures/Cuts/TaskDemo.lean",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "bundle_sha256": sha256_bytes(archive),
            "submitter": "alice",
            "submitter_github_id": 12345678,
            "submitted_at": datetime.now(UTC).isoformat(),
            "model": "gemini-4-neon",
            "harness": "t3-code",
            "harness_version": "1.0",
        }
        sub_resp = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)},
            files={"bundle": ("TaskDemo.tar.gz", archive, "application/gzip")},
        )
        assert sub_resp.status_code == 202, sub_resp.text
        body = sub_resp.json()
        assert body["file_count"] == 2
        assert body["external_imports"] == ["Conjectures.Goldbach.ExtLemma"]

        # Idempotent re-submit returns 200 without duplicating
        dup_resp = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)},
            files={"bundle": ("TaskDemo.tar.gz", archive, "application/gzip")},
        )
        assert dup_resp.status_code == 200

        # 3. Worker sends heartbeat & runs one job in mock mode
        wcfg = WorkerConfig(
            master_url="http://testserver",
            worker_jwt=worker_jwt,
            work_dir=str(tmp_path / "w1_work"),
            cache_dir=str(tmp_path / "w1_cache"),
            base_dir=str(tmp_path / "w1_base"),
            sandbox="subprocess",
            mock_executor=True,
        )
        agent = WorkerAgent(wcfg, http_client=client)
        hb = await agent.send_heartbeat_once()
        assert hb is not None and not hb.drain

        async def fake_spawn(*cmd, **kwargs):
            unit = next(arg.split("=", 1)[1] for arg in cmd if arg.startswith("--unit="))
            cgroup = tmp_path / f"{unit}.service"
            cgroup.mkdir()
            cpu_stat = cgroup / "cpu.stat"
            initial, final = {
                "compile": (10, 30),
                "replay": (40, None),
                "missing": (None, None),
                "warmup": (1000, 2000),
            }[cmd[-1]]
            if initial is not None:
                cpu_stat.write_text(f"usage_usec {initial}\n", encoding="ascii")

            class FakeProcess:
                pid = 123
                returncode = None

                async def communicate(self):
                    await asyncio.sleep(0)  # Give the monitor its first poll.
                    if final is None:
                        cpu_stat.unlink(missing_ok=True)
                    else:
                        cpu_stat.write_text(f"usage_usec {final}\n", encoding="ascii")
                    self.returncode = 1
                    return b"", b""

            return FakeProcess()

        def cleanup(unit):
            (tmp_path / f"{unit}.service" / "cpu.stat").unlink(missing_ok=True)
            return "exit-code", None

        monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
        monkeypatch.setattr(sandbox, "_slice_cgroup_dir", lambda name: tmp_path)
        monkeypatch.setattr(sandbox.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(sandbox, "_inspect_and_cleanup_systemd_unit", cleanup)
        runner = sandbox.SandboxRunner(mode="systemd")
        start_warmup = asyncio.Event()

        async def run_sandbox(command):
            await runner.run(command, cwd=tmp_path, env={}, limits=cfg.tiers["standard"], timeout_s=60)

        async def warmup():
            await start_warmup.wait()
            await run_sandbox(["warmup"])

        original_executor = agent._run_mock_job

        async def run_with_sampled_sandboxes(*args):
            start_warmup.set()
            await asyncio.gather(run_sandbox(["compile"]), run_sandbox(["replay"]), run_sandbox(["missing"]))
            await warmup_task
            return await original_executor(*args)

        warmup_task = asyncio.create_task(warmup())
        monkeypatch.setattr(agent, "_run_mock_job", run_with_sampled_sandboxes)
        ran = await agent.run_one_job(wait_s=1)
        assert ran is True

        # 4. Verify job detail (via Web & Admin), phase/compiled_at, metrics, archive_status=pending, and streamed log
        web_detail_resp = await client.get(
            "/ci/v4/jobs/job-e2e-001",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
        )
        assert web_detail_resp.status_code == 200
        detail = web_detail_resp.json()
        assert detail["status"] == "accepted"
        assert detail["phase"] == "completed"
        assert detail["compiled_at"] is not None
        assert detail["verdict"] == "accepted"
        assert detail["archive_status"] == "pending"
        assert detail["metrics"]["dep_rebuilt_count"] == 1
        assert detail["metrics"]["cache_misses"] == 1
        assert detail["metrics"]["dep_compile_ms"] > 0
        assert detail["metrics"]["compile_ms"] > 0
        assert detail["metrics"]["observed_sandbox_cpu_usec"] == 70

        log_resp = await client.get(
            "/ci/v4/jobs/job-e2e-001/log?offset=0",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
        )
        assert log_resp.status_code == 200
        log_data = log_resp.json()
        assert log_data["finished"] is True
        assert "Cold-built Conjectures.Goldbach.ExtLemma" in log_data["content"]
        assert "ACCEPTED Conjectures.Cuts.TaskDemo" in log_data["content"]

        # 5. Verify Outbox coalesced obsolete running/phase rows into the terminal completed event
        outbox = store.due_outbox_events(limit=10)
        assert [ev["event_type"] for ev in outbox] == ["completed"]
        all_outbox = store._conn.execute(
            "SELECT event_type, payload_json, last_error FROM web_outbox WHERE job_id = ? ORDER BY id ASC",
            ("job-e2e-001",),
        ).fetchall()
        assert [row["event_type"] for row in all_outbox] == ["running", "phase", "completed"]
        assert all_outbox[0]["last_error"] == "superseded_by_terminal"
        assert all_outbox[1]["last_error"] == "superseded_by_terminal"
        phase_payload = json.loads(all_outbox[1]["payload_json"])
        assert phase_payload["phase"] == "compiled"
        assert phase_payload["compiled_at"] is not None
        assert phase_payload["metrics"]["compile_ms"] > 0
        assert phase_payload["metrics"]["dep_compile_ms"] > 0

        # 6. Verify second worker on another cache dir hits remote cache (0 cold misses!)
        tok2 = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="std-2", tier="standard", trust=TrustLevel.TRUSTED)
        meta2 = dict(meta, job_id="job-e2e-002")
        sub2 = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta2)},
            files={"bundle": ("TaskDemo.tar.gz", archive, "application/gzip")},
        )
        assert sub2.status_code == 202
        wcfg2 = WorkerConfig(
            master_url="http://testserver",
            worker_jwt=tok2.jwt,
            work_dir=str(tmp_path / "w2_work"),
            cache_dir=str(tmp_path / "w2_cache"),
            base_dir=str(tmp_path / "w2_base"),
            sandbox="subprocess",
            mock_executor=True,
        )
        agent2 = WorkerAgent(wcfg2, http_client=client)
        assert await agent2.run_one_job(wait_s=1) is True
        d2 = (
            await client.get("/api/admin/v1/jobs/job-e2e-002", headers={"Authorization": f"Bearer {cfg.admin_token}"})
        ).json()
        assert d2["metrics"]["cache_hits"] == 1
        assert d2["metrics"]["cache_misses"] == 0
        assert d2["metrics"]["observed_sandbox_cpu_usec"] is None

        # 7. Verify Vue SPA static serving & history fallback
        spa = await client.get("/admin/jobs/job-e2e-001")
        assert spa.status_code == 200
        assert '<div id="app">' in spa.text
    store.close()


@pytest.mark.asyncio
async def test_admin_bundle_reaches_worker_and_git_archive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, store, _storage, repo, app = build_test_master(tmp_path, remote_cache=False)
    module = "Conjectures.Cuts.TaskLarge"
    entry = "lean/Conjectures/Cuts/TaskLarge.lean"
    files = {f"{entry[:-5]}/Part{i}.lean": f"def p{i} : Nat := {i}\n".encode() for i in range(128)}
    files[entry] = (
        "".join(f"import {module}.Part{i}\n" for i in range(128)) + f"theorem {module} : True := trivial\n"
    ).encode().ljust(MAX_SINGLE_FILE_BYTES + 1, b" ")
    archive = make_targz(files)
    meta = {
        "job_id": "job-large-admin",
        "task_id": "L-goldbach-large-admin",
        "kind": "verify_proof",
        "module": module,
        "entry_file": entry,
        "frozen_statement": "True",
        "statement_sha256": sha256_text("True"),
        "bundle_sha256": sha256_bytes(archive),
        "bundle_profile": BundleProfile.ADMIN,
        "submitter": "alice",
        "submitter_github_id": 123,
        "submitted_at": datetime.now(UTC).isoformat(),
    }
    jwt = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="std-large", tier="standard", trust=TrustLevel.TRUSTED)
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)},
            files={"bundle": ("proof.tar.gz", archive, "application/gzip")},
        )
        assert response.status_code == 202, response.text
        assert response.json()["file_count"] == 129
        legacy_lease = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {jwt.jwt}"},
            json={},
        )
        assert legacy_lease.status_code == 204
        worker = WorkerAgent(
            WorkerConfig(
                master_url="http://testserver",
                worker_jwt=jwt.jwt,
                work_dir=str(tmp_path / "work"),
                cache_dir=str(tmp_path / "cache"),
                base_dir=str(tmp_path / "base"),
                sandbox="subprocess",
                mock_executor=True,
            ),
            http_client=client,
        )
        assert await worker.run_one_job(wait_s=1)
        detail = (
            await client.get(
                f"/ci/v4/jobs/{meta['job_id']}",
                headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            )
        ).json()
        assert detail["status"] == "accepted"
        assert detail["manifest"]["files_sha256"] == {path: sha256_bytes(data) for path, data in files.items()}

    [job] = store.list_pending_archives()
    assert job["bundle_profile"] == "admin"
    source_repo = tmp_path / "proof-repo"
    source_repo.mkdir()
    repo._run_git(["init", "-b", "main"], cwd=source_repo)
    repo._run_git(
        ["-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "--allow-empty", "-m", "Start"],
        cwd=source_repo,
    )
    monkeypatch.setattr(repo, "git_dir", tmp_path / "mirror.git")
    monkeypatch.setattr(repo.cfg, "remote_url", str(source_repo))
    monkeypatch.setattr(repo.cfg, "enabled", True)

    async def merge_local_branch(_committed, batch_branch, _base_branch):
        repo._run_git(["merge", "--ff-only", batch_branch], cwd=source_repo)
        sha = repo._run_git(["rev-parse", "HEAD"], cwd=source_repo).decode().strip()
        return "test://proof-repo", 1, sha

    monkeypatch.setattr(repo, "_open_and_merge_pr", merge_local_branch)
    assert await app.state.runtime.run_merge_train_once() == 1
    assert repo._run_git(["show", f"HEAD:{entry}"], cwd=source_repo) == files[entry]
    archived_paths = repo._run_git(["ls-tree", "-r", "--name-only", "HEAD"], cwd=source_repo).decode().splitlines()
    assert sorted(archived_paths) == sorted(files)
    repo.sync_and_scan()
    downstream = "Conjectures.Cuts.TaskAfterLarge"
    result = validate_bundle(
        make_targz(
            {
                "lean/Conjectures/Cuts/TaskAfterLarge.lean": (
                    f"import {module}\ntheorem {downstream} : True := {module}\n"
                ).encode(),
            }
        ),
        expected_module=downstream,
        expected_entry_file=None,
        main_community_graph=repo.snapshot.community_graph,
    )
    assert result.ok, result.violations
    assert len(result.external_dag) == len(files)
    store.close()


@pytest.mark.asyncio
async def test_tier_isolation_lease_reaper_and_heartbeat_cancel(tmp_path: Path) -> None:
    cfg, store, _storage, _repo, app = build_test_master(tmp_path, remote_cache=False)
    transport = httpx2.ASGITransport(app=app)
    std_tok = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="std-1", tier="standard").jwt
    grh_tok = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="grh-1", tier="grh").jwt

    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # GRH auto-routing test: submitter asks for standard, but bundle imports Main -> auto-routed to grh!
        grh_stmt = "True"
        grh_arc = make_targz({
            "lean/Conjectures/Cuts/GrhAuto.lean": b"import Mathlib\nimport Main\ntheorem Conjectures.Cuts.GrhAuto : True := trivial\n"
        })
        grh_meta = {
            "job_id": "job-grh-auto",
            "task_id": "L-grh-auto",
            "kind": "verify_proof",
            "tier": "standard",
            "module": "Conjectures.Cuts.GrhAuto",
            "frozen_statement": grh_stmt,
            "statement_sha256": sha256_text(grh_stmt),
            "submitter": "bob",
            "submitted_at": datetime.now(UTC).isoformat(),
        }
        r_auto = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(grh_meta)},
            files={"bundle": ("GrhAuto.tar.gz", grh_arc, "application/gzip")},
        )
        assert r_auto.status_code == 202
        assert r_auto.json()["tier"] == "grh"
        assert r_auto.json()["uses_grh"] is True
        # Cancel job-grh-auto so the next grh lease picks job-grh-only deterministically
        await client.post(
            "/ci/v4/jobs/job-grh-auto/cancel",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            json={"reason": "done_checking_routing"},
        )

        stmt = "True"
        meta = {
            "job_id": "job-grh-only",
            "task_id": "L-grh-1",
            "kind": "check_statement",
            "tier": "grh",
            "module": "Conjectures.Cuts.GrhOne",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "submitter": "bob",
            "submitted_at": datetime.now(UTC).isoformat(),
        }
        r = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)},
        )
        assert r.status_code == 202

        # Standard worker must NOT lease a grh job (204 No Content)
        r_std = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {std_tok}"},
            json={},
        )
        assert r_std.status_code == 204

        # GRH worker leases it and gets per-stage timeout budgets
        r_grh = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={},
        )
        assert r_grh.status_code == 200
        leased_body = r_grh.json()
        lease_token = leased_body["lease_token"]
        assert leased_body["resource_limits"]["cache_fetch_timeout_s"] == 60
        assert leased_body["resource_limits"]["dep_compile_timeout_s"] == 90
        assert leased_body["resource_limits"]["compile_timeout_s"] == 120
        assert leased_body["resource_limits"]["replay_timeout_s"] == 120

        # Active lease can report phase updates; job detail reflects live phase immediately
        ph_ok = await client.post(
            "/api/worker/v1/jobs/job-grh-only/phase",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={"lease_token": lease_token, "phase": "compiling", "detail": "1/2 (M01)"},
        )
        assert ph_ok.status_code == 200
        live_detail = (
            await client.get("/ci/v4/jobs/job-grh-only", headers={"Authorization": f"Bearer {cfg.web_ingest_token}"})
        ).json()
        assert live_detail["phase"] == "compiling"
        assert live_detail["phase_detail"] == "1/2 (M01)"

        # Simulate expired lease (> lease_timeout_s=2) -> reaper requeues it
        with store._lock:
            store._conn.execute(
                "UPDATE jobs SET lease_expires_at = ? WHERE job_id = ?", (time.time() - 5, "job-grh-only")
            )
            store._conn.commit()
        requeued, failed = store.reap_expired_leases(cfg.lease_timeout_s)
        assert len(requeued) == 1 and not failed

        # Old stale lease_token is rejected on both /phase and /result (anti split-brain)
        stale_ph = await client.post(
            "/api/worker/v1/jobs/job-grh-only/phase",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={"lease_token": lease_token, "phase": "compiled"},
        )
        assert stale_ph.status_code == 403

        stale_res = await client.post(
            "/api/worker/v1/jobs/job-grh-only/result",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={"lease_token": lease_token, "verdict": "accepted"},
        )
        assert stale_res.status_code == 403

        # Re-lease as attempt 2, then cancel via Web -> next heartbeat receives cancel_jobs
        r_grh2 = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={},
        )
        assert r_grh2.status_code == 200
        assert r_grh2.json()["attempt"] == 2
        lease2 = r_grh2.json()["lease_token"]

        c_resp = await client.post(
            "/ci/v4/jobs/job-grh-only/cancel",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            json={"reason": "superseded"},
        )
        assert c_resp.status_code == 200 and c_resp.json()["cancelled"] is True

        hb_resp = await client.post(
            "/api/worker/v1/heartbeat",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={
                "cpu_cores": 2,
                "active_jobs": [{"job_id": "job-grh-only", "lease_token": lease2, "stage": "compiling"}],
            },
        )
        assert hb_resp.status_code == 200
        assert "job-grh-only" in hb_resp.json()["cancel_jobs"]
    store.close()


@pytest.mark.asyncio
async def test_preflight_checks_fail_fast_and_pass(tmp_path: Path) -> None:
    empty_cfg = MasterConfig(db_path=str(tmp_path / "m.sqlite"), logs_dir=str(tmp_path / "logs"))
    items = await run_master_preflight(empty_cfg, verify_remotes=False)
    failed_names = {i.name for i in items if not i.ok and i.fatal}
    assert {"CI_JWT_SECRET", "CI_ADMIN_TOKEN", "CI_WEB_TOKEN"}.issubset(failed_names)

    # Single-token simplification: setting only web_token + ensure_runtime_secrets() passes preflight!
    simple_cfg = MasterConfig(
        db_path=str(tmp_path / "simple" / "m.sqlite"),
        logs_dir=str(tmp_path / "simple" / "logs"),
        web_token="single-web-token-123456",
    )
    simple_cfg.storage.local_dir = str(tmp_path / "simple" / "storage")
    jwt_auto, admin_auto = simple_cfg.ensure_runtime_secrets()
    assert jwt_auto is True and admin_auto is True
    assert simple_cfg.web_ingest_token == "single-web-token-123456"
    assert simple_cfg.web_callback_secret == "single-web-token-123456"
    simple_items = await run_master_preflight(simple_cfg, verify_remotes=False)
    assert all(i.ok or not i.fatal for i in simple_items)

    # Second call reuses persisted .jwt_secret and .admin_token instead of regenerating
    simple_cfg2 = MasterConfig(
        db_path=str(tmp_path / "simple" / "m.sqlite"),
        logs_dir=str(tmp_path / "simple" / "logs"),
        web_token="single-web-token-123456",
    )
    jwt_auto2, admin_auto2 = simple_cfg2.ensure_runtime_secrets()
    assert jwt_auto2 is False and admin_auto2 is False
    assert simple_cfg2.jwt_secret == simple_cfg.jwt_secret
    assert simple_cfg2.admin_token == simple_cfg.admin_token

    valid_cfg, store, _, _, _ = build_test_master(tmp_path)
    items_ok = await run_master_preflight(valid_cfg, verify_remotes=False)
    assert all(i.ok or not i.fatal for i in items_ok)
    store.close()

    wcfg = WorkerConfig(
        master_url="http://127.0.0.1:8780",
        worker_jwt=issue_worker_jwt(secret=valid_cfg.jwt_secret, worker_id="std-1", tier="standard").jwt,
        work_dir=str(tmp_path / "ww"),
        cache_dir=str(tmp_path / "wc"),
        base_dir=str(tmp_path / "wb"),
        goal_env_dir=str(tmp_path / "goal-env"),
        min_free_disk_gb=0.01,
        sandbox="subprocess",
        mock_executor=True,
    )
    w_items = await run_worker_preflight(wcfg, check_master=False)
    assert all(i.ok or not i.fatal for i in w_items)


@pytest.mark.asyncio
async def test_same_submitter_supersede_and_resolved_task_auto_cancel(tmp_path: Path) -> None:
    cfg, store, _, _, app = build_test_master(tmp_path)
    w1_tok = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="std-1", tier="standard").jwt
    w2_tok = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="std-2", tier="standard").jwt

    stmt = "True"
    arc = make_targz(
        {
            "lean/Conjectures/Cuts/RaceTask.lean": (
                b"import Mathlib.Data.Nat.Basic\n"
                b"theorem Conjectures.Cuts.RaceTask : True := trivial\n"
            )
        }
    )

    async def submit_job(client: httpx2.AsyncClient, jid: str, user: str) -> httpx2.Response:
        meta = {
            "job_id": jid,
            "task_id": "L-race-task",
            "kind": "verify_proof",
            "tier": "standard",
            "module": "Conjectures.Cuts.RaceTask",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "submitter": user,
            "submitted_at": datetime.now(UTC).isoformat(),
        }
        return await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)},
            files={"bundle": ("RaceTask.tar.gz", arc, "application/gzip")},
        )

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Alice submits job-a1 and Bob submits job-b1 on the same task; both start running.
        assert (await submit_job(client, "job-a1", "alice")).status_code == 202
        assert (await submit_job(client, "job-b1", "bob")).status_code == 202

        lease_a1 = (
            await client.post(
                "/api/worker/v1/jobs/lease?wait=0",
                headers={"Authorization": f"Bearer {w1_tok}"},
                json={},
            )
        ).json()
        assert lease_a1["job_id"] == "job-a1"

        lease_b1 = (
            await client.post(
                "/api/worker/v1/jobs/lease?wait=0",
                headers={"Authorization": f"Bearer {w2_tok}"},
                json={},
            )
        ).json()
        assert lease_b1["job_id"] == "job-b1"

        # 2. Alice resubmits job-a2 -> ONLY Alice's running job-a1 is cancelled; Bob's job-b1 stays running!
        assert (await submit_job(client, "job-a2", "alice")).status_code == 202
        assert store.get_job_row("job-a1")["status"] == "cancelled"
        assert "superseded_by_new_submission:job-a2" in store.get_job_row("job-a1")["diagnostic"]
        assert store.get_job_row("job-b1")["status"] == "running"
        assert store.get_job_row("job-a2")["status"] == "queued"

        # Worker 1 heartbeat receives cancel_jobs=['job-a1']; Worker 2 does NOT.
        hb1 = await client.post(
            "/api/worker/v1/heartbeat",
            headers={"Authorization": f"Bearer {w1_tok}"},
            json={
                "cpu_cores": 2,
                "active_jobs": [{"job_id": "job-a1", "lease_token": lease_a1["lease_token"], "stage": "compiling"}],
            },
        )
        assert hb1.status_code == 200
        assert "job-a1" in hb1.json()["cancel_jobs"]
        hb2 = await client.post(
            "/api/worker/v1/heartbeat",
            headers={"Authorization": f"Bearer {w2_tok}"},
            json={
                "cpu_cores": 2,
                "active_jobs": [{"job_id": "job-b1", "lease_token": lease_b1["lease_token"], "stage": "compiling"}],
            },
        )
        assert hb2.status_code == 200
        assert hb2.json()["cancel_jobs"] == []

        # Worker 1 posts late cancelled result -> recorded=False, job stays cancelled, worker slot cleared.
        late_res = await client.post(
            "/api/worker/v1/jobs/job-a1/result",
            headers={"Authorization": f"Bearer {w1_tok}"},
            json={
                "lease_token": lease_a1["lease_token"],
                "verdict": "error",
                "error_code": "cancelled",
                "diagnostic": "cancelled by master",
            },
        )
        assert late_res.status_code == 200
        assert late_res.json()["recorded"] is False
        assert store.get_job_row("job-a1")["status"] == "cancelled"

        # 3. Worker 1 leases Alice's job-a2, and Charlie queues job-c1 on the same task.
        lease_a2 = (
            await client.post(
                "/api/worker/v1/jobs/lease?wait=0",
                headers={"Authorization": f"Bearer {w1_tok}"},
                json={},
            )
        ).json()
        assert lease_a2["job_id"] == "job-a2"
        assert (await submit_job(client, "job-c1", "charlie")).status_code == 202

        # 4. Bob's job-b1 finishes ACCEPTED -> Alice's running job-a2 AND Charlie's queued job-c1
        # MUST NOT be cancelled (1-hour shared reward pool window lets competing submitters finish!).
        acc_res = await client.post(
            "/api/worker/v1/jobs/job-b1/result",
            headers={"Authorization": f"Bearer {w2_tok}"},
            json={
                "lease_token": lease_b1["lease_token"],
                "verdict": "accepted",
                "diagnostic": "ok",
            },
        )
        assert acc_res.status_code == 200
        assert acc_res.json()["recorded"] is True
        assert store.get_job_row("job-b1")["status"] == "accepted"
        assert store.get_job_row("job-a2")["status"] == "running"
        assert store.get_job_row("job-c1")["status"] == "queued"

        # Worker 1 heartbeat receives NO cancel_jobs for Alice's job-a2.
        hb1_after = await client.post(
            "/api/worker/v1/heartbeat",
            headers={"Authorization": f"Bearer {w1_tok}"},
            json={
                "cpu_cores": 2,
                "active_jobs": [{"job_id": "job-a2", "lease_token": lease_a2["lease_token"], "stage": "compiling"}],
            },
        )
        assert hb1_after.status_code == 200
        assert hb1_after.json()["cancel_jobs"] == []

        # 5. Public read-only dashboard APIs work without admin token and strip sensitive fields
        pub_w = await client.get("/api/public/v1/workers")
        assert pub_w.status_code == 200
        w_list = pub_w.json()
        assert len(w_list) >= 2
        assert all(w["jti"] == "" for w in w_list)

        pub_j = await client.get("/api/public/v1/jobs?status=accepted")
        assert pub_j.status_code == 200
        j_items = pub_j.json()["items"]
        assert len(j_items) == 1
        assert j_items[0]["job_id"] == "job-b1"
        assert "diagnostic" not in j_items[0]
        assert "frozen_statement" not in j_items[0]

        # Public job detail & live progress log work without admin token (with URL query redaction)
        pub_detail = await client.get("/api/public/v1/jobs/job-b1")
        assert pub_detail.status_code == 200
        assert pub_detail.json()["submitter"] == "bob"
        assert pub_detail.json()["task_id"] == "L-race-task"

        pub_log = await client.get("/api/public/v1/jobs/job-b1/log")
        assert pub_log.status_code == 200
        assert pub_log.json()["job_id"] == "job-b1"

        # Admin-only endpoints remain protected without token
        assert (await client.get("/api/admin/v1/jobs/job-b1")).status_code == 401
        assert (await client.get("/api/admin/v1/jobs/job-b1/log")).status_code == 401
        assert (await client.post("/api/admin/v1/jobs/job-b1/cancel", json={"reason": "x"})).status_code == 401

        # 6. Master startup / stall lease grace protects active running jobs from false reaping
        # First lease picks up Charlie's still-queued job-c1 (which was NOT cancelled on Bob's accept!)
        lease_c1 = (
            await client.post(
                "/api/worker/v1/jobs/lease?wait=0",
                headers={"Authorization": f"Bearer {w2_tok}"},
                json={},
            )
        ).json()
        assert lease_c1["job_id"] == "job-c1"

        assert (await submit_job(client, "job-grace-1", "dave")).status_code == 202
        lease_d = (
            await client.post(
                "/api/worker/v1/jobs/lease?wait=0",
                headers={"Authorization": f"Bearer {w1_tok}"},
                json={},
            )
        ).json()
        assert lease_d["job_id"] == "job-grace-1"
        # Simulate an already-expired lease right after a host stall or Master restart
        # (job-a2, job-c1, and job-grace-1 are all active running jobs -> 3 extended)
        store._conn.execute("UPDATE jobs SET lease_expires_at = ? WHERE job_id = ?", (time.time() - 10, "job-grace-1"))
        store._conn.commit()
        assert store.extend_active_leases(180) == 3
        req_after, fail_after = store.reap_expired_leases(180)
        assert req_after == [] and fail_after == []
        assert store.get_job_row("job-grace-1")["status"] == "running"
    store.close()
