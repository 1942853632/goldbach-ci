"""Tests for check_statement official dependency pipeline, commit pinning, tier routing, and leck goal classification."""

from __future__ import annotations

import asyncio
import io
import json
import subprocess
import tarfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.git_repo import PIN_REF_PREFIX, ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.shared.config import CacheConfig, GitHubSyncConfig, MasterConfig, StorageConfig, WorkerConfig
from goldbach_ci.shared.hashing import sha256_bytes, sha256_text
from goldbach_ci.shared.policy import MAX_EXTERNAL_CLOSURE, resolve_statement_imports
from goldbach_ci.shared.protocol import ResourceLimits, TrustLevel, Verdict
from goldbach_ci.worker.agent import WorkerAgent, _detect_leck_version
from goldbach_ci.worker.compiler import CompiledModule, DagCompileResult
from goldbach_ci.worker.leck_runner import LeckOutcome, LeckRunner, compute_baseline_identity
from goldbach_ci.worker.sandbox import ExecResult


def _stmt_meta(job_id: str, *, imports: list[str], stmt: str = "∀ n : Nat, n = n", tier: str = "standard") -> dict[str, Any]:
    return {
        "job_id": job_id,
        "task_id": f"L-test-{job_id}",
        "kind": "check_statement",
        "tier": tier,
        "module": "Conjectures.Test.StmtCheck",
        "frozen_statement": stmt,
        "statement_sha256": sha256_text(stmt),
        "statement_imports": imports,
        "submitter": "proposer",
        "submitted_at": datetime.now(UTC).isoformat(),
    }


def _make_master_cfg(
    tmp_path: Path, *, git_cfg: GitHubSyncConfig | None = None, remote_cache: bool = True
) -> MasterConfig:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="s" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        cache=CacheConfig(remote_sync=remote_cache),
        github_sync=git_cfg or GitHubSyncConfig(enabled=False),
    )
    cfg.tiers["statement"] = ResourceLimits(
        cpus=4.0, memory_mb=16384, compile_timeout_s=300, replay_timeout_s=300, statement_timeout_s=120
    )
    cfg.ensure_runtime_secrets()
    return cfg


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["invalid_meta", "capacity", "oversized"])
async def test_paid_rejection_survives_reopen_and_blocks_both_ingress_routes(tmp_path: Path, case: str) -> None:
    cfg = _make_master_cfg(tmp_path)
    cfg.tiers["standard"].job_timeout_s = 360
    app = create_app(cfg, start_loops=False)
    headers = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    meta = _stmt_meta("durable-paid-rejection", imports=[])
    if case == "invalid_meta":
        rejected_meta = dict(meta, verification_priority="yes", verification_extension_seconds=5)
        status, code = 422, "invalid_meta_json"
        files = None
    else:
        entry = "lean/Conjectures/Test/StmtCheck.lean"
        source = b"theorem Conjectures.Test.StmtCheck : True := trivial\n"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo(entry)
            info.size = len(source)
            tf.addfile(info, io.BytesIO(source))
        rejected_meta = dict(meta, kind="verify_proof", entry_file=entry, verification_extension_seconds=1800)
        if case == "capacity":
            status, code = 409, "verification_extension_exceeds_limit"
            archive = buf.getvalue()
        else:
            from goldbach_ci.shared.policy import BUNDLE_LIMITS
            from goldbach_ci.shared.protocol import BundleProfile

            status, code = 413, "archive_too_large"
            archive = b"x" * (BUNDLE_LIMITS[BundleProfile.STANDARD].max_archive_bytes + 1)
        files = {"bundle": ("bundle.tar.gz", archive, "application/gzip")}
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        rejected = await client.post("/ci/v4/paid-jobs", data={"meta": json.dumps(rejected_meta)}, files=files, headers=headers)
        assert rejected.status_code == status, rejected.text
        body = rejected.json()
        assert body["code"] == code
        assert body["job_id"] == meta["job_id"]
        assert body["paid_dispatch_rejected"] is True
    app.state.store.close()

    app = create_app(cfg, start_loops=False)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        for route in ("jobs", "paid-jobs"):
            retry = await client.post(f"/ci/v4/{route}", data={"meta": json.dumps(meta)}, headers=headers)
            assert retry.status_code == status, retry.text
            assert retry.json() == body
        assert app.state.store.get_job_row(meta["job_id"]) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("job_wins", [False, True])
@pytest.mark.parametrize("same_entitlement", [False, True])
async def test_paid_rejection_and_legacy_creation_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, job_wins: bool, same_entitlement: bool,
) -> None:
    from goldbach_ci.master import routes_web

    cfg = _make_master_cfg(tmp_path)
    app = create_app(cfg, start_loops=False)
    rejecting_app = create_app(cfg, start_loops=False)
    headers = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    meta = _stmt_meta("racing-paid-rejection", imports=[])
    entry = "lean/Conjectures/Test/StmtCheck.lean"
    source = b"theorem Conjectures.Test.StmtCheck : True := trivial\n"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(entry)
        info.size = len(source)
        tf.addfile(info, io.BytesIO(source))
    valid = dict(meta, kind="verify_proof", entry_file=entry)
    rejected = dict(valid, verification_priority=not same_entitlement)
    validation_paused = threading.Event()
    validation_resumed = threading.Event()
    validate_bundle = routes_web.validate_bundle
    valid_bytes = buf.getvalue()

    def controlled_validation(raw_archive, **kwargs):
        if (raw_archive == valid_bytes) != job_wins:
            validation_paused.set()
            assert validation_resumed.wait(5)
        return validate_bundle(raw_archive, **kwargs)

    monkeypatch.setattr(routes_web, "validate_bundle", controlled_validation)
    async with (
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as legacy,
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=rejecting_app), base_url="http://testserver") as paid,
    ):
        async def submit(client, route, payload, raw):
            return await client.post(f"/ci/v4/{route}", data={"meta": json.dumps(payload)},
                                     files={"bundle": ("bundle.tar.gz", raw, "application/gzip")}, headers=headers)

        create = (legacy, "jobs", valid, valid_bytes)
        reject = (paid, "paid-jobs", rejected, b"invalid archive")
        first = asyncio.create_task(submit(*(reject if job_wins else create)))
        try:
            assert await asyncio.to_thread(validation_paused.wait, 5)
            winner = await submit(*(create if job_wins else reject))
        finally:
            validation_resumed.set()
            loser = await first

    if job_wins:
        assert winner.status_code == 202, winner.text
        assert loser.status_code == (200 if same_entitlement else 409), loser.text
        assert loser.json()["job_id"] == meta["job_id"]
        assert loser.json()["verification_priority"] is False
        assert "paid_dispatch_rejected" not in loser.json()
        if not same_entitlement:
            assert loser.json()["code"] == "verification_priority_conflict"
    else:
        assert winner.status_code == loser.status_code == 422
        assert winner.json() == loser.json()
        assert loser.json()["paid_dispatch_rejected"] is True
        assert app.state.store.get_job_row(meta["job_id"]) is None


def test_resolve_statement_imports_validation_and_dag() -> None:
    graph = {
        "Conjectures.TwinPrimes.AuxLemma": ["Mathlib"],
        "Conjectures.TwinPrimes.ChenTailGrh": ["Mathlib", "Conjectures.TwinPrimes.AuxLemma"],
        "Conjectures.Cuts.GrhHelper": ["Mathlib", "Main"],
        "Conjectures.Cuts.RefuteGrh": ["Mathlib", "Conjectures.Cuts.GrhHelper"],
    }

    r_pure = resolve_statement_imports(["Mathlib", "ResearchSupport.Defs"], graph)
    assert r_pure.ok
    assert r_pure.external_dag == {}
    assert not r_pure.uses_grh
    assert not r_pure.has_community_deps

    r_direct_grh = resolve_statement_imports(["Mathlib", "Statements"], graph)
    assert r_direct_grh.ok
    assert r_direct_grh.uses_grh
    assert not r_direct_grh.has_community_deps

    r_comm = resolve_statement_imports(["Mathlib", "Conjectures.TwinPrimes.ChenTailGrh"], graph)
    assert r_comm.ok
    assert r_comm.has_community_deps
    assert not r_comm.uses_grh
    assert r_comm.external_dag == {
        "Conjectures.TwinPrimes.ChenTailGrh": ["Conjectures.TwinPrimes.AuxLemma"],
        "Conjectures.TwinPrimes.AuxLemma": [],
    }

    r_trans_grh = resolve_statement_imports(["Mathlib", "Conjectures.Cuts.RefuteGrh"], graph)
    assert r_trans_grh.ok
    assert r_trans_grh.has_community_deps
    assert r_trans_grh.uses_grh
    assert set(r_trans_grh.external_dag) == {"Conjectures.Cuts.RefuteGrh", "Conjectures.Cuts.GrhHelper"}

    r_bad_syntax = resolve_statement_imports(["Mathlib; bad"], graph)
    assert not r_bad_syntax.ok
    assert r_bad_syntax.violations[0].code == "invalid_statement_import"

    r_disallowed = resolve_statement_imports(["EvilPackage.Foo"], graph)
    assert not r_disallowed.ok
    assert r_disallowed.violations[0].code == "disallowed_import"

    r_unknown = resolve_statement_imports(["Conjectures.TwinPrimes.Missing"], graph)
    assert not r_unknown.ok
    assert r_unknown.violations[0].code == "unknown_external_import"

    # Closure limit enforcement (> MAX_EXTERNAL_CLOSURE)
    big_graph = {
        f"Conjectures.Chain.M{i}": ([f"Conjectures.Chain.M{i + 1}"] if i < MAX_EXTERNAL_CLOSURE else ["Mathlib"])
        for i in range(MAX_EXTERNAL_CLOSURE + 1)
    }
    r_too_big = resolve_statement_imports(["Conjectures.Chain.M0"], big_graph)
    assert not r_too_big.ok
    assert r_too_big.violations[0].code == "external_closure_exceeded"


@pytest.mark.asyncio
async def test_check_statement_enqueue_422_vs_503_and_tier_routing(tmp_path: Path) -> None:
    cfg = _make_master_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)  # Uninitialized: main_sha is None
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # 1. Repo snapshot unavailable -> community import returns HTTP 503 (transient), NOT 422
        r_503 = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-503", imports=["Mathlib", "Conjectures.TwinPrimes.ChenTailGrh"]))},
            headers=web_hdr,
        )
        assert r_503.status_code == 503, r_503.text
        assert r_503.json()["code"] == "repo_unavailable"

        # 2. Definite user error (disallowed prefix / bad syntax) still returns HTTP 422 even if repo isn't synced
        r_422_bad = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-422-bad", imports=["Evil.Mod"]))},
            headers=web_hdr,
        )
        assert r_422_bad.status_code == 422
        assert r_422_bad.json()["code"] == "static_guard_failed"

        # 3. Seed repo snapshot with non-GRH community module + transitive-GRH community module
        sha_v1 = "1" * 40
        repo.set_static_snapshot(
            sha_v1,
            {
                "Conjectures.TwinPrimes.AuxLemma": b"import Mathlib\ndef aux : Nat := 1\n",
                "Conjectures.TwinPrimes.ChenTailGrh": b"import Mathlib\nimport Conjectures.TwinPrimes.AuxLemma\n",
                "Conjectures.Cuts.RefuteGrh": b"import Mathlib\nimport Main\n",
            },
        )

        # Unknown community module against loaded snapshot -> HTTP 422
        r_422_unk = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-422-unk", imports=["Mathlib", "Conjectures.TwinPrimes.NoSuch"]))},
            headers=web_hdr,
        )
        assert r_422_unk.status_code == 422

        # Bring a `statement` worker online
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
            json={"hostname": "host-1", "cpu_cores": 8, "cpu_pct": 1.0, "mem_used_mb": 100, "mem_total_mb": 16000, "disk_free_gb": 50.0},
            headers={"Authorization": f"Bearer {stmt_tok}"},
        )
        assert hb.status_code == 200

        # Pure Mathlib -> `statement` tier
        r_pure = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-pure", imports=["Mathlib"]))},
            headers=web_hdr,
        )
        assert r_pure.status_code == 202
        assert r_pure.json()["tier"] == "statement"
        assert r_pure.json()["uses_grh"] is False

        # Non-GRH community dep (`ChenTailGrh`) -> `standard` tier (NOT `statement` and NOT `grh`!)
        r_comm = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-comm", imports=["Mathlib", "Conjectures.TwinPrimes.ChenTailGrh"]))},
            headers=web_hdr,
        )
        assert r_comm.status_code == 202
        body_comm = r_comm.json()
        assert body_comm["tier"] == "standard"
        assert body_comm["uses_grh"] is False
        assert sorted(body_comm["external_imports"]) == [
            "Conjectures.TwinPrimes.AuxLemma",
            "Conjectures.TwinPrimes.ChenTailGrh",
        ]

        # Transitive GRH community dep (`RefuteGrh` -> `Main`) -> `grh` tier!
        r_tgrh = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-tgrh", imports=["Mathlib", "Conjectures.Cuts.RefuteGrh"]))},
            headers=web_hdr,
        )
        assert r_tgrh.status_code == 202
        assert r_tgrh.json()["tier"] == "grh"
        assert r_tgrh.json()["uses_grh"] is True


@pytest.mark.asyncio
async def test_route_all_to_grh_routes_community_statement_to_grh_and_keeps_pure_on_statement(tmp_path: Path) -> None:
    cfg = _make_master_cfg(tmp_path)
    cfg.route_all_to_grh = True
    cfg.tiers.pop("standard", None)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot(
        "e" * 40,
        {
            "Conjectures.TwinPrimes.AuxLemma": b"import Mathlib\ndef aux : Nat := 1\n",
            "Conjectures.TwinPrimes.ChenTailGrh": b"import Mathlib\nimport Conjectures.TwinPrimes.AuxLemma\n",
        },
    )
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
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
            json={"hostname": "host-1", "cpu_cores": 8, "cpu_pct": 1.0, "mem_used_mb": 100, "mem_total_mb": 16000, "disk_free_gb": 50.0},
            headers={"Authorization": f"Bearer {stmt_tok}"},
        )
        assert hb.status_code == 200

        # Pure Mathlib still uses online `statement` tier even with route_all_to_grh=True
        r_pure = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-allgrh-pure", imports=["Mathlib"]))},
            headers=web_hdr,
        )
        assert r_pure.status_code == 202, r_pure.text
        assert r_pure.json()["tier"] == "statement"

        # Non-GRH community dep routes to `grh` (never strands in removed/unmanned `standard` tier!)
        r_comm = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-allgrh-comm", imports=["Mathlib", "Conjectures.TwinPrimes.ChenTailGrh"]))},
            headers=web_hdr,
        )
        assert r_comm.status_code == 202, r_comm.text
        assert r_comm.json()["tier"] == "grh"
        assert r_comm.json()["uses_grh"] is False


@pytest.mark.asyncio
async def test_prepare_official_deps_batches_cache_get_over_128_modules(tmp_path: Path) -> None:
    cfg = _make_master_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)
    n_mods = 140
    mods = {
        f"Conjectures.Batch.M{i}": (
            f"import Mathlib\nimport Conjectures.Batch.M{i - 1}\ndef m{i} : Nat := {i}\n".encode()
            if i > 0
            else b"import Mathlib\ndef m0 : Nat := 0\n"
        )
        for i in range(n_mods)
    }
    repo.set_static_snapshot("f" * 40, mods)
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    std_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-batch",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        r = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-batch-140", imports=["Mathlib", f"Conjectures.Batch.M{n_mods - 1}"]))},
            headers=web_hdr,
        )
        assert r.status_code == 202, r.text
        assert len(r.json()["external_imports"]) == n_mods

        cache_get_sizes: list[int] = []
        orig_post = client.post

        async def _spy_post(url: str, *args: Any, **kwargs: Any) -> httpx2.Response:
            if "/cache-get" in str(url) and isinstance(kwargs.get("json"), dict):
                cache_get_sizes.append(len(kwargs["json"].get("items", [])))
            return await orig_post(url, *args, **kwargs)

        client.post = _spy_post  # type: ignore[method-assign]

        w = WorkerAgent(
            WorkerConfig(
                master_url="http://testserver",
                worker_jwt=std_tok,
                work_dir=str(tmp_path / "w-work"),
                cache_dir=str(tmp_path / "w-cache"),
                base_dir=str(tmp_path / "w-base"),
                goal_env_dir=str(tmp_path / "w-goal-env"),
                sandbox="subprocess",
                mock_executor=False,
                auto_warm_goal_env=False,
            ),
            http_client=client,
        )

        async def _fake_compile_all(**kwargs: Any) -> DagCompileResult:
            out_root: Path = kwargs["out_root"]
            compiled: dict[str, CompiledModule] = {}
            for mod in kwargs["dag"]:
                rel = Path(*mod.split(".")).with_suffix(".olean")
                olean = out_root / rel
                olean.parent.mkdir(parents=True, exist_ok=True)
                olean.write_bytes(b"OK")
                compiled[mod] = CompiledModule(module=mod, olean_path=olean, wall_s=0.01, peak_mem_mb=32.0, olean_bytes=2)
            return DagCompileResult(ok=True, compiled=compiled, total_ms=10, peak_mem_mb=32.0)

        async def _accept_stmt(**kwargs: Any) -> LeckOutcome:
            return LeckOutcome(Verdict.ACCEPTED, replay_ms=5, peak_mem_mb=32.0)

        w.compiler.compile_dag = _fake_compile_all  # type: ignore[method-assign]
        w.leck.check_statement = _accept_stmt  # type: ignore[method-assign]
        assert await w.run_one_job(wait_s=0)

        assert cache_get_sizes == [128, 12]
        detail = (await client.get("/ci/v4/jobs/st-batch-140", headers=web_hdr)).json()
        assert detail["status"] == "accepted"
        assert detail["metrics"]["dep_rebuilt_count"] == n_mods


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


@pytest.mark.asyncio
async def test_commit_sha_pinning_survives_shallow_fetch_and_prunes(tmp_path: Path) -> None:
    remote_repo = tmp_path / "remote"
    remote_repo.mkdir()
    _git(remote_repo, "init", "-b", "main")
    _git(remote_repo, "config", "user.email", "ci@test.local")
    _git(remote_repo, "config", "user.name", "CI Test")

    sieve_rel = Path("lean/Conjectures/TwinPrimes/Sieve.lean")
    (remote_repo / sieve_rel).parent.mkdir(parents=True, exist_ok=True)
    v1_bytes = b"import Mathlib\ndef sieveV : Nat := 1\n"
    (remote_repo / sieve_rel).write_bytes(v1_bytes)
    _git(remote_repo, "add", ".")
    _git(remote_repo, "commit", "-m", "v1")
    sha_v1 = _git(remote_repo, "rev-parse", "HEAD")

    mirror_dir = tmp_path / "proof-repo.git"
    git_cfg = GitHubSyncConfig(
        enabled=True,
        remote_url=str(remote_repo),
        target_branch="main",
        local_git_dir=str(mirror_dir),
    )
    cfg = _make_master_cfg(tmp_path, git_cfg=git_cfg)
    repo = ProofRepoManager(git_cfg)
    synced_sha, changed, _ = repo.sync_and_scan()
    assert synced_sha == sha_v1 and changed

    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    std_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-1",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # Enqueue statement job at sha_v1 -> pins refs/goldbach-ci/pins/<sha_v1>
        r_enq = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-pin-1", imports=["Mathlib", "Conjectures.TwinPrimes.Sieve"]))},
            headers=web_hdr,
        )
        assert r_enq.status_code == 202, r_enq.text
        pin_refs = _git(mirror_dir, "--git-dir", str(mirror_dir), "for-each-ref", "--format=%(refname)", PIN_REF_PREFIX)
        assert f"{PIN_REF_PREFIX}{sha_v1}" in pin_refs.splitlines()

        # Advance remote `main` to v2, re-sync mirror with `--depth=1`, and aggressively GC!
        v2_bytes = b"import Mathlib\ndef sieveV : Nat := 2\n"
        (remote_repo / sieve_rel).write_bytes(v2_bytes)
        _git(remote_repo, "add", ".")
        _git(remote_repo, "commit", "-m", "v2")
        sha_v2 = _git(remote_repo, "rev-parse", "HEAD")
        assert sha_v2 != sha_v1

        synced_v2, changed_v2, _ = repo.sync_and_scan()
        assert synced_v2 == sha_v2 and changed_v2
        _git(mirror_dir, "--git-dir", str(mirror_dir), "gc", "--prune=now")

        # Pinned v1 bytes are STILL readable from bare git even though main moved to v2
        src_v1 = repo.read_module_source("Conjectures.TwinPrimes.Sieve", commit_sha=sha_v1)
        assert src_v1 is not None
        assert src_v1[1] == v1_bytes
        assert src_v1[2] == sha256_bytes(v1_bytes)

        # Mock worker runs st-pin-1 and verifies it received exact v1 bytes via __repo_source__/{sha_v1}/...
        w_cfg = WorkerConfig(
            master_url="http://testserver",
            worker_jwt=std_tok,
            work_dir=str(tmp_path / "w-work"),
            cache_dir=str(tmp_path / "w-cache"),
            base_dir=str(tmp_path / "w-base"),
            goal_env_dir=str(tmp_path / "w-goal-env"),
            sandbox="subprocess",
            mock_executor=True,
        )
        worker = WorkerAgent(w_cfg, http_client=client)
        assert await worker.run_one_job(wait_s=0)

        detail = (await client.get("/ci/v4/jobs/st-pin-1", headers=web_hdr)).json()
        assert detail["status"] == "accepted"
        assert detail["metrics"]["dep_rebuilt_count"] == 1

        # Now that job is terminal, prune_unused_pins removes the obsolete pin ref
        pruned = app.state.runtime.prune_unused_pins()
        assert pruned == 1
        pin_refs_after = _git(
            mirror_dir, "--git-dir", str(mirror_dir), "for-each-ref", "--format=%(refname)", PIN_REF_PREFIX
        )
        assert pin_refs_after == ""


@pytest.mark.asyncio
async def test_missing_pinned_revision_returns_source_revision_unavailable(tmp_path: Path) -> None:
    cfg = _make_master_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)
    sha_v1 = "a" * 40
    sha_v2 = "b" * 40
    repo.set_static_snapshot(sha_v1, {"Conjectures.TwinPrimes.Sieve": b"import Mathlib\ndef v : Nat := 1\n"})
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    std_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-1",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        r = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-lost-pin", imports=["Mathlib", "Conjectures.TwinPrimes.Sieve"]))},
            headers=web_hdr,
        )
        assert r.status_code == 202

        # Simulate pinned commit gone while main moved to v2
        repo.drop_static_revision(sha_v1)
        repo.set_static_snapshot(sha_v2, {"Conjectures.TwinPrimes.Sieve": b"import Mathlib\ndef v : Nat := 2\n"})

        w_cfg = WorkerConfig(
            master_url="http://testserver",
            worker_jwt=std_tok,
            work_dir=str(tmp_path / "w-work"),
            cache_dir=str(tmp_path / "w-cache"),
            base_dir=str(tmp_path / "w-base"),
            goal_env_dir=str(tmp_path / "w-goal-env"),
            sandbox="subprocess",
            mock_executor=True,
        )
        worker = WorkerAgent(w_cfg, http_client=client)
        assert await worker.run_one_job(wait_s=0)

        detail = (await client.get("/ci/v4/jobs/st-lost-pin", headers=web_hdr)).json()
        assert detail["status"] == "error"
        assert detail["verdict"] == "error"
        assert detail["error_code"] == "source_revision_unavailable"


@pytest.mark.asyncio
async def test_statement_dep_backfill_even_on_rejection_and_reuse_on_second_worker(tmp_path: Path) -> None:
    cfg = _make_master_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)
    sha_v1 = "c" * 40
    repo.set_static_snapshot(
        sha_v1,
        {
            "Conjectures.TwinPrimes.AuxLemma": b"import Mathlib\ndef aux : Nat := 1\n",
            "Conjectures.TwinPrimes.Sieve": b"import Mathlib\nimport Conjectures.TwinPrimes.AuxLemma\n",
        },
    )
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    tok1 = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-1",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt
    tok2 = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-2",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    observed_stages: list[tuple[str, str]] = []
    compile_calls: list[set[str]] = []

    async def _fake_compile_dag(**kwargs: Any) -> DagCompileResult:
        dag: dict[str, list[str]] = kwargs["dag"]
        out_root: Path = kwargs["out_root"]
        skipped: set[str] = set(kwargs.get("skip_modules") or ())
        to_build = sorted(m for m in dag if m not in skipped)
        compile_calls.append(set(to_build))
        if kwargs.get("profile_fn"):
            kwargs["profile_fn"](2, 4)
        compiled: dict[str, CompiledModule] = {}
        for idx, mod in enumerate(to_build, start=1):
            rel = Path(*mod.split(".")).with_suffix(".olean")
            olean = out_root / rel
            olean.parent.mkdir(parents=True, exist_ok=True)
            data = f"FAKE-OLEAN:{mod}".encode()
            olean.write_bytes(data)
            compiled[mod] = CompiledModule(
                module=mod, olean_path=olean, wall_s=0.1, peak_mem_mb=128.0, olean_bytes=len(data)
            )
            if kwargs.get("progress_fn"):
                kwargs["progress_fn"](idx, len(to_build), mod)
        return DagCompileResult(ok=True, compiled=compiled, total_ms=50, peak_mem_mb=128.0)

    async def _fake_check_stmt_reject(**kwargs: Any) -> LeckOutcome:
        # Verify community .oleans are already materialized in out_root
        out_root = kwargs["out_root"]
        assert (out_root / "Conjectures" / "TwinPrimes" / "AuxLemma.olean").is_file()
        assert (out_root / "Conjectures" / "TwinPrimes" / "Sieve.olean").is_file()
        return LeckOutcome(Verdict.REJECTED, "statement_type_error", "unknown identifier 'badSym'", replay_ms=25, peak_mem_mb=200.0)

    async def _fake_check_stmt_accept(**kwargs: Any) -> LeckOutcome:
        out_root = kwargs["out_root"]
        assert (out_root / "Conjectures" / "TwinPrimes" / "AuxLemma.olean").is_file()
        assert (out_root / "Conjectures" / "TwinPrimes" / "Sieve.olean").is_file()
        return LeckOutcome(Verdict.ACCEPTED, replay_ms=20, peak_mem_mb=180.0)

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # Round 1: cold worker compiles 2 official deps, then statement is REJECTED.
        # Rebuilt official deps MUST still backfill Master remote cache!
        r1 = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-round-1", imports=["Mathlib", "Conjectures.TwinPrimes.Sieve"]))},
            headers=web_hdr,
        )
        assert r1.status_code == 202

        w1 = WorkerAgent(
            WorkerConfig(
                master_url="http://testserver",
                worker_jwt=tok1,
                work_dir=str(tmp_path / "w1-work"),
                cache_dir=str(tmp_path / "w1-cache"),
                base_dir=str(tmp_path / "w1-base"),
                goal_env_dir=str(tmp_path / "w1-goal-env"),
                sandbox="subprocess",
                mock_executor=False,
                auto_warm_goal_env=False,
            ),
            http_client=client,
        )
        orig_set_stage = w1._set_stage

        def _spy_stage(stage: str, progress: str = "") -> None:
            observed_stages.append((stage, progress))
            orig_set_stage(stage, progress)

        w1._set_stage = _spy_stage  # type: ignore[method-assign]
        w1.compiler.compile_dag = _fake_compile_dag  # type: ignore[method-assign]
        w1.leck.check_statement = _fake_check_stmt_reject  # type: ignore[method-assign]
        assert await w1.run_one_job(wait_s=0)

        d1 = (await client.get("/ci/v4/jobs/st-round-1", headers=web_hdr)).json()
        assert d1["status"] == "rejected"
        assert d1["error_code"] == "statement_type_error"
        assert d1["metrics"]["dep_rebuilt_count"] == 2
        assert d1["metrics"]["cache_misses"] == 2
        assert any("检查题面依赖 · 2 个依赖，命中 0 个，待补编 2 个" in p for s, p in observed_stages if s == "fetching_cache")
        assert any("补编题面依赖 2/2 · 刚完成 Sieve · 当前 2 jobs × 4 threads" in p for s, p in observed_stages if s == "compiling_deps")
        assert any("Leck 正在核验题面 · 完整导入" in p for s, p in observed_stages if s == "checking_statement")

        # Round 2: completely separate fresh worker (empty local cache) hits Master remote cache -> 0 rebuilds!
        r2 = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-round-2", imports=["Mathlib", "Conjectures.TwinPrimes.Sieve"]))},
            headers=web_hdr,
        )
        assert r2.status_code == 202

        w2 = WorkerAgent(
            WorkerConfig(
                master_url="http://testserver",
                worker_jwt=tok2,
                work_dir=str(tmp_path / "w2-work"),
                cache_dir=str(tmp_path / "w2-cache"),
                base_dir=str(tmp_path / "w2-base"),
                goal_env_dir=str(tmp_path / "w2-goal-env"),
                sandbox="subprocess",
                mock_executor=False,
                auto_warm_goal_env=False,
            ),
            http_client=client,
        )
        w2.compiler.compile_dag = _fake_compile_dag  # type: ignore[method-assign]
        w2.leck.check_statement = _fake_check_stmt_accept  # type: ignore[method-assign]
        assert await w2.run_one_job(wait_s=0)

        d2 = (await client.get("/ci/v4/jobs/st-round-2", headers=web_hdr)).json()
        assert d2["status"] == "accepted"
        assert d2["metrics"]["cache_hits"] == 2
        assert d2["metrics"]["dep_rebuilt_count"] == 0
        # compile_dag was ONLY called in Round 1, NEVER in Round 2
        assert len(compile_calls) == 1


@pytest.mark.asyncio
async def test_leck_runner_check_statement_classification_and_flags(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    mathlib_dir = base_dir / "lean" / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean"
    mathlib_dir.mkdir(parents=True)
    (mathlib_dir / "Mathlib.olean").write_bytes(b"fake-mathlib")
    (base_dir / "lean" / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
    goal_env_dir = tmp_path / "goal-env"
    goal_env_dir.mkdir()
    leck_store_dir = tmp_path / "leck-store"
    work_dir = tmp_path / "work"
    work_dir.mkdir()

    captured: list[dict[str, Any]] = []
    next_result: list[ExecResult] = []

    class _FakeSandbox:
        async def run(self, cmd: list[str], **kwargs: Any) -> ExecResult:
            captured.append({"cmd": list(cmd), **kwargs})
            return next_result.pop(0)

    runner = LeckRunner(
        sandbox=_FakeSandbox(),  # type: ignore[arg-type]
        lean_bin="lean",
        leck_bin="leck",
        leck_worker_bin="leck-worker",
    )
    limits = ResourceLimits(
        cpus=4.0, memory_mb=8192, compile_timeout_s=300, replay_timeout_s=300, statement_timeout_s=120
    )
    logs: list[str] = []
    stages: list[str] = []

    # 1. Pure Mathlib ACCEPTED + snapshot fallback stage update + goal_env_dir strictly read-only
    next_result.append(
        ExecResult(
            returncode=0,
            stdout=json.dumps(
                {
                    "schema_version": 1,
                    "outcome": "verified",
                    "code": "issued",
                    "goal_id": "1" * 64,
                    "object": "2" * 64,
                    "goal_cache_hit": False,
                    "env_snapshot_hit": False,
                    "env_snapshot_fallback_reason": "missing",
                }
            ),
            stderr="",
            wall_s=2.5,
            peak_mem_mb=512.0,
        )
    )
    out_ok = await runner.check_statement(
        statement_text="∀ n : Nat, n = n",
        statement_imports=["Mathlib"],
        work_dir=work_dir,
        base_dir=base_dir,
        limits=limits,
        log_fn=logs.append,
        leck_store_dir=leck_store_dir,
        goal_env_dir=goal_env_dir,
        stage_fn=stages.append,
    )
    assert out_ok.verdict == Verdict.ACCEPTED
    assert stages == ["Leck 正在核验题面 · 完整导入"]
    call0 = captured[-1]
    assert "--search-path" not in call0["cmd"]
    assert "--baseline-module" in call0["cmd"]
    assert call0["cmd"][call0["cmd"].index("--baseline-identity") + 1] == compute_baseline_identity(
        base_dir, [mathlib_dir], ["Mathlib"]
    )
    assert goal_env_dir in call0["readonly_paths"]
    assert goal_env_dir not in call0["readwrite_paths"]

    # 2. Community deps pass --search-path out_root
    out_root = tmp_path / "out"
    (out_root / "Conjectures" / "TwinPrimes").mkdir(parents=True)
    (out_root / "Conjectures" / "TwinPrimes" / "Sieve.olean").write_bytes(b"fake")
    next_result.append(
        ExecResult(
            returncode=1,
            stdout=json.dumps({"outcome": "rejected", "code": "goal_error", "reason": "unknown identifier 'foo'"}),
            stderr="",
            wall_s=1.2,
            peak_mem_mb=128.0,
        )
    )
    out_rej = await runner.check_statement(
        statement_text="foo",
        statement_imports=["Mathlib", "Conjectures.TwinPrimes.Sieve"],
        work_dir=work_dir,
        base_dir=base_dir,
        limits=limits,
        log_fn=logs.append,
        out_root=out_root,
        leck_store_dir=leck_store_dir,
        goal_env_dir=goal_env_dir,
    )
    assert out_rej.verdict == Verdict.REJECTED
    assert out_rej.error_code == "statement_type_error"
    assert "--search-path" in captured[-1]["cmd"]

    # 3. Resource exhaustion -> ERROR / statement_resource_exhausted
    next_result.append(
        ExecResult(
            returncode=2,
            stdout=json.dumps({"outcome": "incomplete", "code": "resource_exhausted", "reason": "deterministic timeout"}),
            stderr="",
            wall_s=3.0,
            peak_mem_mb=256.0,
        )
    )
    out_res = await runner.check_statement(
        statement_text="True",
        statement_imports=["Mathlib"],
        work_dir=work_dir,
        base_dir=base_dir,
        limits=limits,
        log_fn=logs.append,
        leck_store_dir=leck_store_dir,
    )
    assert out_res.verdict == Verdict.ERROR
    assert out_res.error_code == "statement_resource_exhausted"

    # 4. Timeout -> ERROR / statement_timeout
    next_result.append(ExecResult(returncode=-9, stdout="", stderr="", wall_s=120.0, peak_mem_mb=512.0, timed_out=True))
    out_to = await runner.check_statement(
        statement_text="True",
        statement_imports=["Mathlib"],
        work_dir=work_dir,
        base_dir=base_dir,
        limits=limits,
        log_fn=logs.append,
        leck_store_dir=leck_store_dir,
    )
    assert out_to.verdict == Verdict.ERROR
    assert out_to.error_code == "statement_timeout"

    # 5. OOM -> ERROR / statement_oom
    next_result.append(ExecResult(returncode=137, stdout="", stderr="", wall_s=5.0, peak_mem_mb=8192.0, oom_killed=True))
    out_oom = await runner.check_statement(
        statement_text="True",
        statement_imports=["Mathlib"],
        work_dir=work_dir,
        base_dir=base_dir,
        limits=limits,
        log_fn=logs.append,
        leck_store_dir=leck_store_dir,
    )
    assert out_oom.verdict == Verdict.ERROR
    assert out_oom.error_code == "statement_oom"

    # 6. Cancelled -> ERROR / cancelled
    next_result.append(ExecResult(returncode=-15, stdout="", stderr="", wall_s=0.5, peak_mem_mb=64.0, cancelled=True))
    out_can = await runner.check_statement(
        statement_text="True",
        statement_imports=["Mathlib"],
        work_dir=work_dir,
        base_dir=base_dir,
        limits=limits,
        log_fn=logs.append,
        leck_store_dir=leck_store_dir,
    )
    assert out_can.verdict == Verdict.ERROR
    assert out_can.error_code == "cancelled"

    # 7. Unstructured crash -> ERROR / leck_failed (never falsely REJECTED)
    next_result.append(ExecResult(returncode=2, stdout="", stderr="segfault", wall_s=0.2, peak_mem_mb=32.0))
    out_crash = await runner.check_statement(
        statement_text="True",
        statement_imports=["Mathlib"],
        work_dir=work_dir,
        base_dir=base_dir,
        limits=limits,
        log_fn=logs.append,
        leck_store_dir=leck_store_dir,
    )
    assert out_crash.verdict == Verdict.ERROR
    assert out_crash.error_code == "leck_failed"


@pytest.mark.asyncio
async def test_dashboard_live_worker_stage_progress_and_leck_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Verify real leck version parser (no hardcoded 0.3.6)
    class _FakeProc:
        returncode = 0
        stdout = "leck 0.4.0\n"
        stderr = ""

    monkeypatch.setattr("goldbach_ci.worker.agent.shutil.which", lambda _: "/usr/local/bin/leck")
    monkeypatch.setattr("goldbach_ci.worker.agent.subprocess.run", lambda *a, **kw: _FakeProc())
    assert _detect_leck_version("leck") == "0.4.0"

    # Verify live stage progress shows up on BOTH /api/public/v1/workers and /api/public/v1/jobs/{id}
    cfg = _make_master_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("d" * 40, {"Conjectures.TwinPrimes.Sieve": b"import Mathlib\ndef s : Nat := 0\n"})
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    std_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-live",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    gate = asyncio.Event()
    entered_compile = asyncio.Event()

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        r = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(_stmt_meta("st-live-ui", imports=["Mathlib", "Conjectures.TwinPrimes.Sieve"]))},
            headers=web_hdr,
        )
        assert r.status_code == 202

        worker = WorkerAgent(
            WorkerConfig(
                master_url="http://testserver",
                worker_jwt=std_tok,
                work_dir=str(tmp_path / "w-work"),
                cache_dir=str(tmp_path / "w-cache"),
                base_dir=str(tmp_path / "w-base"),
                goal_env_dir=str(tmp_path / "w-goal-env"),
                sandbox="subprocess",
                mock_executor=False,
                auto_warm_goal_env=False,
            ),
            http_client=client,
        )

        async def _paused_compile(**kwargs: Any) -> DagCompileResult:
            if kwargs.get("profile_fn"):
                kwargs["profile_fn"](1, 4)
            entered_compile.set()
            await gate.wait()
            out_root: Path = kwargs["out_root"]
            olean = out_root / "Conjectures" / "TwinPrimes" / "Sieve.olean"
            olean.parent.mkdir(parents=True, exist_ok=True)
            olean.write_bytes(b"FAKE")
            if kwargs.get("progress_fn"):
                kwargs["progress_fn"](1, 1, "Conjectures.TwinPrimes.Sieve")
            return DagCompileResult(
                ok=True,
                compiled={
                    "Conjectures.TwinPrimes.Sieve": CompiledModule(
                        module="Conjectures.TwinPrimes.Sieve",
                        olean_path=olean,
                        wall_s=0.1,
                        peak_mem_mb=64.0,
                        olean_bytes=4,
                    )
                },
                total_ms=30,
                peak_mem_mb=64.0,
            )

        async def _accept_stmt(**kwargs: Any) -> LeckOutcome:
            return LeckOutcome(Verdict.ACCEPTED, replay_ms=10, peak_mem_mb=64.0)

        worker.compiler.compile_dag = _paused_compile  # type: ignore[method-assign]
        worker.leck.check_statement = _accept_stmt  # type: ignore[method-assign]

        run_task = asyncio.create_task(worker.run_one_job(wait_s=0))
        await asyncio.wait_for(entered_compile.wait(), timeout=5.0)
        await worker.send_heartbeat_once()

        workers_view = (await client.get("/api/public/v1/workers")).json()
        assert len(workers_view) == 1
        assert workers_view[0]["leck_version"] == "0.4.0"
        assert workers_view[0]["active_job_id"] == "st-live-ui"
        assert workers_view[0]["active_stage"] == "compiling_deps"
        assert "补编题面依赖 0/1 · 当前 1 jobs × 4 threads" in workers_view[0]["active_progress"]

        job_view = (await client.get("/api/public/v1/jobs/st-live-ui")).json()
        assert job_view["phase"] == "compiling_deps"
        assert "补编题面依赖 0/1" in job_view["phase_detail"]

        gate.set()
        assert await run_task

        final_view = (await client.get("/api/public/v1/jobs/st-live-ui")).json()
        assert final_view["status"] == "accepted"
        assert final_view["metrics"]["dep_rebuilt_count"] == 1


@pytest.mark.asyncio
async def test_verify_proof_merges_statement_imports_and_uses_goal_id(tmp_path: Path) -> None:
    """Issue #80: verify_proof with verified statement_imports merges them into external_dag and passes --goal-id."""
    import io
    import tarfile

    from goldbach_ci.worker.sandbox import ExecResult

    cfg = _make_master_cfg(tmp_path)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot(
        "e" * 40,
        {
            "Conjectures.Goldbach.SpecBase": b"import Mathlib\ndef specHelper : Prop := True\n",
            "Conjectures.Goldbach.SpecCtx": (
                b"import Mathlib\nimport Conjectures.Goldbach.SpecBase\ndef specProp : Prop := specHelper\n"
            ),
        },
    )
    app = create_app(cfg, repo=repo, start_loops=False)
    web_hdr = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    grh_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="grh-issue80",
        tier="grh",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        src = b"import Mathlib\nimport Conjectures.Goldbach.SpecCtx\ntheorem Conjectures.Goldbach.Ans : specProp := trivial\n"
        ti = tarfile.TarInfo("lean/Conjectures/Goldbach/Ans.lean")
        ti.size = len(src)
        tf.addfile(ti, io.BytesIO(src))
    archive_bytes = buf.getvalue()

    stmt_text = "specProp"
    meta = {
        "job_id": "job-issue80-verify",
        "task_id": "L-goldbach-issue80",
        "kind": "verify_proof",
        "tier": "grh",
        "module": "Conjectures.Goldbach.Ans",
        "entry_file": "lean/Conjectures/Goldbach/Ans.lean",
        "frozen_statement": stmt_text,
        "statement_sha256": sha256_text(stmt_text),
        "statement_imports": ["Conjectures.Goldbach.SpecCtx"],
        "submitter": "goldbach-assembly",
        "submitted_at": "2026-12-10T08:00:00Z",
    }

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        r = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(meta)},
            files={"bundle": ("bundle.tar.gz", archive_bytes, "application/gzip")},
            headers=web_hdr,
        )
        assert r.status_code == 202, r.text

        lease_r = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            json={"base_snapshot_id": "snap-1"},
            headers={"Authorization": f"Bearer {grh_tok}"},
        )
        assert lease_r.status_code == 200
        lease = lease_r.json()
        assert lease["statement_imports"] == ["Conjectures.Goldbach.SpecCtx"]
        assert "Conjectures.Goldbach.SpecCtx" in lease["external_dag"]
        assert "Conjectures.Goldbach.SpecBase" in lease["external_dag"]
        # Official @goldbach-assembly gets extended 6h (21600s) replay budget
        assert lease["resource_limits"]["replay_timeout_s"] == 21600
        assert lease["resource_limits"]["job_timeout_s"] > cfg.tiers["grh"].job_timeout_s

    # Now verify LeckRunner.verify_submission freezes goal via `leck goal` and invokes `leck match --goal-id`
    seen_cmds: list[list[str]] = []

    class _FakeSandbox:
        async def run(self, cmd: list[str], **_kwargs: Any) -> ExecResult:
            seen_cmds.append(list(cmd))
            if len(cmd) >= 2 and cmd[1] == "goal":
                payload = {
                    "outcome": "verified",
                    "code": "ok",
                    "goal_id": "f" * 64,
                    "object": "a" * 64,
                }
            else:
                payload = {
                    "outcome": "verified",
                    "module_outcome": "verified",
                    "code": "ok",
                    "matches_goal": True,
                    "axioms": ["propext", "Classical.choice", "Quot.sound"],
                }
            return ExecResult(returncode=0, stdout=json.dumps(payload), stderr="", wall_s=0.1, peak_mem_mb=64.0)

    runner = LeckRunner(
        sandbox=_FakeSandbox(),  # type: ignore[arg-type]
        lean_bin="lean",
        leck_bin="leck",
        leck_worker_bin="leck-worker",
    )
    out_root = tmp_path / "out"
    entry = tmp_path / "Ans.lean"
    entry.write_text("import Conjectures.Goldbach.SpecCtx\n", encoding="utf-8")
    for rel in ("Conjectures/Goldbach/SpecCtx.olean", "Conjectures/Goldbach/Ans.olean"):
        p = out_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"FAKE-OLEAN")

    work_dir = tmp_path / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    out = await runner.verify_submission(
        kind="verify_proof",
        module="Conjectures.Goldbach.Ans",
        entry_file=entry,
        statement_text=stmt_text,
        statement_imports=["Conjectures.Goldbach.SpecCtx"],
        work_dir=work_dir,
        out_root=out_root,
        base_dir=tmp_path / "base",
        leck_store_dir=tmp_path / "store",
        files_sha256={"lean/Conjectures/Goldbach/Ans.lean": "1" * 64},
        limits=ResourceLimits(cpus=4.0, memory_mb=8192, compile_timeout_s=300, replay_timeout_s=300),
        log_fn=lambda _m: None,
        compiled_modules=["Conjectures.Goldbach.SpecCtx", "Conjectures.Goldbach.Ans"],
    )
    assert out.verdict == Verdict.ACCEPTED
    assert len(seen_cmds) == 2
    assert seen_cmds[0][1] == "goal"
    assert "--search-path" in seen_cmds[0]
    assert seen_cmds[1][1] == "match"
    assert "--goal-id" in seen_cmds[1]
    assert "f" * 64 in seen_cmds[1]
    assert "--expect" not in seen_cmds[1]

