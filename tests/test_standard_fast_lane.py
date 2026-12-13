"""Tests for Master-side `standard_fast_lane` routing onto dedicated `standard` workers."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.shared.config import MasterConfig, StandardFastLaneConfig, StorageConfig
from goldbach_ci.shared.hashing import sha256_text
from goldbach_ci.shared.protocol import ResourceLimits, TrustLevel


def _make_tar_gz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in sorted(files.items()):
            raw = content.encode("utf-8")
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def _make_cfg(tmp_path: Path, *, route_all_to_grh: bool = True, **fl_kwargs) -> MasterConfig:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        web_callback_base_url="http://web-mock/api/v1/ci-v4",
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        route_all_to_grh=route_all_to_grh,
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
        standard_fast_lane=StandardFastLaneConfig(**fl_kwargs),
        tiers={
            "standard": ResourceLimits(
                cpus=4.0,
                memory_mb=16384,
                compile_timeout_s=3600,
                replay_timeout_s=1800,
                job_timeout_s=5400,
            ),
            "grh": ResourceLimits(
                cpus=16.0,
                memory_mb=65536,
                compile_timeout_s=10800,
                replay_timeout_s=10800,
                job_timeout_s=28800,
            ),
            "statement": ResourceLimits(
                cpus=4.0,
                memory_mb=16384,
                compile_timeout_s=300,
                replay_timeout_s=300,
                job_timeout_s=900,
            ),
        },
    )
    cfg.ensure_runtime_secrets()
    return cfg


def _register_worker(client: httpx2.AsyncClient, cfg: MasterConfig, worker_id: str, tier: str):
    tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id=worker_id,
        trust=TrustLevel.TRUSTED,
        tier=tier,
        days=7,
        master_url=cfg.public_url,
    ).jwt
    return client.post(
        "/api/worker/v1/heartbeat",
        headers={"Authorization": f"Bearer {tok}"},
        json={
            "hostname": "test-host",
            "lean_version": "4.36.0",
            "leck_version": "0.4.0",
            "worker_version": "4.2.17",
            "cpu_cores": 48,
            "mem_total_mb": 262144,
        },
    ), tok


def _submit_proof(
    client: httpx2.AsyncClient,
    web_h: dict[str, str],
    job_id: str,
    files: dict[str, str],
    *,
    entry: str,
    mod: str,
    submitter: str = "alice",
    tier: str = "grh",
    compile_profile: str | None = None,
    extra_compile_timeout_s: int = 0,
):
    stmt = "1 + 1 = 2"
    bundle = _make_tar_gz(files)
    meta = {
        "job_id": job_id,
        "task_id": f"L-goldbach-{job_id}",
        "kind": "verify_proof",
        "tier": tier,
        "module": mod,
        "entry_file": entry,
        "frozen_statement": stmt,
        "statement_sha256": sha256_text(stmt),
        "submitter": submitter,
        "submitted_at": datetime.now(UTC).isoformat(),
        "extra_compile_timeout_s": extra_compile_timeout_s,
        **({"compile_profile": compile_profile} if compile_profile is not None else {}),
    }
    return client.post(
        "/ci/v4/jobs",
        headers=web_h,
        data={"meta": json.dumps(meta)},
        files={"bundle": ("bundle.tar.gz", bundle, "application/gzip")},
    )


@pytest.mark.asyncio
async def test_standard_fast_lane_routes_small_proofs_and_filters_heavy_ones(tmp_path: Path) -> None:
    cfg = _make_cfg(
        tmp_path,
        route_all_to_grh=True,
        enabled=True,
        max_files=8,
        max_source_bytes=64 * 1024,  # 64 KiB in test for fast generation
        max_external_deps=4,
    )
    # Build a synthetic community snapshot of 6 modules: Dep0..Dep5 where Dep5 transitively depends on 6 modules
    comm_sources: dict[str, bytes] = {
        "Conjectures.Goldbach.Dep0": b"import Mathlib\ndef d0 := 0\n",
        "Conjectures.Goldbach.Dep1": b"import Conjectures.Goldbach.Dep0\ndef d1 := 1\n",
        "Conjectures.Goldbach.Dep2": b"import Conjectures.Goldbach.Dep1\ndef d2 := 2\n",
        "Conjectures.Goldbach.Dep3": b"import Conjectures.Goldbach.Dep2\ndef d3 := 3\n",
        "Conjectures.Goldbach.Dep4": b"import Conjectures.Goldbach.Dep3\ndef d4 := 4\n",
        "Conjectures.Goldbach.Dep5": b"import Conjectures.Goldbach.Dep4\ndef d5 := 5\n",
    }
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", comm_sources)
    app = create_app(cfg, repo=repo, start_loops=False)
    web_h = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    adm_h = {"Authorization": f"Bearer {cfg.admin_token}"}

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        # 1. No standard worker online yet -> must safely fall back to grh (never strand)
        r = await _submit_proof(
            client,
            web_h,
            "j-no-std-online",
            {"lean/Conjectures/Goldbach/Small0.lean": "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/Small0.lean",
            mod="Conjectures.Goldbach.Small0",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # Register std-1 online
        reg_coro, _ = _register_worker(client, cfg, "std-1", "standard")
        assert (await reg_coro).status_code == 200

        # 2. Eligible small proof (1 file, tiny source, 2 ext deps <= 4) -> routed to standard!
        r = await _submit_proof(
            client,
            web_h,
            "j-small-hit",
            {
                "lean/Conjectures/Goldbach/Small1.lean": (
                    "import Mathlib\nimport Conjectures.Goldbach.Dep1\ntheorem t : 1 + 1 = 2 := rfl\n"
                )
            },
            entry="lean/Conjectures/Goldbach/Small1.lean",
            mod="Conjectures.Goldbach.Small1",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "standard"

        # 3. Exceeds max_files (9 > 8) -> stays on grh
        nine_files = {
            f"lean/Conjectures/Goldbach/Nine/Sub{i}.lean": "import Mathlib\ndef x := 1\n"
            for i in range(8)
        }
        nine_files["lean/Conjectures/Goldbach/Nine.lean"] = (
            "import Mathlib\n"
            + "".join(f"import Conjectures.Goldbach.Nine.Sub{i}\n" for i in range(8))
            + "theorem t : 1 + 1 = 2 := rfl\n"
        )
        r = await _submit_proof(
            client,
            web_h,
            "j-too-many-files",
            nine_files,
            entry="lean/Conjectures/Goldbach/Nine.lean",
            mod="Conjectures.Goldbach.Nine",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # 4. Exceeds max_source_bytes (> 64 KiB) -> stays on grh
        big_body = "import Mathlib\n" + ("-- " + "a" * 100 + "\n") * 700 + "theorem t : 1 + 1 = 2 := rfl\n"
        r = await _submit_proof(
            client,
            web_h,
            "j-too-many-bytes",
            {"lean/Conjectures/Goldbach/BigSingle.lean": big_body},
            entry="lean/Conjectures/Goldbach/BigSingle.lean",
            mod="Conjectures.Goldbach.BigSingle",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # 5. Exceeds max_external_deps (Dep5 pulls 6 transitive community modules > 4) -> stays on grh
        r = await _submit_proof(
            client,
            web_h,
            "j-too-many-ext",
            {
                "lean/Conjectures/Goldbach/GlueHeavy.lean": (
                    "import Mathlib\nimport Conjectures.Goldbach.Dep5\ntheorem t : 1 + 1 = 2 := rfl\n"
                )
            },
            entry="lean/Conjectures/Goldbach/GlueHeavy.lean",
            mod="Conjectures.Goldbach.GlueHeavy",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # 6. GRH import (`import Main`) -> stays on grh
        r = await _submit_proof(
            client,
            web_h,
            "j-uses-grh",
            {"lean/Conjectures/Goldbach/GrhSmall.lean": "import Main\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/GrhSmall.lean",
            mod="Conjectures.Goldbach.GrhSmall",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # 7. Excluded submitter (`goldbach-assembly`) -> stays on grh
        r = await _submit_proof(
            client,
            web_h,
            "j-assembly",
            {"lean/Conjectures/Goldbach/AsmSmall.lean": "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/AsmSmall.lean",
            mod="Conjectures.Goldbach.AsmSmall",
            submitter="goldbach-assembly",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # 8. Explicit compile_profile (`1j1t`) -> stays on grh
        r = await _submit_proof(
            client,
            web_h,
            "j-profile",
            {"lean/Conjectures/Goldbach/ProfSmall.lean": "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/ProfSmall.lean",
            mod="Conjectures.Goldbach.ProfSmall",
            compile_profile="1j1t",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # 9. Explicit timeout boost -> stays on grh
        r = await _submit_proof(
            client,
            web_h,
            "j-boost",
            {"lean/Conjectures/Goldbach/BoostSmall.lean": "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/BoostSmall.lean",
            mod="Conjectures.Goldbach.BoostSmall",
            extra_compile_timeout_s=3600,
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"

        # 10. check_statement with small community dep -> routes to standard when online
        stmt = "1 + 1 = 2"
        r = await client.post(
            "/ci/v4/jobs",
            headers=web_h,
            data={
                "meta": json.dumps(
                    {
                        "job_id": "j-stmt-comm",
                        "task_id": "L-goldbach-stmt-comm",
                        "kind": "check_statement",
                        "tier": "grh",
                        "module": "Conjectures.Cuts.StmtComm",
                        "frozen_statement": stmt,
                        "statement_sha256": sha256_text(stmt),
                        "statement_imports": ["Conjectures.Goldbach.Dep1"],
                        "submitter": "task-publisher",
                        "submitted_at": datetime.now(UTC).isoformat(),
                    }
                )
            },
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "standard"

        # 10b. check_statement with > max_external_deps (Dep5 -> 6 transitive non-GRH deps > 4)
        # still routes to standard (exempt from verify_proof's max_external_deps cap)
        r = await client.post(
            "/ci/v4/jobs",
            headers=web_h,
            data={
                "meta": json.dumps(
                    {
                        "job_id": "j-stmt-many-comm",
                        "task_id": "L-goldbach-stmt-many-comm",
                        "kind": "check_statement",
                        "tier": "grh",
                        "module": "Conjectures.Cuts.StmtManyComm",
                        "frozen_statement": stmt,
                        "statement_sha256": sha256_text(stmt),
                        "statement_imports": ["Conjectures.Goldbach.Dep5"],
                        "submitter": "task-publisher",
                        "submitted_at": datetime.now(UTC).isoformat(),
                    }
                )
            },
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "standard"
        assert len(r.json()["external_imports"]) == 6

        # 11. Draining std-1 -> fast-lane automatically falls back to grh!
        dr = await client.post("/api/admin/v1/workers/std-1/drain", headers=adm_h, json={"drain": True})
        assert dr.status_code == 200
        r = await _submit_proof(
            client,
            web_h,
            "j-after-drain",
            {"lean/Conjectures/Goldbach/Small2.lean": "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/Small2.lean",
            mod="Conjectures.Goldbach.Small2",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"


@pytest.mark.asyncio
async def test_standard_fast_lane_disabled_preserves_route_all_to_grh(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, route_all_to_grh=True, enabled=False)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    web_h = {"Authorization": f"Bearer {cfg.web_ingest_token}"}

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        reg_coro, _ = _register_worker(client, cfg, "std-1", "standard")
        assert (await reg_coro).status_code == 200

        r = await _submit_proof(
            client,
            web_h,
            "j-disabled-fl",
            {"lean/Conjectures/Goldbach/SmallDis.lean": "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/SmallDis.lean",
            mod="Conjectures.Goldbach.SmallDis",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "grh"



@pytest.mark.asyncio
async def test_standard_fast_lane_allow_grh_routes_small_grh_jobs_to_standard(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, route_all_to_grh=True, enabled=True)
    cfg.standard_fast_lane.allow_grh = True
    cfg.standard_fast_lane.max_external_deps = 300
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    web_h = {"Authorization": f"Bearer {cfg.web_ingest_token}"}

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        reg_coro, _ = _register_worker(client, cfg, "std-1", "standard")
        assert (await reg_coro).status_code == 200

        # Small 1-file GRH proof -> routed to standard fast-lane when allow_grh=True
        r = await _submit_proof(
            client,
            web_h,
            "j-grh-small-fl",
            {"lean/Conjectures/Goldbach/GrhSmallFl.lean": "import Main\ntheorem t : 1 + 1 = 2 := rfl\n"},
            entry="lean/Conjectures/Goldbach/GrhSmallFl.lean",
            mod="Conjectures.Goldbach.GrhSmallFl",
        )
        assert r.status_code == 202, r.text
        assert r.json()["tier"] == "standard"

        # Large 9-file GRH proof (> max_files=8) -> still stays on grh!
        nine_files = {
            f"lean/Conjectures/Goldbach/GrhNine/Sub{i}.lean": "import Main\ndef x := 1\n"
            for i in range(8)
        }
        nine_files["lean/Conjectures/Goldbach/GrhNine.lean"] = (
            "import Main\n"
            + "".join(f"import Conjectures.Goldbach.GrhNine.Sub{i}\n" for i in range(8))
            + "theorem t : 1 + 1 = 2 := rfl\n"
        )
        r2 = await _submit_proof(
            client,
            web_h,
            "j-grh-big-stays",
            nine_files,
            entry="lean/Conjectures/Goldbach/GrhNine.lean",
            mod="Conjectures.Goldbach.GrhNine",
        )
        assert r2.status_code == 202, r2.text
        assert r2.json()["tier"] == "grh"
