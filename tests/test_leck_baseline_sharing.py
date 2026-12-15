"""Tests for unified full Leck baseline sharing across tiers & exact `uses_grh` propagation.

Ensures:
1. Master persists & propagates exact transitive `uses_grh` for routing/policy/telemetry.
2. `LeckRunner.verify_submission` ALWAYS uses the unified full base snapshot
   (`[Mathlib, ResearchSupport.Defs, Main, Statements]`) regardless of `uses_grh` or tier,
   so `grh` and `standard` workers share ONE single Leck Merkle keyspace with zero cache splits.
3. `LeckRunner.check_statement` preserves the `["Mathlib"]` fast-path for pure-Mathlib goals,
   and uses the exact same unified full baseline for non-pure-Mathlib goals (matching `verify_submission`).
"""

from __future__ import annotations

import asyncio
import io
import json
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.shared.config import MasterConfig, StandardFastLaneConfig, StorageConfig, WorkerConfig
from goldbach_ci.shared.hashing import sha256_bytes, sha256_text
from goldbach_ci.shared.protocol import (
    JobKind,
    ResourceLimits,
    TrustLevel,
    Verdict,
    WorkerLeaseResponse,
)
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.compiler import CompiledModule, DagCompileResult
from goldbach_ci.worker.leck_runner import LeckOutcome, LeckRunner, compute_baseline_identity
from goldbach_ci.worker.sandbox import ExecResult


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


def _worker_token(cfg: MasterConfig, worker_id: str, tier: str) -> str:
    return issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id=worker_id,
        trust=TrustLevel.TRUSTED,
        tier=tier,
        days=7,
        master_url=cfg.public_url,
    ).jwt


async def _register_worker(client: httpx2.AsyncClient, cfg: MasterConfig, worker_id: str, tier: str) -> str:
    tok = _worker_token(cfg, worker_id, tier)
    r = await client.post(
        "/api/worker/v1/heartbeat",
        headers={"Authorization": f"Bearer {tok}"},
        json={
            "hostname": "test-host",
            "lean_version": "4.36.0",
            "leck_version": "0.4.2",
            "worker_version": "4.5.20",
            "cpu_cores": 32,
            "mem_total_mb": 131072,
        },
    )
    assert r.status_code == 200
    return tok


async def _submit_proof(
    client: httpx2.AsyncClient,
    web_h: dict[str, str],
    job_id: str,
    files: dict[str, str],
    *,
    entry: str,
    mod: str,
    statement_imports: list[str] | None = None,
    tier: str = "grh",
):
    stmt = "1 + 1 = 2"
    bundle = _make_tar_gz(files)
    meta = {
        "job_id": job_id,
        "task_id": f"L-test-{job_id}",
        "kind": "verify_proof",
        "tier": tier,
        "module": mod,
        "entry_file": entry,
        "frozen_statement": stmt,
        "statement_sha256": sha256_text(stmt),
        "statement_imports": statement_imports or [],
        "submitter": "alice",
        "submitted_at": datetime.now(UTC).isoformat(),
        "bundle_sha256": sha256_bytes(bundle),
    }
    return await client.post(
        "/ci/v4/jobs",
        headers=web_h,
        data={"meta": json.dumps(meta)},
        files={"bundle": ("bundle.tar.gz", bundle, "application/gzip")},
    )


async def _submit_statement(
    client: httpx2.AsyncClient,
    web_h: dict[str, str],
    job_id: str,
    *,
    mod: str,
    statement_imports: list[str],
    tier: str = "grh",
):
    stmt = "1 + 1 = 2"
    meta = {
        "job_id": job_id,
        "task_id": f"L-stmt-{job_id}",
        "kind": "check_statement",
        "tier": tier,
        "module": mod,
        "entry_file": None,
        "frozen_statement": stmt,
        "statement_sha256": sha256_text(stmt),
        "statement_imports": statement_imports,
        "submitter": "alice",
        "submitted_at": datetime.now(UTC).isoformat(),
    }
    return await client.post(
        "/ci/v4/jobs",
        headers=web_h,
        data={"meta": json.dumps(meta)},
    )


@pytest.mark.asyncio
async def test_master_lease_propagates_exact_transitive_uses_grh(tmp_path: Path) -> None:
    """Master persists & sends exact transitive `uses_grh`, independent of routed `tier`."""
    cfg = _make_cfg(
        tmp_path,
        route_all_to_grh=True,
        enabled=True,
        tier="standard",
        allow_grh=True,
        max_files=1,
        max_source_bytes=1024 * 1024,
        max_external_deps=16,
    )
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot(
        "deadbeef" * 5,
        {
            "Conjectures.Vizing.PureDep": b"import Mathlib\ndef pureDep : Nat := 1\n",
            "Conjectures.Cuts.GrhDep": b"import Main\nimport Mathlib\ndef grhDep : Nat := 1\n",
        },
    )
    app = create_app(cfg, repo=repo, start_loops=False)
    web_h = {"Authorization": f"Bearer {cfg.web_ingest_token}"}

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        grh_tok = await _register_worker(client, cfg, "grh-1", "grh")
        std_tok = await _register_worker(client, cfg, "std-1", "standard")

        # 1. Pure non-GRH multi-file proof (> max_files=1 -> routed to `grh` tier)
        r1 = await _submit_proof(
            client,
            web_h,
            "job_non_grh_on_grh",
            {
                "lean/Conjectures/Vizing/MainCase.lean": (
                    "import Mathlib\nimport Conjectures.Vizing.PureDep\n"
                    "import Conjectures.Vizing.MainCase.Helper\ntheorem t : 1 + 1 = 2 := rfl\n"
                ),
                "lean/Conjectures/Vizing/MainCase/Helper.lean": "import Mathlib\ndef h : Nat := 1\n",
            },
            entry="lean/Conjectures/Vizing/MainCase.lean",
            mod="Conjectures.Vizing.MainCase",
            tier="standard",
        )
        assert r1.status_code == 202, r1.text
        assert r1.json()["tier"] == "grh"
        assert r1.json()["uses_grh"] is False

        lease1_r = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={"supports_bundle_profiles": True},
        )
        assert lease1_r.status_code == 200
        lease1 = lease1_r.json()
        assert lease1["job_id"] == "job_non_grh_on_grh"
        assert lease1["tier"] == "grh"
        assert lease1["uses_grh"] is False

        # 2. Single-file proof with NO direct `import Main`, but transitively importing GRH via
        # `Conjectures.Cuts.GrhDep`, routed to `standard` fast-lane (`allow_grh=True`).
        r2 = await _submit_proof(
            client,
            web_h,
            "job_trans_grh_on_std",
            {
                "lean/Conjectures/Cuts/Child.lean": (
                    "import Conjectures.Cuts.GrhDep\ntheorem t : 1 + 1 = 2 := rfl\n"
                ),
            },
            entry="lean/Conjectures/Cuts/Child.lean",
            mod="Conjectures.Cuts.Child",
            tier="standard",
        )
        assert r2.status_code == 202, r2.text
        assert r2.json()["tier"] == "standard"
        assert r2.json()["uses_grh"] is True

        lease2_r = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {std_tok}"},
            json={"supports_bundle_profiles": True},
        )
        assert lease2_r.status_code == 200
        lease2 = lease2_r.json()
        assert lease2["job_id"] == "job_trans_grh_on_std"
        assert lease2["tier"] == "standard"
        assert lease2["uses_grh"] is True

        # 3. Non-GRH check_statement forced onto `grh` tier when standard_fast_lane has no worker
        app.state.store.set_worker_drain("std-1", True)
        r3 = await _submit_statement(
            client,
            web_h,
            "job_stmt_non_grh_on_grh",
            mod="Conjectures.Vizing.StmtCheck",
            statement_imports=["Mathlib", "Conjectures.Vizing.PureDep"],
            tier="grh",
        )
        assert r3.status_code == 202, r3.text
        assert r3.json()["tier"] == "grh"
        assert r3.json()["uses_grh"] is False

        lease3_r = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={"supports_bundle_profiles": True},
        )
        assert lease3_r.status_code == 200
        lease3 = lease3_r.json()
        assert lease3["job_id"] == "job_stmt_non_grh_on_grh"
        assert lease3["tier"] == "grh"
        assert lease3["uses_grh"] is False

        # 4. Legacy queued row with `uses_grh IS NULL` in SQLite: Master derives exact value
        # from `statement_imports` + `external_dag` + `community_graph`.
        app.state.store.create_job(
            job_id="job_legacy_null_pure",
            task_id="L-legacy-pure",
            kind=JobKind.VERIFY_PROOF,
            tier="grh",
            uses_grh=None,
            module="Conjectures.Vizing.Legacy",
            entry_file="lean/Conjectures/Vizing/Legacy.lean",
            frozen_statement="1 + 1 = 2",
            statement_sha256=sha256_text("1 + 1 = 2"),
            statement_imports=["Mathlib"],
            submission_dag={"Conjectures.Vizing.Legacy": []},
            external_dag={"Conjectures.Vizing.PureDep": []},
            external_sources_sha256={"Conjectures.Vizing.PureDep": "a" * 64},
            submitter="alice",
            submitter_github_id=None,
            submitted_at=datetime.now(UTC),
            model="",
            harness="",
            harness_version="",
            callback_url=None,
            bundle_key=None,
            bundle_sha256=None,
            file_count=1,
        )
        lease4_r = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {grh_tok}"},
            json={"supports_bundle_profiles": True},
        )
        assert lease4_r.status_code == 200
        lease4 = lease4_r.json()
        assert lease4["job_id"] == "job_legacy_null_pure"
        assert lease4["uses_grh"] is False


def _make_agent(tmp_path: Path, *, tier: str) -> WorkerAgent:
    wcfg = WorkerConfig(
        worker_id=f"test-{tier}-1",
        master_url="http://testserver",
        tier=tier,
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        goal_env_dir=str(tmp_path / "goal-env"),
    )
    agent = WorkerAgent(wcfg)
    agent._report_phase = lambda *args, **kwargs: asyncio.sleep(0)  # type: ignore[method-assign]
    return agent


def _make_proof_lease(
    *,
    tier: str,
    uses_grh: bool | None,
    bundle_sha: str,
    statement_imports: list[str] | None = None,
) -> WorkerLeaseResponse:
    return WorkerLeaseResponse(
        job_id="job_worker_test",
        attempt=1,
        kind=JobKind.VERIFY_PROOF,
        task_id="L-test",
        tier=tier,
        uses_grh=uses_grh,
        lease_token="tok-1",
        lease_expires_at=datetime.now(UTC) + timedelta(minutes=10),
        module="Conjectures.Vizing.Sample",
        entry_file="lean/Conjectures/Vizing/Sample.lean",
        frozen_statement="1 + 1 = 2",
        statement_sha256=sha256_text("1 + 1 = 2"),
        statement_imports=statement_imports or ["Mathlib"],
        submission_dag={"Conjectures.Vizing.Sample": []},
        external_dag={},
        external_sources_sha256={},
        bundle_get_url="http://testserver/bundle.tar.gz",
        bundle_sha256=bundle_sha,
        target_main_sha="deadbeef" * 5,
        resource_limits=ResourceLimits(
            cpus=4.0,
            memory_mb=16384,
            compile_timeout_s=600,
            replay_timeout_s=600,
            job_timeout_s=1200,
        ),
        remote_cache_enabled=False,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tier", "lease_uses_grh", "source_text", "expected_uses_grh"),
    [
        # Pure non-GRH job on `grh` worker -> MUST use `standard` baseline (uses_grh=False)
        ("grh", False, "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n", False),
        # Transitively-GRH job on `standard` worker -> MUST use `grh` baseline (uses_grh=True)
        ("standard", True, "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n", True),
        # Direct `import Main` overrides lease_uses_grh=False as defense-in-depth
        ("grh", False, "import Main\ntheorem t : 1 + 1 = 2 := rfl\n", True),
        # Legacy Master (lease.uses_grh is None) falls back safely to `tier == "grh"`
        ("grh", None, "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n", True),
        ("standard", None, "import Mathlib\ntheorem t : 1 + 1 = 2 := rfl\n", False),
    ],
)
async def test_worker_proof_job_selects_leck_baseline_without_tier_bias(
    tmp_path: Path,
    tier: str,
    lease_uses_grh: bool | None,
    source_text: str,
    expected_uses_grh: bool,
) -> None:
    agent = _make_agent(tmp_path, tier=tier)
    bundle = _make_tar_gz({"lean/Conjectures/Vizing/Sample.lean": source_text})
    lease = _make_proof_lease(
        tier=tier,
        uses_grh=lease_uses_grh,
        bundle_sha=sha256_bytes(bundle),
    )

    async def fake_download_bytes(url: str, **kwargs) -> bytes:
        return bundle

    async def fake_compile_dag(**kwargs) -> DagCompileResult:
        out_root: Path = kwargs["out_root"]
        olean = out_root / "Conjectures" / "Vizing" / "Sample.olean"
        olean.parent.mkdir(parents=True, exist_ok=True)
        olean.write_bytes(b"fake-olean")
        return DagCompileResult(
            ok=True,
            compiled={
                "Conjectures.Vizing.Sample": CompiledModule(
                    module="Conjectures.Vizing.Sample",
                    olean_path=olean,
                    wall_s=0.01,
                    peak_mem_mb=10.0,
                    olean_bytes=10,
                )
            },
            total_ms=10,
        )

    captured: dict[str, object] = {}

    async def fake_verify_submission(**kwargs) -> LeckOutcome:
        captured["uses_grh"] = kwargs["uses_grh"]
        return LeckOutcome(verdict=Verdict.ACCEPTED, replay_ms=5)

    agent._download_bytes = fake_download_bytes  # type: ignore[method-assign]
    agent.compiler = SimpleNamespace(compile_dag=fake_compile_dag)  # type: ignore[assignment]
    agent.leck = SimpleNamespace(verify_submission=fake_verify_submission)  # type: ignore[assignment]

    job_tmp = tmp_path / "job_tmp"
    job_tmp.mkdir(parents=True, exist_ok=True)
    res, _ = await agent._run_proof_job(lease, job_tmp, lambda _line: None, asyncio.Event())
    assert res.verdict == Verdict.ACCEPTED
    assert captured["uses_grh"] is expected_uses_grh


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tier", "lease_uses_grh", "statement_imports", "expected_uses_grh"),
    [
        ("grh", False, ["Mathlib"], False),
        ("standard", True, ["Mathlib"], True),
        ("grh", False, ["Main"], True),
        ("grh", None, ["Mathlib"], True),
    ],
)
async def test_worker_statement_job_selects_leck_baseline_without_tier_bias(
    tmp_path: Path,
    tier: str,
    lease_uses_grh: bool | None,
    statement_imports: list[str],
    expected_uses_grh: bool,
) -> None:
    agent = _make_agent(tmp_path, tier=tier)
    lease = WorkerLeaseResponse(
        job_id="job_stmt_worker_test",
        attempt=1,
        kind=JobKind.CHECK_STATEMENT,
        task_id="L-stmt",
        tier=tier,
        uses_grh=lease_uses_grh,
        lease_token="tok-stmt",
        lease_expires_at=datetime.now(UTC) + timedelta(minutes=10),
        module="Conjectures.Vizing.Stmt",
        entry_file=None,
        frozen_statement="1 + 1 = 2",
        statement_sha256=sha256_text("1 + 1 = 2"),
        statement_imports=statement_imports,
        submission_dag={},
        external_dag={},
        external_sources_sha256={},
        target_main_sha="deadbeef" * 5,
        resource_limits=ResourceLimits(
            cpus=4.0,
            memory_mb=16384,
            compile_timeout_s=300,
            replay_timeout_s=300,
            job_timeout_s=600,
        ),
        remote_cache_enabled=False,
    )

    captured: dict[str, object] = {}

    async def fake_check_statement(**kwargs) -> LeckOutcome:
        captured["uses_grh"] = kwargs["uses_grh"]
        return LeckOutcome(verdict=Verdict.ACCEPTED, replay_ms=5)

    agent.leck = SimpleNamespace(check_statement=fake_check_statement)  # type: ignore[assignment]

    job_tmp = tmp_path / "job_stmt_tmp"
    job_tmp.mkdir(parents=True, exist_ok=True)
    res, _ = await agent._run_statement_job(lease, job_tmp, lambda _line: None, asyncio.Event())
    assert res.verdict == Verdict.ACCEPTED
    assert captured["uses_grh"] is expected_uses_grh


def _make_full_base_dir(tmp_path: Path) -> tuple[Path, list[Path]]:
    base_dir = tmp_path / "base"
    root_lib = base_dir / "lean" / ".lake" / "build" / "lib" / "lean"
    (root_lib / "ResearchSupport").mkdir(parents=True)
    (root_lib / "ResearchSupport" / "Defs.olean").write_bytes(b"defs")
    (root_lib / "Main.olean").write_bytes(b"main")
    (root_lib / "Statements.olean").write_bytes(b"stmts")
    mathlib_lib = base_dir / "lean" / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean"
    mathlib_lib.mkdir(parents=True)
    (mathlib_lib / "Mathlib.olean").write_bytes(b"mathlib")
    (base_dir / "lean" / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
    return base_dir, [root_lib, mathlib_lib]


@pytest.mark.asyncio
async def test_verify_submission_always_uses_unified_full_baseline(tmp_path: Path) -> None:
    """`verify_submission` produces identical unified full baseline for both `uses_grh=False` and `uses_grh=True`."""
    base_dir, base_dirs = _make_full_base_dir(tmp_path)
    out_root = tmp_path / "out"
    (out_root / "Conjectures" / "Foo").mkdir(parents=True)
    (out_root / "Conjectures" / "Foo" / "Bar.olean").write_bytes(b"fake-olean")
    entry_file = tmp_path / "src" / "Conjectures" / "Foo" / "Bar.lean"
    entry_file.parent.mkdir(parents=True)
    entry_file.write_text("import Mathlib\ntheorem bar : 1 + 1 = 2 := rfl\n", encoding="utf-8")

    limits = ResourceLimits(
        cpus=4.0,
        memory_mb=16384,
        compile_timeout_s=300,
        replay_timeout_s=300,
        job_timeout_s=600,
    )

    manifests: dict[bool, dict] = {}
    for flag in (False, True):
        work_dir = tmp_path / f"work_{flag}"
        work_dir.mkdir(parents=True)
        leck_store = tmp_path / f"leck_{flag}"

        class _FakeSandbox:
            async def run(self, cmd, **_kwargs):
                manifests[flag] = json.loads((work_dir / "prepared.json").read_text(encoding="utf-8"))
                return ExecResult(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "matches_goal": True,
                            "module_outcome": "verified",
                            "theorem": "bar",
                            "axioms": [],
                            "modules": [
                                {"module": "Conjectures.Foo.Bar", "key": "a" * 64, "outcome": "verified"}
                            ],
                        }
                    ),
                    stderr="",
                    wall_s=0.1,
                    peak_mem_mb=64.0,
                )

            def get_live_usage_detail(self):
                return SimpleNamespace(mem_mb=64.0, ram_mb=64.0, swap_mb=0.0)

        runner = LeckRunner(
            sandbox=_FakeSandbox(),  # type: ignore[arg-type]
            lean_bin="/bin/true",
            leck_bin="/bin/true",
            leck_worker_bin="/bin/true",
        )
        out = await runner.verify_submission(
            kind="verify_proof",
            module="Conjectures.Foo.Bar",
            entry_file=entry_file,
            statement_text="1 + 1 = 2",
            statement_imports=["Mathlib"],
            work_dir=work_dir,
            out_root=out_root,
            base_dir=base_dir,
            leck_store_dir=leck_store,
            files_sha256={},
            limits=limits,
            log_fn=lambda _s: None,
            compiled_modules=["Conjectures.Foo.Bar"],
            uses_grh=flag,
        )
        assert out.verdict == Verdict.ACCEPTED

    expected_mods = ["Mathlib", "ResearchSupport.Defs", "Main", "Statements"]
    expected_id = compute_baseline_identity(base_dir, base_dirs, expected_mods)
    assert manifests[False]["baseline"]["modules"] == expected_mods
    assert manifests[True]["baseline"]["modules"] == expected_mods
    assert manifests[False]["baseline"]["identity"] == expected_id
    assert manifests[True]["baseline"]["identity"] == expected_id


@pytest.mark.asyncio
async def test_check_statement_uses_unified_baseline_for_non_pure_mathlib_and_mathlib_fastpath(
    tmp_path: Path,
) -> None:
    """`check_statement` keeps `['Mathlib']` fast-path for pure Mathlib, and unified full baseline otherwise."""
    base_dir, base_dirs = _make_full_base_dir(tmp_path)
    out_root = tmp_path / "out"
    (out_root / "Conjectures" / "Foo").mkdir(parents=True)
    (out_root / "Conjectures" / "Foo" / "Dep.olean").write_bytes(b"dep")
    limits = ResourceLimits(
        cpus=4.0,
        memory_mb=16384,
        compile_timeout_s=300,
        replay_timeout_s=300,
        job_timeout_s=600,
    )

    cmds: list[list[str]] = []

    class _FakeSandbox:
        async def run(self, cmd, **_kwargs):
            cmds.append(list(cmd))
            return ExecResult(
                returncode=0,
                stdout=json.dumps(
                    {
                        "outcome": "verified",
                        "code": "issued",
                        "goal_id": "1" * 64,
                        "object": "2" * 64,
                    }
                ),
                stderr="",
                wall_s=0.1,
                peak_mem_mb=64.0,
            )

    runner = LeckRunner(
        sandbox=_FakeSandbox(),  # type: ignore[arg-type]
        lean_bin="/bin/true",
        leck_bin="/bin/true",
        leck_worker_bin="/bin/true",
    )

    # 1. Pure Mathlib statement -> keeps ["Mathlib"] warmed-snapshot fast-path
    w1 = tmp_path / "w_pure"
    w1.mkdir()
    out1 = await runner.check_statement(
        statement_text="1 + 1 = 2",
        statement_imports=["Mathlib"],
        work_dir=w1,
        base_dir=base_dir,
        limits=limits,
        log_fn=lambda _s: None,
        leck_store_dir=tmp_path / "leck1",
        uses_grh=False,
    )
    assert out1.verdict == Verdict.ACCEPTED
    bm1 = [cmds[0][i + 1] for i, a in enumerate(cmds[0]) if a == "--baseline-module"]
    assert bm1 == ["Mathlib"]

    # 2. Community-import statement with uses_grh=False -> MUST match unified full baseline
    w2 = tmp_path / "w_comm"
    w2.mkdir()
    out2 = await runner.check_statement(
        statement_text="1 + 1 = 2",
        statement_imports=["Mathlib", "Conjectures.Foo.Dep"],
        work_dir=w2,
        base_dir=base_dir,
        limits=limits,
        log_fn=lambda _s: None,
        out_root=out_root,
        leck_store_dir=tmp_path / "leck2",
        uses_grh=False,
    )
    assert out2.verdict == Verdict.ACCEPTED
    expected_mods = ["Mathlib", "ResearchSupport.Defs", "Main", "Statements"]
    bm2 = [cmds[1][i + 1] for i, a in enumerate(cmds[1]) if a == "--baseline-module"]
    bid2 = cmds[1][cmds[1].index("--baseline-identity") + 1]
    assert bm2 == expected_mods
    assert bid2 == compute_baseline_identity(base_dir, base_dirs, expected_mods)
