"""Tests for situational-awareness JobMetrics telemetry: anti-padding completion ratio, OOM/timeout phase & profile."""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.master.storage import LocalStorage
from goldbach_ci.shared.config import MasterConfig, WorkerConfig
from goldbach_ci.shared.hashing import sha256_bytes, sha256_text
from goldbach_ci.shared.protocol import (
    ResourceLimits,
    TrustLevel,
    Verdict,
    compute_effective_completion_ratio,
)
from goldbach_ci.worker import agent as agent_mod
from goldbach_ci.worker import leck_runner as leck_runner_mod
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.leck_runner import LECK_PROGRESS_PREFIX, LeckRunner
from goldbach_ci.worker.sandbox import ExecResult


def make_targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def build_test_master(tmp_path: Path, *, remote_cache: bool = False):
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        web_callback_base_url="http://web-mock/web/ci-v2",
        jwt_secret="j" * 40,
        admin_token="admin-secret-token-1234",
        web_ingest_token="web-ingest-token-1234",
        web_callback_secret="web-callback-secret-1234",
        lease_timeout_s=10,
        tiers={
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
    repo.set_static_snapshot("a" * 40, {})
    app = create_app(cfg, store=store, storage=storage, repo=repo, start_loops=False)
    return cfg, store, storage, repo, app


def test_compute_effective_completion_ratio_anti_padding() -> None:
    # Padding attack: 10 tiny 20-byte helpers compiled, 1 huge 20,000-byte entry timed out
    # module_ratio = 10/11 = 0.9091, byte_ratio = 200/20200 = 0.0099 -> min = 0.0099
    assert compute_effective_completion_ratio(10, 11, 200, 20200) == pytest.approx(0.0099, abs=1e-4)

    # Reverse imbalance: 1 huge 9,500-byte file done out of 4 modules -> min(0.25, 0.95) = 0.25
    assert compute_effective_completion_ratio(1, 4, 9500, 10000) == 0.25

    # Single-module timeout: 0/1 -> 0.0
    assert compute_effective_completion_ratio(0, 1, 0, 5000) == 0.0

    # Complete build: 4/4 and all bytes -> 1.0
    assert compute_effective_completion_ratio(4, 4, 12000, 12000) == 1.0

    # Unknown / zero total -> None
    assert compute_effective_completion_ratio(0, 0, 0, 0) is None
    assert compute_effective_completion_ratio(None, 3, None, 100) is None


class _ScriptedCompileSandbox:
    """Fake sandbox for WorkerAgent._run_proof_job driving deterministic compile outcomes."""

    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.sandbox_swap_mb = 16384

    def get_live_usage_detail(self) -> Any:
        from goldbach_ci.worker.sandbox import LiveSandboxUsage

        return LiveSandboxUsage()

    async def run(self, cmd: list[str], **kwargs: Any) -> ExecResult:
        return await self.handler(cmd, kwargs)


def _make_worker_agent(tmp_path: Path, client: httpx2.AsyncClient, jwt: str) -> WorkerAgent:
    wcfg = WorkerConfig(
        master_url="http://testserver",
        worker_jwt=jwt,
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        goal_env_dir=str(tmp_path / "goal_env"),
        sandbox="subprocess",
        mock_executor=False,
        auto_warm_goal_env=False,
        max_parallel_modules=4,
    )
    return WorkerAgent(wcfg, http_client=client)


@pytest.mark.asyncio
@pytest.mark.parametrize("goal_at, spawn_at", [(430.0, 445.0), (430.0, 460.0), (430.0, 461.0), (461.0, 461.0)])
async def test_paid_replay_budget_at_sandbox_boundary(tmp_path: Path, monkeypatch, goal_at: float, spawn_at: float) -> None:
    cfg, _store, _storage, _repo, app = build_test_master(tmp_path)
    cfg.tiers["grh"].job_timeout_s = 2280  # replay 120 + 1800; preparation 360
    jwt = issue_worker_jwt(secret=cfg.jwt_secret, worker_id="grh-1", trust=TrustLevel.TRUSTED, tier="grh", days=7).jwt
    module = "Conjectures.Cuts.PaidReplay"
    entry = "lean/Conjectures/Cuts/PaidReplay.lean"
    archive = make_targz({entry: f"theorem {module} : True := trivial\n".encode()})
    meta = {
        "job_id": "paid-replay", "task_id": "L-paid-replay", "kind": "verify_proof", "tier": "grh",
        "module": module, "entry_file": entry, "frozen_statement": "True",
        "statement_sha256": sha256_text("True"), "statement_imports": ["Mathlib"],
        "submitter": "alice", "submitted_at": datetime.now(UTC).isoformat(),
        "verification_extension_seconds": 1800,
    }
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as client:
        worker_headers = {"Authorization": f"Bearer {jwt}"}
        heartbeat = await client.post(
            "/api/worker/v1/heartbeat", headers=worker_headers, json={"hostname": "grh-1"},
        )
        assert heartbeat.status_code == 200, heartbeat.text
        registration = await client.post(
            "/api/worker/v1/jobs/lease?wait=0", headers=worker_headers, json={"supports_pre_replay_timeout": True},
        )
        assert registration.status_code == 204, registration.text
        response = await client.post(
            "/ci/v4/jobs", headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)}, files={"bundle": ("bundle.tar.gz", archive, "application/gzip")},
        )
        assert response.status_code == 202, response.text
        legacy = await client.post("/api/worker/v1/jobs/lease?wait=0", headers={"Authorization": f"Bearer {jwt}"}, json={})
        assert legacy.status_code == 204, legacy.text

        agent = _make_worker_agent(tmp_path, client, jwt)
        execute = AsyncMock()
        monkeypatch.setattr(agent, "_execute_leased_job", execute)
        now = 100.0
        monkeypatch.setattr(agent_mod, "time", SimpleNamespace(monotonic=lambda: now, time=lambda: now))
        monkeypatch.setattr(leck_runner_mod, "time", SimpleNamespace(monotonic=lambda: now))
        monkeypatch.setattr(agent, "_report_phase", AsyncMock())
        monkeypatch.setattr(agent, "_download_bytes", AsyncMock(return_value=archive))
        monkeypatch.setattr(agent, "_prepare_official_deps", AsyncMock(return_value=None))
        replay_budgets = []

        async def compile_handler(cmd, kwargs):
            Path(cmd[cmd.index("-o") + 1]).write_bytes(b"olean")
            return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.1, peak_mem_mb=0)

        async def leck_handler(cmd, kwargs):
            nonlocal now
            if cmd[1] == "goal":
                assert kwargs["deadline_fn"]() <= 460
                now = goal_at
                return ExecResult(returncode=0, stdout=json.dumps({"outcome": "verified", "goal_id": "abc"}), stderr="", wall_s=1, peak_mem_mb=0)
            assert cmd[1] == "match"
            if goal_at > 460 and kwargs["deadline_fn"]() < now:
                return ExecResult(returncode=-1, stdout="", stderr="", wall_s=0, peak_mem_mb=0, timed_out=True)
            assert kwargs["deadline_fn"]() == 460
            now = spawn_at
            if now > kwargs["deadline_fn"]():
                return ExecResult(returncode=-9, stdout="", stderr="", wall_s=0, peak_mem_mb=0, timed_out=True)
            kwargs["on_started"](now)
            replay_budgets.append(kwargs["timeout_s"])
            assert kwargs["deadline_fn"]() == min(spawn_at + 1920, 2380)
            now = kwargs["deadline_fn"]()
            return ExecResult(returncode=-9, stdout="", stderr="", wall_s=1920, peak_mem_mb=0, timed_out=True)

        agent.compiler.sandbox = _ScriptedCompileSandbox(compile_handler)
        agent.leck.sandbox = _ScriptedCompileSandbox(leck_handler)
        job_dir = tmp_path / "job"
        job_dir.mkdir()
        try:
            assert await agent.run_one_job(wait_s=0)
            assert execute.await_count == 1
            (lease,) = execute.await_args.args
            assert lease.job_id == meta["job_id"]
            result, _ = await agent._run_proof_job(lease, job_dir, lambda _: None, asyncio.Event())
        finally:
            await agent.close()
        assert replay_budgets == ([] if spawn_at > 460 else [1920])
        assert result.error_code == ("pre_replay_timeout" if spawn_at > 460 else "replay_timeout")


@pytest.mark.asyncio
async def test_compile_timeout_padding_reports_effective_ratio_to_master_and_webhook(tmp_path: Path) -> None:
    cfg, store, _storage, _repo, app = build_test_master(tmp_path, remote_cache=False)
    transport = httpx2.ASGITransport(app=app)
    jwt = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="grh-1",
        trust=TrustLevel.TRUSTED,
        tier="grh",
        days=7,
    ).jwt
    stmt = "∀ n : Nat, n = n"
    # 5 tiny helper files + 1 huge entry file that times out
    tiny_helpers = {
        f"lean/Conjectures/Cuts/PadDemo/H{i}.lean": f"def h{i} : Nat := {i}\n".encode()
        for i in range(1, 6)
    }
    imports_block = "\n".join(f"import Conjectures.Cuts.PadDemo.H{i}" for i in range(1, 6))
    huge_padding = "-- " + ("x" * 100) + "\n"
    huge_entry = (
        f"{imports_block}\n"
        + (huge_padding * 200)
        + f"theorem Conjectures.Cuts.PadDemo : {stmt} := fun _ => rfl\n"
    ).encode()
    files = {**tiny_helpers, "lean/Conjectures/Cuts/PadDemo.lean": huge_entry}
    archive = make_targz(files)
    meta = {
        "job_id": "job-pad-timeout-1",
        "task_id": "L-pad-timeout",
        "kind": "verify_proof",
        "tier": "grh",
        "module": "Conjectures.Cuts.PadDemo",
        "entry_file": "lean/Conjectures/Cuts/PadDemo.lean",
        "frozen_statement": stmt,
        "statement_sha256": sha256_text(stmt),
        "bundle_sha256": sha256_bytes(archive),
        "submitter": "padder",
        "submitted_at": datetime.now(UTC).isoformat(),
    }

    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        sub = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)},
            files={"bundle": ("bundle.tar.gz", archive, "application/gzip")},
        )
        assert sub.status_code == 202, sub.text

        async def compile_handler(cmd: list[str], kwargs: dict[str, Any]) -> ExecResult:
            src_name = Path(cmd[-1]).stem
            olean = Path(cmd[cmd.index("-o") + 1])
            if src_name == "PadDemo":
                return ExecResult(
                    returncode=-9,
                    stdout="",
                    stderr="",
                    wall_s=120.0,
                    peak_mem_mb=12000.0,
                    peak_ram_mb=10000.0,
                    peak_swap_mb=2000.0,
                    timed_out=True,
                )
            olean.write_bytes(b"tiny-olean")
            return ExecResult(
                returncode=0,
                stdout="",
                stderr="",
                wall_s=0.05,
                peak_mem_mb=512.0,
                peak_ram_mb=512.0,
                peak_swap_mb=0.0,
            )

        agent = _make_worker_agent(tmp_path, client, jwt)
        agent.sandbox = _ScriptedCompileSandbox(compile_handler)  # type: ignore[assignment]
        agent.compiler.sandbox = agent.sandbox
        try:
            assert await agent.run_one_job(wait_s=0) is True
        finally:
            await agent.close()

        detail = (
            await client.get(
                f"/ci/v4/jobs/{meta['job_id']}",
                headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            )
        ).json()

    helpers_bytes = sum(len(v) for v in tiny_helpers.values())
    total_bytes = helpers_bytes + len(huge_entry)
    expected_ratio = round(min(5 / 6, helpers_bytes / total_bytes), 4)

    assert detail["verdict"] == "rejected"
    assert detail["error_code"] == "compile_timeout"
    assert "effective=" in detail["diagnostic"]
    m = detail["metrics"]
    assert m["failure_phase"] == "compiling"
    assert m["compile_modules_total"] == 6
    assert m["compile_modules_done"] == 5
    assert m["compile_bytes_total"] == total_bytes
    assert m["compile_bytes_done"] == helpers_bytes
    assert m["compile_completion_ratio"] == pytest.approx(expected_ratio, abs=1e-4)
    assert m["compile_completion_ratio"] < 0.05  # Padding defeated: 5/6 modules but <1% bytes!
    assert m["compile_backoff_steps"] == 0
    assert m["compile_final_profile"] == "2j1t"
    assert m["peak_ram_mb"] == 10000.0
    assert m["peak_swap_mb"] == 2000.0
    assert m["replay_modules_total"] is None

    # Verify webhook outbox carries the exact same structured metrics
    outbox = store._conn.execute(
        "SELECT payload_json FROM web_outbox WHERE job_id = ? AND event_type = 'completed'",
        (meta["job_id"],),
    ).fetchone()
    assert outbox is not None
    wb = json.loads(outbox["payload_json"])
    assert wb["metrics"]["compile_completion_ratio"] == pytest.approx(expected_ratio, abs=1e-4)
    assert wb["metrics"]["failure_phase"] == "compiling"
    assert wb["metrics"]["compile_modules_done"] == 5
    assert wb["metrics"]["compile_modules_total"] == 6
    store.close()


@pytest.mark.asyncio
async def test_compile_1j1t_oom_reports_phase_profile_and_ram_swap(tmp_path: Path) -> None:
    cfg, store, _storage, _repo, app = build_test_master(tmp_path, remote_cache=False)
    transport = httpx2.ASGITransport(app=app)
    jwt = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="grh-1",
        trust=TrustLevel.TRUSTED,
        tier="grh",
        days=7,
    ).jwt
    stmt = "∀ n : Nat, n = n"
    files = {
        "lean/Conjectures/Cuts/OomDemo/A.lean": b"def a : Nat := 1\n",
        "lean/Conjectures/Cuts/OomDemo/B.lean": b"def b : Nat := 2\n",
        "lean/Conjectures/Cuts/OomDemo.lean": (
            "import Conjectures.Cuts.OomDemo.A\n"
            "import Conjectures.Cuts.OomDemo.B\n"
            "theorem Conjectures.Cuts.OomDemo : ∀ n : Nat, n = n := fun _ => rfl\n"
        ).encode(),
    }
    archive = make_targz(files)
    meta = {
        "job_id": "job-oom-1j1t-1",
        "task_id": "L-oom-1j1t",
        "kind": "verify_proof",
        "tier": "grh",
        "module": "Conjectures.Cuts.OomDemo",
        "entry_file": "lean/Conjectures/Cuts/OomDemo.lean",
        "frozen_statement": stmt,
        "statement_sha256": sha256_text(stmt),
        "bundle_sha256": sha256_bytes(archive),
        "submitter": "oomer",
        "submitted_at": datetime.now(UTC).isoformat(),
    }

    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        sub = await client.post(
            "/ci/v4/jobs",
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            data={"meta": json.dumps(meta)},
            files={"bundle": ("bundle.tar.gz", archive, "application/gzip")},
        )
        assert sub.status_code == 202, sub.text

        async def oom_handler(cmd: list[str], kwargs: dict[str, Any]) -> ExecResult:
            # Always OOM even after backing off 2j1t -> 1j1t
            return ExecResult(
                returncode=137,
                stdout="",
                stderr="",
                wall_s=5.0,
                peak_mem_mb=98304.0,
                peak_ram_mb=65536.0,
                peak_swap_mb=32768.0,
                oom_killed=True,
            )

        agent = _make_worker_agent(tmp_path, client, jwt)
        agent.sandbox = _ScriptedCompileSandbox(oom_handler)  # type: ignore[assignment]
        agent.compiler.sandbox = agent.sandbox
        try:
            assert await agent.run_one_job(wait_s=0) is True
        finally:
            await agent.close()

        detail = (
            await client.get(
                f"/ci/v4/jobs/{meta['job_id']}",
                headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
            )
        ).json()

    assert detail["verdict"] == "rejected"
    assert detail["error_code"] == "oom_killed"
    m = detail["metrics"]
    assert m["failure_phase"] == "compiling"
    assert m["compile_final_profile"] == "1j1t"
    assert m["compile_backoff_steps"] >= 1
    assert m["compile_modules_total"] == 3
    assert m["compile_modules_done"] == 0
    assert m["compile_completion_ratio"] == 0.0
    assert m["peak_mem_mb"] == 98304.0
    assert m["peak_ram_mb"] == 65536.0
    assert m["peak_swap_mb"] == 32768.0
    store.close()


def test_leck_runner_tracks_cross_rung_submission_progress_on_replay_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Across OOM backoff rungs, LeckRunner accumulates verified submission modules while ignoring external deps."""
    monkeypatch.setattr(leck_runner_mod, "supports_leck_progress_jsonl", lambda _bin: True)
    now = 100.0
    replay_deadline = 120.0
    monkeypatch.setattr(leck_runner_mod, "time", SimpleNamespace(monotonic=lambda: now))

    def start_replay(started_at: float) -> None:
        nonlocal replay_deadline
        replay_deadline = started_at + 300

    mods = [
        "Conjectures.Cuts.ReplayProg.M1",
        "Conjectures.Cuts.ReplayProg.M2",
        "Conjectures.Cuts.ReplayProg",
    ]
    work_dir = tmp_path / "work"
    out_root = tmp_path / "out"
    base_dir = tmp_path / "base"
    store_dir = tmp_path / "leck_store"
    for d in (work_dir, out_root, base_dir, store_dir):
        d.mkdir(parents=True, exist_ok=True)
    for mod in mods:
        olean = out_root / Path(*mod.split(".")).with_suffix(".olean")
        olean.parent.mkdir(parents=True, exist_ok=True)
        olean.write_bytes(b"fake-olean")
    entry = work_dir / Path(*mods[-1].split(".")).with_suffix(".lean")
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text("theorem T : True := trivial\n", encoding="utf-8")

    class FakeProgressSandbox:
        def get_live_usage_detail(self) -> Any:
            from goldbach_ci.worker.sandbox import LiveSandboxUsage

            return LiveSandboxUsage()

        async def run(self, cmd: list[str], **kwargs: Any) -> ExecResult:
            nonlocal now
            cb = kwargs.get("on_stderr_line")
            j_flag = int([a for a in cmd if a.startswith("-j")][0][2:])
            if j_flag > 1:
                now = 110.0
                kwargs["on_started"](now)
                assert kwargs["deadline_fn"]() == 410
                now = 140.0
                # Rung 1: external dep reused (must NOT count), M1 replayed, then OOM
                assert cb is not None
                cb(LECK_PROGRESS_PREFIX + json.dumps({"event": "module_done", "module": "Conjectures.ExtDep", "state": "reused"}))
                cb(LECK_PROGRESS_PREFIX + json.dumps({"event": "module_done", "module": mods[0], "state": "replayed", "duration_ms": 100}))
                return ExecResult(
                    returncode=137,
                    stdout="",
                    stderr="",
                    wall_s=2.0,
                    peak_mem_mb=60000.0,
                    peak_ram_mb=50000.0,
                    peak_swap_mb=10000.0,
                    oom_killed=True,
                )
            # Rung 2 (1j1t): M1 reused, M2 replayed, entry times out
            assert "on_started" not in kwargs
            assert kwargs["timeout_s"] == 270
            assert kwargs["deadline_fn"]() == 410
            now = 410.0
            assert cb is not None
            cb(LECK_PROGRESS_PREFIX + json.dumps({"event": "module_done", "module": mods[0], "state": "reused"}))
            cb(LECK_PROGRESS_PREFIX + json.dumps({"event": "module_done", "module": mods[1], "state": "replayed", "duration_ms": 200}))
            cb(LECK_PROGRESS_PREFIX + json.dumps({"event": "module_start", "module": mods[2], "olean_bytes": 4096}))
            return ExecResult(
                returncode=-9,
                stdout="",
                stderr="",
                wall_s=30.0,
                peak_mem_mb=40000.0,
                peak_ram_mb=35000.0,
                peak_swap_mb=5000.0,
                timed_out=True,
            )

    runner = LeckRunner(
        sandbox=FakeProgressSandbox(),  # type: ignore[arg-type]
        lean_bin="lean",
        leck_bin="leck",
        leck_worker_bin="leck-worker",
        oom_ladder=[(2, 1), (1, 1)],
    )
    out = asyncio.run(
        runner.verify_submission(
            kind="verify_proof",
            module=mods[-1],
            entry_file=entry,
            statement_text="True",
            work_dir=work_dir,
            out_root=out_root,
            base_dir=base_dir,
            leck_store_dir=store_dir,
            files_sha256={"lean/Conjectures/Cuts/ReplayProg.lean": "a" * 64},
            limits=ResourceLimits(cpus=8.0, memory_mb=65536, compile_timeout_s=300, replay_timeout_s=300),
            log_fn=lambda _: None,
            compiled_modules=["Conjectures.ExtDep", *mods],
            submission_module_count=len(mods),
            submission_modules=set(mods),
            deadline_fn=lambda: replay_deadline,
            preparation_deadline_fn=lambda: 120.0,
            start_replay=start_replay,
        )
    )
    assert out.verdict == Verdict.REJECTED
    assert out.error_code == "replay_timeout"
    assert out.backoff_steps == 1
    assert out.final_profile == (1, 1)
    assert out.peak_ram_mb == 50000.0
    assert out.peak_swap_mb == 10000.0
    assert out.replayed_modules == {mods[0], mods[1]}


def test_legacy_job_metrics_db_auto_migrates_new_telemetry_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "master.sqlite"
    logs_dir = tmp_path / "logs"
    store = MasterStore(db_path, logs_dir)
    store.close()

    new_cols = (
        "peak_ram_mb",
        "peak_swap_mb",
        "compile_modules_total",
        "compile_modules_done",
        "compile_bytes_total",
        "compile_bytes_done",
        "compile_completion_ratio",
        "compile_backoff_steps",
        "compile_final_profile",
        "replay_modules_total",
        "replay_modules_done",
        "replay_bytes_total",
        "replay_bytes_done",
        "replay_completion_ratio",
        "replay_backoff_steps",
        "replay_final_profile",
        "failure_phase",
    )
    with sqlite3.connect(db_path) as conn:
        existing = {row[1] for row in conn.execute("PRAGMA table_info(job_metrics)")}
        for col in new_cols:
            if col in existing:
                conn.execute(f"ALTER TABLE job_metrics DROP COLUMN {col}")
        conn.execute(
            "INSERT INTO jobs (job_id, task_id, kind, tier, module, status, submitted_at, created_at) "
            "VALUES ('legacy-tele', 'L-old', 'verify_proof', 'grh', 'Legacy', 'rejected', ?, ?)",
            ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO job_metrics (job_id, attempt, worker_id, tier, verdict, recorded_at) "
            "VALUES ('legacy-tele', 1, 'grh-1', 'grh', 'rejected', '2026-01-01T00:00:01Z')"
        )

    store = MasterStore(db_path, logs_dir)
    try:
        detail = store.get_job_detail("legacy-tele")
        assert detail is not None and detail.metrics is not None
        for col in new_cols:
            assert getattr(detail.metrics, col) is None
    finally:
        store.close()
