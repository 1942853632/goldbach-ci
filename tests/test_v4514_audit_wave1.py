"""Regression tests for v4.5.14 Wave 1 production audit fixes (P0-1..P2-3)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.shared.config import CacheConfig, GitHubSyncConfig, MasterConfig, StorageConfig, WorkerConfig
from goldbach_ci.shared.hashing import sha256_text
from goldbach_ci.shared.protocol import ArtifactKind, ResourceLimits, TrustLevel
from goldbach_ci.worker import agent as agent_mod
from goldbach_ci.worker import cache as cache_mod
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.cache import SharedLocalCache
from goldbach_ci.worker.compiler import DagCompiler
from goldbach_ci.worker.leck_runner import (
    LeckRunner,
    _ensure_leck_store_dirs,
    export_module_leck_bundle_to_file,
)
from goldbach_ci.worker.sandbox import ExecResult, SandboxRunner


def _make_tar_gz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in files.items():
            raw = content.encode("utf-8")
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


# ── P0-1: Leck store dirs & isolated warm_goal_env ────────────────────


def test_ensure_leck_store_dirs_creates_locks_and_staging(tmp_path: Path) -> None:
    store = tmp_path / "leck"
    _ensure_leck_store_dirs(store)
    for sub in (
        "records",
        "objects",
        "locks",
        "staging",
        "queries/records",
        "queries/objects",
        "queries/goals",
        "queries/locks",
        "queries/staging",
    ):
        assert (store / sub).is_dir(), f"missing {sub}"


def test_warm_goal_env_isolates_artifact_dir_from_shared_leck_store(tmp_path: Path) -> None:
    """`warm_goal_env()` must pass a scratch `--artifact-dir`, never the shared `leck_store_dir`."""
    base_dir = tmp_path / "base"
    mathlib_dir = base_dir / "lean" / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean"
    mathlib_dir.mkdir(parents=True)
    (mathlib_dir / "Mathlib.olean").write_bytes(b"fake-mathlib")
    goal_env_dir = tmp_path / "goal-env"
    leck_store_dir = tmp_path / "shared-leck-store"
    captured_arg = tmp_path / "captured_artifact_dir.txt"

    helper_py = tmp_path / "fake_leck_warm.py"
    helper_py.write_text(
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        f"pathlib.Path({str(captured_arg)!r}).write_text(args[args.index('--artifact-dir') + 1], encoding='utf-8')\n"
        "ged = pathlib.Path(args[args.index('--goal-env-dir') + 1])\n"
        "sd = ged / 'envkeydeadbeef12345678'\n"
        "sd.mkdir(parents=True, exist_ok=True)\n"
        "(sd / 'snapshot.bin').write_bytes(b'ok')\n"
        "(sd / 'manifest.json').write_text('{}')\n"
        "print(json.dumps({'env_key': 'envkeydeadbeef12345678', 'reused': False, 'snapshot_bytes': 2}))\n",
        encoding="utf-8",
    )
    fake_leck = tmp_path / ("fake_leck.cmd" if os.name == "nt" else "fake_leck.sh")
    if os.name == "nt":
        fake_leck.write_text(f'@echo off\n"{sys.executable}" "{helper_py}" %*\n', encoding="utf-8")
    else:
        fake_leck.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{helper_py}" "$@"\n', encoding="utf-8")
        fake_leck.chmod(0o755)

    runner = LeckRunner(
        sandbox=SandboxRunner(mode="subprocess"),
        lean_bin=str(fake_leck),
        leck_bin=str(fake_leck),
        leck_worker_bin=str(fake_leck),
    )
    ok, msg = asyncio.run(
        runner.warm_goal_env(
            base_dir=base_dir,
            leck_store_dir=leck_store_dir,
            goal_env_dir=goal_env_dir,
        )
    )
    assert ok is True, msg
    used_artifact_dir = Path(captured_arg.read_text(encoding="utf-8").strip()).resolve()
    assert used_artifact_dir != leck_store_dir.resolve()
    assert not used_artifact_dir.exists()


# ── P0-2: Hard TTL on pending_upload pins even for live PIDs ──────────


def test_pending_upload_hard_max_ttl_reaps_even_live_pid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = SharedLocalCache(
        tmp_path / "cache",
        max_gb=0.5,
        pending_upload_orphan_ttl_s=60.0,
        pending_upload_max_ttl_s=3600.0,
    )
    ck_fresh = "1" * 64
    ck_stale = "2" * 64
    now = time.time()
    cache.pending_upload_path(ck_fresh, ArtifactKind.OLEAN).write_text(
        json.dumps({"cache_key": ck_fresh, "kind": "olean", "pid": 4242, "created_at": now - 1800.0}),
        encoding="utf-8",
    )
    cache.pending_upload_path(ck_stale, ArtifactKind.OLEAN).write_text(
        json.dumps({"cache_key": ck_stale, "kind": "olean", "pid": 4242, "created_at": now - 4000.0}),
        encoding="utf-8",
    )
    monkeypatch.setattr(cache_mod, "_pid_alive", lambda _pid: True)

    pinned_oleans, _ = cache._collect_pinned_upload_paths(now)
    assert f"{ck_fresh}.olean" in pinned_oleans
    assert f"{ck_stale}.olean" not in pinned_oleans
    assert not cache.pending_upload_path(ck_stale, ArtifactKind.OLEAN).exists()


# ── P0-3: Merge train branch-delete guard & byte-identical retry ──────


@pytest.mark.asyncio
async def test_open_and_merge_pr_ignores_branch_delete_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = ProofRepoManager(
        GitHubSyncConfig(
            enabled=True,
            repo="Goldbach-Proofs/goldbach-proofs",
            remote_url="https://github.com/Goldbach-Proofs/goldbach-proofs.git",
            target_branch="main",
            local_git_dir=str(tmp_path / "mirror"),
            dry_run=False,
        )
    )
    monkeypatch.setattr(repo, "_get_auth_token", lambda: "ghp_test")

    class _FakeResp:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def post(self, _url: str, **_kw: Any) -> _FakeResp:
            return _FakeResp({"number": 999, "html_url": "https://github.com/Goldbach-Proofs/goldbach-proofs/pull/999"})

        async def put(self, _url: str, **_kw: Any) -> _FakeResp:
            return _FakeResp({"sha": "deadbeef" * 5})

        async def delete(self, _url: str, **_kw: Any) -> _FakeResp:
            raise httpx2.ReadTimeout("timeout deleting merged ref")

    monkeypatch.setattr("goldbach_ci.master.git_repo.httpx2.AsyncClient", _FakeClient)
    pr_url, pr_num, merged_sha = await repo._open_and_merge_pr(
        [({"task_id": "L-test", "module": "Conjectures.Test.A", "kind": "verify_proof", "submitter": "alice"}, "abc")],
        "ci/merge-train-test",
        "main",
    )
    assert pr_url == "https://github.com/Goldbach-Proofs/goldbach-proofs/pull/999"
    assert pr_num == 999
    assert merged_sha == "deadbeef" * 5


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("existing_source", "expected_status"),
    [
        (None, "archived"),
        (b"x" * (1024 * 1024 - 2) + b"sorry", "archived"),
        (b"different source", "conflict"),
    ],
)
async def test_merge_batch_treats_byte_identical_already_merged_files_as_archived(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    existing_source: bytes | None, expected_status: str,
) -> None:
    """Stream existing sources, preserving identical retries and replaceable sorry stubs."""
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.autocrlf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "false")
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "clone", str(origin), str(seed)], check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-b", "main"], cwd=seed, check=True, capture_output=True)
    rel = "lean/Conjectures/Goldbach/AlreadyMerged.lean"
    content = "import Mathlib\ntheorem Conjectures.Goldbach.AlreadyMerged : 1 + 1 = 2 := rfl\n"
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=seed, check=True, capture_output=True)
    target = seed / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content.encode("utf-8") if existing_source is None else existing_source)
    subprocess.run(["git", "add", rel], cwd=seed, check=True, capture_output=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }
    subprocess.run(["git", "commit", "-m", "initial"], cwd=seed, env=env, check=True, capture_output=True)
    subprocess.run(["git", "push", "-u", "origin", "main"], cwd=seed, check=True, capture_output=True)
    subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/main"], cwd=origin, check=True, capture_output=True)

    mirror = tmp_path / "mirror.git"
    subprocess.run(["git", "clone", "--bare", str(origin), str(mirror)], check=True, capture_output=True)

    repo = ProofRepoManager(
        GitHubSyncConfig(
            enabled=True,
            repo="",
            remote_url=str(origin),
            target_branch="main",
            local_git_dir=str(mirror),
            dry_run=True,
        )
    )
    bundle = _make_tar_gz({rel: content})
    job = {
        "job_id": "job_already_merged",
        "task_id": "L-goldbach-already",
        "module": "Conjectures.Goldbach.AlreadyMerged",
        "kind": "verify_proof",
        "submitter": "alice",
        "bundle_profile": "standard",
    }
    original_read_bytes = Path.read_bytes

    def read_without_lean(self: Path) -> bytes:
        if self.suffix == ".lean":
            raise AssertionError("existing sources must be read in bounded chunks")
        return original_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", read_without_lean)
    outcomes = await repo.merge_batch([(job, bundle)])
    assert len(outcomes) == 1
    assert outcomes[0]["status"] == expected_status, outcomes[0]
    assert outcomes[0]["job_id"] == "job_already_merged"
    if expected_status == "archived":
        assert outcomes[0]["commit_sha"]


# ── P1-1: Exact O(1) Leck record export by record_key ─────────────────


def test_export_module_leck_bundle_prefers_exact_record_key_over_newer_sibling(tmp_path: Path) -> None:
    """When two concurrent jobs produce records for the same module, `record_key` picks the exact one."""
    store = tmp_path / "leck"
    records_dir, objects_dir = _ensure_leck_store_dirs(store)
    obj_a_bytes = b"exact-job-a-object"
    obj_b_bytes = b"newer-job-b-object"
    obj_a_sha = hashlib.sha256(obj_a_bytes).hexdigest()
    obj_b_sha = hashlib.sha256(obj_b_bytes).hexdigest()
    (objects_dir / obj_a_sha).write_bytes(obj_a_bytes)
    (objects_dir / obj_b_sha).write_bytes(obj_b_bytes)

    key_a = "a" * 64
    key_b = "b" * 64
    rec_a = records_dir / f"{key_a}.leck"
    rec_b = records_dir / f"{key_b}.leck"
    rec_a.write_text(json.dumps({"module": "Conjectures.Goldbach.SharedMod", "key": key_a, "object": obj_a_sha}), encoding="utf-8")
    rec_b.write_text(json.dumps({"module": "Conjectures.Goldbach.SharedMod", "key": key_b, "object": obj_b_sha}), encoding="utf-8")
    # Make rec_b strictly newer than rec_a
    now = time.time()
    os.utime(rec_a, (now - 100, now - 100))
    os.utime(rec_b, (now, now))

    out_tar = tmp_path / "exact.leck.tar.gz"
    manifest: list[str] = []
    size = export_module_leck_bundle_to_file(
        store,
        "Conjectures.Goldbach.SharedMod",
        out_tar,
        out_manifest=manifest,
        record_index={},  # empty fallback index proves O(1) direct key lookup was used
        record_key=key_a,
    )
    assert size is not None and size > 0
    assert manifest == [f"objects/{obj_a_sha}", f"records/{key_a}.leck"]


# ── P1-2: DagCompiler AIMD headroom & oscillation damping ─────────────


@pytest.mark.asyncio
async def test_dag_compiler_blocks_stepup_when_recent_peak_lacks_headroom(tmp_path: Path) -> None:
    """When every module consumes >50% of shared pool, compiler stays at 1j/1t instead of OOM-oscillating."""
    dag = {
        "Conjectures.Heavy.M1": [],
        "Conjectures.Heavy.M2": [],
        "Conjectures.Heavy.M3": ["Conjectures.Heavy.M1"],
        "Conjectures.Heavy.M4": ["Conjectures.Heavy.M2"],
        "Conjectures.Heavy.M5": ["Conjectures.Heavy.M3"],
        "Conjectures.Heavy.M6": ["Conjectures.Heavy.M4"],
    }
    src_root = tmp_path / "src"
    out_root = tmp_path / "out"
    for mod in dag:
        rel = Path(*mod.split(".")).with_suffix(".lean")
        p = src_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"-- {mod}\n", encoding="utf-8")
    out_root.mkdir(parents=True, exist_ok=True)

    active = 0
    oom_calls = 0

    class _HeavySandbox:
        sandbox_swap_mb = 0

        async def run(self, cmd: list[str], **kwargs: Any) -> ExecResult:
            nonlocal active, oom_calls
            active += 1
            cur = active
            try:
                await asyncio.sleep(0.01)
                if cur > 1:
                    oom_calls += 1
                    return ExecResult(returncode=137, stdout="", stderr="", wall_s=0.01, peak_mem_mb=49152.0, oom_killed=True)
                olean = Path(cmd[cmd.index("-o") + 1])
                olean.parent.mkdir(parents=True, exist_ok=True)
                olean.write_bytes(b"heavy-olean")
                return ExecResult(returncode=0, stdout="", stderr="", wall_s=0.01, peak_mem_mb=28000.0)
            finally:
                active -= 1

    compiler = DagCompiler(sandbox=_HeavySandbox(), lean_bin="lean", max_parallel=2)  # type: ignore[arg-type]
    limits = ResourceLimits(cpus=4.0, memory_mb=49152, compile_timeout_s=300, replay_timeout_s=300)
    res = await compiler.compile_dag(
        dag=dag,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        limits=limits,
        log_fn=lambda _line: None,
    )
    assert res.ok is True
    assert len(res.compiled) == len(dag)
    # Only the initial 2j/1t wave should OOM; subsequent 28 GiB modules must NOT step up & thrash
    assert res.backoff_steps == 1
    assert res.stepup_steps == 0
    assert oom_calls <= 2


# ── P1-3: Zero-reread upload SHA-256 & skip LECK_RECORD on check_statement


@pytest.mark.asyncio
async def test_upload_cache_grants_reuses_precomputed_sha256(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = WorkerConfig(
        master_url="http://127.0.0.1:8780",
        worker_jwt="tok",
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        mock_executor=True,
    )
    worker = WorkerAgent(cfg)
    ck = "c" * 64
    payload = b"cached-olean-payload"
    p = worker.cache.put_bytes(ArtifactKind.OLEAN, ck, payload)
    pre_sha = hashlib.sha256(payload).hexdigest()

    def _boom(_path: Path) -> str:
        raise AssertionError("sha256_file should not be called when digest is precomputed")

    monkeypatch.setattr(agent_mod, "sha256_file", _boom)

    uploaded_shas: list[str] = []

    class _Resp:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

    class _Ext:
        async def __aenter__(self) -> _Ext:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def put(self, _url: str, *, content: Any, headers: dict[str, str]) -> _Resp:
            async for _ in content:
                pass
            return _Resp()

    class _Master:
        async def post(self, _path: str, *, json: dict[str, Any], headers: dict[str, str], timeout: float = 60.0) -> _Resp:
            for it in json["uploaded"]:
                uploaded_shas.append(it["sha256"])
            return _Resp()

    monkeypatch.setattr(worker, "_make_external_http_client", lambda **_kw: _Ext())
    monkeypatch.setattr(worker, "_client", _Master())

    grants = [SimpleNamespace(cache_key=ck, kind=ArtifactKind.OLEAN, url=f"https://oss.example/{ck}", headers={})]
    await worker._upload_cache_grants(
        "job_fast_put",
        "lease-tok",
        grants,
        {(ck, ArtifactKind.OLEAN): p},
        {(ck, ArtifactKind.OLEAN): "Mod.Fast"},
        {(ck, ArtifactKind.OLEAN): (pre_sha, len(payload))},
    )
    assert uploaded_shas == [pre_sha]


@pytest.mark.asyncio
async def test_master_cache_get_skips_leck_record_for_check_statement(tmp_path: Path) -> None:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-secret-token",
        web_token="web-secret-token-1234",
        cache=CacheConfig(remote_sync=True),
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    app = create_app(cfg, repo=repo, start_loops=False)
    store = app.state.store

    ck = "e" * 64
    store.register_cache_object(
        cache_key=ck,
        kind=ArtifactKind.OLEAN,
        module="Conjectures.Test.Dep",
        base_snapshot_id="snap-test",
        storage_key=f"artifacts/olean/{ck}.olean",
        size_bytes=123,
        sha256="1" * 64,
    )
    store.register_cache_object(
        cache_key=ck,
        kind=ArtifactKind.LECK_RECORD,
        module="Conjectures.Test.Dep",
        base_snapshot_id="snap-test",
        storage_key=f"artifacts/leck/{ck}.leck.tar.gz",
        size_bytes=456,
        sha256="2" * 64,
    )

    stmt_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="std-1",
        tier="standard",
        trust=TrustLevel.TRUSTED,
        days=30,
        master_url=cfg.public_url,
    ).jwt

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        stmt = "1 + 1 = 2"
        meta = {
            "job_id": "v4-stmt-no-leck",
            "task_id": "L-stmt-no-leck",
            "kind": "check_statement",
            "tier": "standard",
            "module": "Conjectures.Test.Stmt",
            "frozen_statement": stmt,
            "statement_sha256": sha256_text(stmt),
            "submitter": "alice",
            "submitted_at": datetime.now(UTC).isoformat(),
        }
        r_sub = await client.post(
            "/ci/v4/jobs",
            data={"meta": json.dumps(meta)},
            headers={"Authorization": f"Bearer {cfg.web_ingest_token}"},
        )
        assert r_sub.status_code == 202, r_sub.text

        r_lease = await client.post(
            "/api/worker/v1/jobs/lease",
            json={"wait_seconds": 0, "supports_bundle_profiles": True},
            headers={"Authorization": f"Bearer {stmt_tok}"},
        )
        assert r_lease.status_code == 200, r_lease.text
        lease_data = r_lease.json()

        r_cg = await client.post(
            f"/api/worker/v1/jobs/{lease_data['job_id']}/cache-get",
            json={
                "lease_token": lease_data["lease_token"],
                "items": [{"module": "Conjectures.Test.Dep", "cache_key": ck, "kind": "olean"}],
            },
            headers={"Authorization": f"Bearer {stmt_tok}"},
        )
        assert r_cg.status_code == 200, r_cg.text
        grants = r_cg.json()["grants"]
        assert [g["kind"] for g in grants] == ["olean"]
