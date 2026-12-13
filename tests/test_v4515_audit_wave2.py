"""Regression tests for v4.5.15 Wave 2 production audit fixes (P1-3b, P1-4, P1-5, P1-6)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.scheduler import MasterRuntime
from goldbach_ci.master.storage import LocalStorage
from goldbach_ci.shared.config import CacheConfig, GitHubSyncConfig, MasterConfig, StorageConfig, WorkerConfig
from goldbach_ci.shared.protocol import ArtifactDescriptor, ArtifactKind, TrustLevel, Verdict
from goldbach_ci.worker import agent as agent_mod
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.cache import SharedLocalCache
from goldbach_ci.worker.leck_runner import install_leck_bundle_manifest_from_file


def _write_leck_bundle(dst: Path, *, rec_key: str, obj_bytes: bytes, obj_name: str | None = None) -> tuple[str, str]:
    obj_sha = obj_name or hashlib.sha256(obj_bytes).hexdigest()
    rec_bytes = json.dumps({"module": "Conjectures.Test.M", "key": rec_key, "object": obj_sha}).encode("utf-8")
    with tarfile.open(dst, mode="w:gz", compresslevel=1) as tf:
        for arcname, raw in ((f"records/{rec_key}.leck", rec_bytes), (f"objects/{obj_sha}", obj_bytes)):
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    return f"objects/{obj_sha}", f"records/{rec_key}.leck"


# ── P1-3b: Streaming tar install & dynamic upload TTL ─────────────────


def test_install_leck_bundle_manifest_from_file_streams_and_rejects_corrupt_digest(tmp_path: Path) -> None:
    store = tmp_path / "leck"
    good_tar = tmp_path / "good.leck.tar.gz"
    obj_rel, rec_rel = _write_leck_bundle(good_tar, rec_key="a" * 64, obj_bytes=b"valid-leck-object-bytes")

    installed = install_leck_bundle_manifest_from_file(store, good_tar)
    assert installed == [obj_rel, rec_rel]
    assert (store / obj_rel).read_bytes() == b"valid-leck-object-bytes"
    assert (store / rec_rel).is_file()

    # Corrupted object whose content does not match filename SHA-256 must fail atomically
    bad_tar = tmp_path / "bad.leck.tar.gz"
    bad_key = "b" * 64
    wrong_sha = "c" * 64
    _write_leck_bundle(bad_tar, rec_key=bad_key, obj_bytes=b"tampered", obj_name=wrong_sha)
    assert install_leck_bundle_manifest_from_file(store, bad_tar) is None
    assert not (store / "objects" / wrong_sha).exists()
    assert not (store / "records" / f"{bad_key}.leck").exists()
    # No leftover temp files in objects/ or records/
    assert not list((store / "objects").glob(".install-*"))
    assert not list((store / "records").glob(".install-*"))


def test_issue_upload_grants_scales_ttl_for_multi_gib_batches(tmp_path: Path) -> None:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage"), presign_ttl_seconds=1800),
        cache=CacheConfig(remote_sync=True, max_artifact_upload_mb=2048),
    )
    store = MasterStore(Path(cfg.db_path), Path(cfg.logs_dir))
    storage = LocalStorage(Path(cfg.storage.local_dir), cfg.public_url, cfg.jwt_secret)
    repo = ProofRepoManager(cfg.github_sync)
    runtime = MasterRuntime(cfg, store, storage, repo)

    # 80 GiB across 80 artifacts (1 GiB each) -> must scale presigned TTL well above 1800s
    arts = [
        ArtifactDescriptor(
            cache_key=f"{i:064x}",
            module=f"Conjectures.Giant.M{i}",
            kind=ArtifactKind.OLEAN,
            size_bytes=1024 * 1024 * 1024,
            sha256="1" * 64,
        )
        for i in range(80)
    ]
    before = datetime.now(UTC)
    grants = runtime.issue_upload_grants_for_result(
        job_row={"job_id": "job_giant", "kind": "verify_proof"},
        verdict=Verdict.ACCEPTED,
        artifacts=arts,
        trust=TrustLevel.TRUSTED,
    )
    assert len(grants) == 80
    ttl_s = (grants[0].expires_at - before).total_seconds()
    assert ttl_s >= 5000.0


# ── P1-4: Active-job Leck pins & emergency eviction ordering ──────────


def test_active_job_leck_pin_survives_emergency_prune_until_unpinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = SharedLocalCache(
        tmp_path / "cache",
        max_gb=0.5,
        min_free_gb=50.0,
        protect_age_s=60.0,
    )
    ck = "d" * 64
    obj_rel = f"objects/{'e' * 64}"
    rec_rel = f"records/{'f' * 64}.leck"
    (cache.leck_dir / obj_rel).write_bytes(b"X" * (2 * 1024 * 1024))
    (cache.leck_dir / rec_rel).write_text("{}", encoding="utf-8")
    old = time.time() - 7200.0
    os.utime(cache.leck_dir / obj_rel, (old, old))
    os.utime(cache.leck_dir / rec_rel, (old, old))
    cache.mark_leck_bundle_installed(ck, [obj_rel, rec_rel], bundle_bytes=2 * 1024 * 1024)

    cache.pin_active_job_leck("job_active_1", [ck])
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: SimpleNamespace(total=100 * 1024**3, used=95 * 1024**3, free=5 * 1024**3))

    # Even under severe disk_deficit, pinned active-job Leck files must NOT be evicted
    cache.prune_lru()
    assert (cache.leck_dir / obj_rel).is_file()
    assert (cache.leck_dir / rec_rel).is_file()

    # Once job finishes and unpins, emergency prune can reclaim them
    cache.unpin_active_job_leck("job_active_1")
    cache.prune_lru()
    assert not (cache.leck_dir / obj_rel).exists()


def test_emergency_prune_evicts_hot_oleans_before_inflight_unreferenced_leck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = SharedLocalCache(
        tmp_path / "cache",
        max_gb=0.5,
        min_free_gb=10.0,
        protect_age_s=300.0,
        unreferenced_leck_grace_s=3600.0,
    )
    # Create a fresh hot .olean (10 MiB) and a fresh in-flight unreferenced leck object (20 MiB)
    hot_olean = cache.put_bytes(ArtifactKind.OLEAN, "1" * 64, b"O" * (10 * 1024 * 1024))
    inflight_obj = cache.leck_objects_dir / ("2" * 64)
    inflight_obj.write_bytes(b"L" * (20 * 1024 * 1024))

    cache.max_bytes = 25 * 1024 * 1024
    cache.low_watermark_ratio = 0.85
    cache.min_free_bytes = 10 * 1024**3
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: SimpleNamespace(total=100 * 1024**3, used=90 * 1024**3, free=10 * 1024**3 - 1),
    )
    unlinked_order: list[str] = []
    real_unlink = Path.unlink

    def _spy_unlink(self_p: Path, missing_ok: bool = False) -> None:
        unlinked_order.append(self_p.name)
        real_unlink(self_p, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _spy_unlink)
    cache.prune_lru()
    olean_idx = unlinked_order.index(hot_olean.name)
    leck_idx = unlinked_order.index(inflight_obj.name)
    assert olean_idx < leck_idx, f"expected hot .olean evicted before in-flight leck, got {unlinked_order}"


# ── P1-5: Master batch cache DB ops & single-subprocess git cat-file ──


def test_master_store_batch_register_and_lookup_cache_objects(tmp_path: Path) -> None:
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    recs = [
        {
            "cache_key": f"{i:064x}",
            "kind": ArtifactKind.OLEAN,
            "module": f"Conjectures.Batch.M{i}",
            "base_snapshot_id": "snap-1",
            "storage_key": f"artifacts/M{i}/{i:064x}.olean",
            "size_bytes": 100 + i,
            "sha256": f"{i:064x}",
        }
        for i in range(10)
    ]
    store.register_cache_objects(recs)
    pairs = [(r["cache_key"], ArtifactKind.OLEAN) for r in recs] + [("f" * 64, ArtifactKind.OLEAN)]
    hits = store.lookup_cache_objects(pairs)
    assert len(hits) == 10
    assert ("f" * 64, ArtifactKind.OLEAN) not in hits
    # Calling lookup again increments hit_count in DB
    hits2 = store.lookup_cache_objects(pairs[:3])
    assert len(hits2) == 3
    row = store.lookup_cache_object(recs[0]["cache_key"], ArtifactKind.OLEAN)
    assert row is not None and int(row["hit_count"]) >= 2


def test_read_modules_sources_batches_via_single_git_cat_file(tmp_path: Path) -> None:
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "clone", str(origin), str(seed)], check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-b", "main"], cwd=seed, check=True, capture_output=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=seed, check=True, capture_output=True)

    mods = {
        "Conjectures.Batch.A": b"import Mathlib\n-- A\n",
        "Conjectures.Batch.B": b"import Mathlib\n-- B\n",
    }
    for mod, raw in mods.items():
        p = seed / "lean" / Path(*mod.split(".")).with_suffix(".lean")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
    subprocess.run(["git", "add", "."], cwd=seed, check=True, capture_output=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }
    subprocess.run(["git", "commit", "-m", "seed"], cwd=seed, env=env, check=True, capture_output=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=seed, check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "push", "-u", "origin", "main"], cwd=seed, check=True, capture_output=True)
    subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/main"], cwd=origin, check=True, capture_output=True)

    mirror = tmp_path / "mirror.git"
    subprocess.run(["git", "clone", "--bare", str(origin), str(mirror)], check=True, capture_output=True)

    repo = ProofRepoManager(
        GitHubSyncConfig(enabled=True, remote_url=str(origin), target_branch="main", local_git_dir=str(mirror))
    )
    res = repo.read_modules_sources(
        ["Conjectures.Batch.A", "Conjectures.Batch.Missing", "Conjectures.Batch.B"],
        commit_sha=sha,
    )
    assert set(res.keys()) == {"Conjectures.Batch.A", "Conjectures.Batch.B"}
    assert res["Conjectures.Batch.A"][1] == mods["Conjectures.Batch.A"]
    assert res["Conjectures.Batch.B"][2] == hashlib.sha256(mods["Conjectures.Batch.B"]).hexdigest()


# ── P1-6: Non-blocking orphan reap & 17h TimeoutStopSec ───────────────


@pytest.mark.asyncio
async def test_maybe_start_orphan_reap_is_non_blocking_single_flight(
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
    calls = 0

    def _slow_reap(*_a, **_kw) -> list[str]:
        nonlocal calls
        calls += 1
        time.sleep(0.15)
        return []

    monkeypatch.setattr(agent_mod, "reap_orphan_work_dirs", _slow_reap)
    t0 = time.monotonic()
    worker._maybe_start_orphan_reap()
    worker._maybe_start_orphan_reap()  # single-flight: must not launch second concurrent task
    elapsed = time.monotonic() - t0
    assert elapsed < 0.05
    assert worker._orphan_reap_task is not None
    await worker._orphan_reap_task
    assert calls == 1


def test_worker_systemd_unit_has_17h_timeout_stop_sec() -> None:
    unit = Path(__file__).resolve().parents[1] / "deploy" / "systemd" / "goldbach-ci-worker@.service"
    text = unit.read_text(encoding="utf-8")
    assert "TimeoutStopSec=61200" in text
