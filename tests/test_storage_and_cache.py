"""Unit tests for repo-path OSS layout, paired Leck bundles, trust gating, and local shared cache."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.scheduler import MasterRuntime
from goldbach_ci.master.storage import LocalStorage, OssStorage
from goldbach_ci.shared.config import MasterConfig
from goldbach_ci.shared.protocol import ArtifactDescriptor, ArtifactKind, JobKind, TrustLevel, Verdict
from goldbach_ci.worker.cache import SharedLocalCache
from goldbach_ci.worker.leck_runner import (
    compute_baseline_identity,
    export_module_leck_bundle,
    export_module_leck_bundle_to_file,
    install_leck_bundle,
    install_leck_bundle_manifest,
)


def test_repo_path_cache_storage_key_layout() -> None:
    ck = "a" * 64
    assert (
        MasterRuntime.cache_storage_key(ArtifactKind.OLEAN, ck, "Conjectures.Goldbach.Thm1")
        == f"artifacts/Conjectures/Goldbach/Thm1/{ck}.olean"
    )
    assert (
        MasterRuntime.cache_storage_key(ArtifactKind.LECK_RECORD, ck, "Conjectures.Goldbach.Thm1")
        == f"artifacts/Conjectures/Goldbach/Thm1/{ck}.leck.tar.gz"
    )
    # Fallback when module name is omitted
    assert MasterRuntime.cache_storage_key(ArtifactKind.OLEAN, ck) == f"cache/olean/{ck}.olean"
    assert MasterRuntime.cache_storage_key(ArtifactKind.LECK_RECORD, ck) == f"cache/leck/records/{ck}.leck.tar.gz"


def test_oss_storage_full_key_prefixing() -> None:
    oss = OssStorage(
        bucket="ai4s-artifacts-hz-69e8sdcn",
        endpoint="https://oss-cn-hangzhou-internal.aliyuncs.com",
        prefix="maintenance/goldbach-main/ci-v4",
        access_key_id="dummy-ak",
        access_key_secret="dummy-sk",
    )
    assert (
        oss._full_key("artifacts/Conjectures/Goldbach/Thm1/abc.olean")
        == "maintenance/goldbach-main/ci-v4/artifacts/Conjectures/Goldbach/Thm1/abc.olean"
    )
    # Already-prefixed keys are not double-prefixed
    already = "maintenance/goldbach-main/ci-v4/artifacts/Conjectures/Goldbach/Thm1/abc.olean"
    assert oss._full_key(already) == already


def test_baseline_identity_is_machine_portable(tmp_path: Path) -> None:
    base_a = tmp_path / "host-a" / "base"
    base_b = tmp_path / "mnt" / "nvme" / "base"
    for base in (base_a, base_b):
        lean = base / "lean"
        (lean / ".lake" / "build" / "lib" / "lean").mkdir(parents=True)
        (lean / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean").mkdir(parents=True)
        (lean / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
        (lean / "lakefile.toml").write_text('name = "goldbach"\n', encoding="utf-8")
        (base / "BASELINE_IDENTITY").write_text("snap-v4360\n", encoding="ascii")

    id_a = compute_baseline_identity(
        base_a,
        [
            base_a / "lean" / ".lake" / "build" / "lib" / "lean",
            base_a / "lean" / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean",
        ],
        ["Mathlib", "ResearchSupport.Defs"],
    )
    id_b = compute_baseline_identity(
        base_b,
        [
            base_b / "lean" / ".lake" / "build" / "lib" / "lean",
            base_b / "lean" / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean",
        ],
        ["Mathlib", "ResearchSupport.Defs"],
    )
    assert id_a == id_b


def test_leck_bundle_export_install_and_tamper_rejection(tmp_path: Path) -> None:
    src_store = tmp_path / "leck-src"
    (src_store / "objects").mkdir(parents=True)
    (src_store / "records").mkdir(parents=True)

    obj_bytes = b"mock-compacted-leck-delta-payload"
    obj_sha = hashlib.sha256(obj_bytes).hexdigest()
    rec_key = hashlib.sha256(b"record-key-1").hexdigest()
    rec_json = json.dumps(
        {
            "format": 1,
            "module": "Conjectures.CITest.Demo",
            "key": rec_key,
            "object": obj_sha,
            "bytes": len(obj_bytes),
            "dependencies": [],
        }
    ).encode("utf-8")

    (src_store / "objects" / obj_sha).write_bytes(obj_bytes)
    (src_store / "records" / f"{rec_key}.leck").write_bytes(rec_json)

    bundle = export_module_leck_bundle(src_store, "Conjectures.CITest.Demo")
    assert bundle is not None

    # Clean install into a second worker's store
    dst_store = tmp_path / "leck-dst"
    assert install_leck_bundle(dst_store, bundle) is True
    assert (dst_store / "objects" / obj_sha).read_bytes() == obj_bytes
    assert (dst_store / "records" / f"{rec_key}.leck").read_bytes() == rec_json

    # Tampered object payload must be rejected before writing
    tampered_buf = io.BytesIO()
    with tarfile.open(fileobj=tampered_buf, mode="w:gz") as tf:
        for arcname, raw in ((f"records/{rec_key}.leck", rec_json), (f"objects/{obj_sha}", b"TAMPERED")):
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    tampered_store = tmp_path / "leck-tampered"
    assert install_leck_bundle(tampered_store, tampered_buf.getvalue()) is False
    assert not (tampered_store / "objects" / obj_sha).exists()
    assert not (tampered_store / "records" / f"{rec_key}.leck").exists()


def test_leck_upload_grants_restricted_to_trusted_workers(tmp_path: Path) -> None:
    cfg = MasterConfig(
        public_url="http://127.0.0.1:8780",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="test-secret",
    )
    cfg.cache.remote_sync = True
    store = MasterStore(Path(cfg.db_path), Path(cfg.logs_dir))
    storage = LocalStorage(tmp_path / "storage", cfg.public_url, cfg.jwt_secret)
    repo = ProofRepoManager(cfg.github_sync)
    rt = MasterRuntime(cfg=cfg, store=store, storage=storage, repo=repo)

    ck = "b" * 64
    artifacts = [
        ArtifactDescriptor(
            cache_key=ck,
            module="Conjectures.CITest.Demo",
            kind=ArtifactKind.OLEAN,
            size_bytes=1234,
            sha256="c" * 64,
        ),
        ArtifactDescriptor(
            cache_key=ck,
            module="Conjectures.CITest.Demo",
            kind=ArtifactKind.LECK_RECORD,
            size_bytes=567,
            sha256="d" * 64,
        ),
    ]

    job_row = {"kind": JobKind.VERIFY_PROOF.value}
    trusted_grants = rt.issue_upload_grants_for_result(
        job_row=job_row, verdict=Verdict.ACCEPTED, artifacts=artifacts, trust=TrustLevel.TRUSTED
    )
    assert {g.kind for g in trusted_grants} == {ArtifactKind.OLEAN, ArtifactKind.LECK_RECORD}
    assert all("artifacts/Conjectures/CITest/Demo/" in g.url for g in trusted_grants)

    # Release in-flight reservation from the first grant check before testing UNTRUSTED gating on the same key
    rt.release_inflight_uploads([(a.cache_key, a.kind) for a in artifacts])
    untrusted_grants = rt.issue_upload_grants_for_result(
        job_row=job_row, verdict=Verdict.ACCEPTED, artifacts=artifacts, trust=TrustLevel.UNTRUSTED
    )
    assert [g.kind for g in untrusted_grants] == [ArtifactKind.OLEAN]


def test_local_side_by_side_leck_cache(tmp_path: Path) -> None:
    cache = SharedLocalCache(tmp_path / "worker-cache")
    ck = "9" * 64
    p_olean = cache.put_bytes(ArtifactKind.OLEAN, ck, b"olean-bytes")
    p_leck = cache.put_bytes(ArtifactKind.LECK_RECORD, ck, b"leck-bundle-bytes")
    assert p_olean.parent == p_leck.parent == cache.olean_dir
    assert p_olean.name == f"{ck}.olean"
    assert p_leck.name == f"{ck}.leck.tar.gz"
    # Live Leck records/ directory stays completely unpolluted
    assert list(cache.leck_records_dir.iterdir()) == []


def test_leck_installed_marker_fast_path_and_self_healing(tmp_path: Path) -> None:
    src_store = tmp_path / "leck-src"
    (src_store / "objects").mkdir(parents=True)
    (src_store / "records").mkdir(parents=True)

    obj_bytes = b"fast-path-leck-delta"
    obj_sha = hashlib.sha256(obj_bytes).hexdigest()
    rec_key = hashlib.sha256(b"fast-path-rec").hexdigest()
    rec_json = json.dumps(
        {
            "format": 1,
            "module": "Conjectures.CITest.FastPath",
            "key": rec_key,
            "object": obj_sha,
            "bytes": len(obj_bytes),
            "dependencies": [],
        }
    ).encode("utf-8")
    (src_store / "objects" / obj_sha).write_bytes(obj_bytes)
    (src_store / "records" / f"{rec_key}.leck").write_bytes(rec_json)

    exported_path = tmp_path / "exported.leck.tar.gz"
    exported_manifest: list[str] = []
    size = export_module_leck_bundle_to_file(
        src_store, "Conjectures.CITest.FastPath", exported_path, out_manifest=exported_manifest
    )
    assert size is not None and size > 0
    assert sorted(exported_manifest) == sorted([f"objects/{obj_sha}", f"records/{rec_key}.leck"])

    cache = SharedLocalCache(tmp_path / "worker-cache")
    ck = "e" * 64
    assert cache.is_leck_bundle_installed(ck) is False

    installed = install_leck_bundle_manifest(cache.root / "leck", exported_path.read_bytes())
    assert installed is not None
    cache.mark_leck_bundle_installed(ck, installed)
    assert cache.is_leck_bundle_installed(ck) is True

    # Simulate LRU eviction of the unpacked leck object -> marker must self-heal and return False
    (cache.leck_objects_dir / obj_sha).unlink()
    assert cache.is_leck_bundle_installed(ck) is False
    assert not cache.leck_installed_marker_path(ck).exists()

    # Re-installing restores the evicted object and re-validates the marker
    installed2 = install_leck_bundle_manifest(cache.root / "leck", exported_path.read_bytes())
    assert installed2 is not None
    cache.mark_leck_bundle_installed(ck, installed2)
    assert cache.is_leck_bundle_installed(ck) is True
    assert (cache.leck_objects_dir / obj_sha).read_bytes() == obj_bytes


def test_index_leck_records_min_mtime_fast_path_and_fallback(tmp_path: Path) -> None:
    """index_leck_records uses min_mtime fast-path for fresh records and single-pass newest-first fallback."""
    import os

    from goldbach_ci.worker.leck_runner import index_leck_records

    store = tmp_path / "leck-idx"
    (store / "objects").mkdir(parents=True)
    (store / "records").mkdir(parents=True)

    def _put_rec(mod: str, tag: str, mtime: float) -> tuple[str, str]:
        obj_bytes = f"blob-{mod}-{tag}".encode()
        obj_sha = hashlib.sha256(obj_bytes).hexdigest()
        rec_key = hashlib.sha256(f"rec-{mod}-{tag}".encode()).hexdigest()
        (store / "objects" / obj_sha).write_bytes(obj_bytes)
        rec_p = store / "records" / f"{rec_key}.leck"
        rec_p.write_bytes(
            json.dumps(
                {"format": 1, "module": mod, "key": rec_key, "object": obj_sha, "bytes": len(obj_bytes), "dependencies": []}
            ).encode("utf-8")
        )
        os.utime(rec_p, (mtime, mtime))
        return rec_key, obj_sha

    base_t = 1_700_000_000.0
    # Old unrelated noise + old target with two versions (newer should win)
    _put_rec("Conjectures.Noise.One", "old", base_t - 500)
    _put_rec("Conjectures.Test.Older", "v1", base_t - 300)
    older_v2_key, older_v2_sha = _put_rec("Conjectures.Test.Older", "v2", base_t - 100)
    # Freshly replayed module
    fresh_key, fresh_sha = _put_rec("Conjectures.Test.Fresh", "new", base_t + 10)

    # 1. Pure fresh lookup hits min_mtime fast-path without needing older records
    idx_fresh = index_leck_records(store, {"Conjectures.Test.Fresh"}, min_mtime=base_t)
    assert set(idx_fresh.keys()) == {"Conjectures.Test.Fresh"}
    assert idx_fresh["Conjectures.Test.Fresh"][0].name == f"{fresh_key}.leck"
    assert idx_fresh["Conjectures.Test.Fresh"][1]["object"] == fresh_sha

    # 2. Mixed fresh + older lookup falls back in one pass and selects newest older version
    idx_mixed = index_leck_records(
        store, {"Conjectures.Test.Fresh", "Conjectures.Test.Older"}, min_mtime=base_t
    )
    assert set(idx_mixed.keys()) == {"Conjectures.Test.Fresh", "Conjectures.Test.Older"}
    assert idx_mixed["Conjectures.Test.Older"][0].name == f"{older_v2_key}.leck"
    assert idx_mixed["Conjectures.Test.Older"][1]["object"] == older_v2_sha

    # 3. Export via prebuilt record_index works identically without scanning
    dst = tmp_path / "via-index.leck.tar.gz"
    manifest: list[str] = []
    sz = export_module_leck_bundle_to_file(
        store, "Conjectures.Test.Older", dst, out_manifest=manifest, record_index=idx_mixed
    )
    assert sz is not None and sz > 0
    assert sorted(manifest) == sorted([f"objects/{older_v2_sha}", f"records/{older_v2_key}.leck"])


async def test_verify_submission_prepared_hashing_does_not_block_event_loop(tmp_path: Path, monkeypatch) -> None:
    """Hashing multi-GiB .olean files for prepared.json must run off the asyncio loop so heartbeats stay alive."""
    import asyncio
    import time

    from goldbach_ci.shared.protocol import ResourceLimits
    from goldbach_ci.worker import leck_runner as lr_mod
    from goldbach_ci.worker.leck_runner import LeckRunner
    from goldbach_ci.worker.sandbox import ExecResult, SandboxRunner

    work_dir = tmp_path / "work"
    out_root = tmp_path / "out"
    base_dir = tmp_path / "base"
    leck_store = tmp_path / "leck"
    work_dir.mkdir()
    (out_root / "Conjectures" / "Big").mkdir(parents=True)
    (base_dir / "lean" / ".lake" / "build" / "lib" / "lean").mkdir(parents=True)

    mods = [f"Conjectures.Big.M{i}" for i in range(4)]
    for m in mods:
        p = out_root / "Conjectures" / "Big" / f"{m.rsplit('.', 1)[1]}.olean"
        p.write_bytes(b"olean-data-" + m.encode())
    entry = work_dir / "M0.lean"
    entry.write_text("import Mathlib\n", encoding="utf-8")

    orig_sha = lr_mod.sha256_file

    def _slow_sha(path: Path) -> str:
        time.sleep(0.15)
        return orig_sha(path)

    monkeypatch.setattr(lr_mod, "sha256_file", _slow_sha)

    class _FakeSandbox(SandboxRunner):
        async def run(self, *args, **kwargs):
            return ExecResult(
                returncode=0,
                stdout=json.dumps(
                    {"matches_goal": True, "module_outcome": "verified", "axioms": ["propext"], "rests_on": []}
                ),
                stderr="",
                wall_s=0.01,
                peak_mem_mb=10.0,
            )

    runner = LeckRunner(sandbox=_FakeSandbox(mode="local"), leck_bin="leck", leck_worker_bin="leck-worker", lean_bin="lean")

    ticks = 0
    stop = False

    async def _heartbeat() -> None:
        nonlocal ticks
        while not stop:
            ticks += 1
            await asyncio.sleep(0.02)

    hb_task = asyncio.create_task(_heartbeat())
    try:
        out = await runner.verify_submission(
            kind="verify_proof",
            module=mods[0],
            entry_file=entry,
            statement_text="True",
            work_dir=work_dir,
            out_root=out_root,
            base_dir=base_dir,
            leck_store_dir=leck_store,
            files_sha256={},
            limits=ResourceLimits(cpus=4, memory_mb=8192, compile_timeout_s=60, replay_timeout_s=60),
            log_fn=lambda _msg: None,
            compiled_modules=mods,
        )
    finally:
        stop = True
        await hb_task

    assert out.verdict.value == "accepted"
    assert ticks >= 4, f"event loop was blocked during prepared.json hashing (ticks={ticks})"
    prepared = json.loads((work_dir / "prepared.json").read_text(encoding="utf-8"))
    assert [m["name"] for m in prepared["modules"]] == mods


async def test_worker_local_leck_hit_unpacks_once_then_skips(tmp_path: Path, monkeypatch) -> None:
    """Repeated local hits on `.leck.tar.gz` must NOT re-extract on subsequent jobs."""
    from goldbach_ci.shared.config import WorkerConfig
    from goldbach_ci.shared.protocol import JobMetrics, ResourceLimits, WorkerLeaseResponse
    from goldbach_ci.worker import agent as agent_mod
    from goldbach_ci.worker.agent import WorkerAgent

    src_store = tmp_path / "leck-src"
    (src_store / "objects").mkdir(parents=True)
    (src_store / "records").mkdir(parents=True)
    obj_bytes = b"heavy-leck-blob"
    obj_sha = hashlib.sha256(obj_bytes).hexdigest()
    rec_key = hashlib.sha256(b"heavy-rec").hexdigest()
    rec_json = json.dumps(
        {
            "format": 1,
            "module": "Conjectures.CITest.HeavyDep",
            "key": rec_key,
            "object": obj_sha,
            "bytes": len(obj_bytes),
            "dependencies": [],
        }
    ).encode("utf-8")
    (src_store / "objects" / obj_sha).write_bytes(obj_bytes)
    (src_store / "records" / f"{rec_key}.leck").write_bytes(rec_json)
    bundle = export_module_leck_bundle(src_store, "Conjectures.CITest.HeavyDep")
    assert bundle is not None

    cfg = WorkerConfig(
        master_url="http://127.0.0.1:8780",
        worker_jwt="test-token",
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        mock_executor=True,
        cache_fetch_concurrency=4,
    )
    worker = WorkerAgent(cfg)
    worker._base_snapshot_id = "snap-test"

    async def _noop_report_phase(*_args, **_kwargs) -> None:
        return None

    monkeypatch.setattr(worker, "_report_phase", _noop_report_phase)

    mod = "Conjectures.CITest.HeavyDep"
    ext_dag = {mod: []}
    ext_hashes = {mod: "1" * 64}
    ext_keys = worker._compute_dag_cache_keys(ext_dag, ext_hashes, "snap-test", cfg.expected_lean_version)
    ckey = ext_keys[mod]
    worker.cache.put_bytes(ArtifactKind.OLEAN, ckey, b"fake-olean")
    worker.cache.put_bytes(ArtifactKind.LECK_RECORD, ckey, bundle)

    unpack_calls = 0
    real_install = agent_mod.install_leck_bundle_manifest

    def _counting_install(leck_store_dir: Path, bundle_bytes: bytes) -> list[str] | None:
        nonlocal unpack_calls
        unpack_calls += 1
        return real_install(leck_store_dir, bundle_bytes)

    monkeypatch.setattr(agent_mod, "install_leck_bundle_manifest", _counting_install)

    from datetime import UTC, datetime, timedelta

    lease = WorkerLeaseResponse(
        job_id="job_fastpath_1",
        attempt=1,
        lease_token="lease-tok",
        lease_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        task_id="L-test-fastpath",
        module="Conjectures.CITest.Sub",
        kind=JobKind.VERIFY_PROOF,
        tier="grh",
        resource_limits=ResourceLimits(
            cpus=4.0,
            memory_mb=8192,
            cache_fetch_timeout_s=60,
            compile_timeout_s=300,
            replay_timeout_s=300,
        ),
        submission_dag={"Conjectures.CITest.Sub": [mod]},
        external_dag=ext_dag,
        external_sources_sha256=ext_hashes,
        remote_cache_enabled=False,
    )

    import asyncio

    for idx in range(2):
        src_root = tmp_path / f"src-{idx}"
        out_root = tmp_path / f"out-{idx}"
        src_root.mkdir()
        out_root.mkdir()
        metrics = JobMetrics(file_count=1)
        err = await worker._prepare_official_deps(
            lease=lease,
            src_root=src_root,
            out_root=out_root,
            base_olean_dirs=[],
            metrics=metrics,
            artifact_paths={},
            new_artifacts=[],
            log_line=lambda _msg: None,
            cancel_event=asyncio.Event(),
            stage_budget=lambda s: float(s),
            is_statement=False,
        )
        assert err is None
        assert metrics.cache_hits == 1
        assert (out_root / "Conjectures" / "CITest" / "HeavyDep.olean").is_file()

    # First job unpacked & wrote the manifest marker; second job hit the O(1) stat fast-path!
    assert unpack_calls == 1
    assert worker.cache.is_leck_bundle_installed(ckey) is True


def test_prune_lru_size_weighted_hysteresis_and_ephemeral_hygiene(tmp_path: Path) -> None:
    """Giant unused Cut blobs must be evicted before older small foundation lemmas; stale ephemeral dirs cleaned."""
    import os
    import time

    cache = SharedLocalCache(
        tmp_path / "cache",
        max_gb=0.5,
        low_watermark_ratio=0.50,
        protect_age_s=60.0,
        ephemeral_max_age_s=120.0,
        ephemeral_sweep_interval_s=0.0,
        unreferenced_leck_grace_s=1200.0,
    )
    # Override max_bytes to 10 MiB for fast deterministic test (low watermark = 5 MiB)
    cache.max_bytes = 10 * 1024 * 1024
    now = time.time()

    # 1. Old small foundation lemma (200 KiB, 2 days old -> score ~ 172,800)
    small_old = cache.put_bytes(ArtifactKind.OLEAN, "a" * 64, b"x" * (200 * 1024))
    os.utime(small_old, (now - 2 * 86400, now - 2 * 86400))

    # 2. Giant Cut leaf (6 MiB, 10 hours old -> score ~ 36,000 * 6 = 216,000 > small_old!)
    giant_cut = cache.put_bytes(ArtifactKind.OLEAN, "b" * 64, b"y" * (6 * 1024 * 1024))
    os.utime(giant_cut, (now - 36000, now - 36000))

    # 3. Unreferenced Leck object from a rejected job (5 MiB, 2h old -> 10x tier mult -> score 360,000 > small_old!)
    unreferenced_obj = cache.leck_objects_dir / ("c" * 64)
    unreferenced_obj.write_bytes(b"z" * (5 * 1024 * 1024))
    os.utime(unreferenced_obj, (now - 7200, now - 7200))

    # 4. Hot recent file (1 MiB, 10s old < protect_age_s=60s -> protected)
    hot_recent = cache.put_bytes(ArtifactKind.OLEAN, "d" * 64, b"h" * (1 * 1024 * 1024))
    os.utime(hot_recent, (now - 10, now - 10))

    # 5. Stale ephemeral files in leck/queries, leck/staging, leck/locks + fresh query file
    q_dir = cache.leck_queries_dir / "records"
    q_dir.mkdir(parents=True, exist_ok=True)
    stale_q = q_dir / "old.query"
    stale_q.write_bytes(b"q" * 1024)
    os.utime(stale_q, (now - 600, now - 600))
    fresh_q = q_dir / "fresh.query"
    fresh_q.write_bytes(b"f" * 1024)

    cache.leck_staging_dir.mkdir(parents=True, exist_ok=True)
    stale_stage = cache.leck_staging_dir / "tmp-old"
    stale_stage.mkdir()
    (stale_stage / "a.bin").write_bytes(b"s" * 512)
    os.utime(stale_stage, (now - 600, now - 600))

    cache.leck_locks_dir.mkdir(parents=True, exist_ok=True)
    stale_lock = cache.leck_locks_dir / "dead.lock"
    stale_lock.write_bytes(b"")
    os.utime(stale_lock, (now - 600, now - 600))

    # 6. Redundant .leck.tar.gz whose installed marker already exists (>10m old)
    dup_ck = "e" * 64
    dup_obj = cache.leck_objects_dir / ("f" * 64)
    dup_obj.write_bytes(b"o" * 1024)
    dup_rec = cache.leck_records_dir / f"{'1' * 64}.leck"
    dup_rec.write_bytes(b"{}")
    cache.mark_leck_bundle_installed(dup_ck, [f"objects/{dup_obj.name}", f"records/{dup_rec.name}"])
    dup_tar = cache.put_bytes(ArtifactKind.LECK_RECORD, dup_ck, b"t" * (512 * 1024))
    os.utime(dup_tar, (now - 900, now - 900))

    # 7. Broken installed marker pointing to missing object
    broken_marker = cache.mark_leck_bundle_installed("2" * 64, ["objects/" + "3" * 64])

    # Total persistent before prune: 0.2 + 8 + 3 + 1 + 0.5 = 12.7 MiB > 10 MiB cap; low watermark = 7 MiB
    evicted = cache.prune_lru()
    assert evicted >= 5

    # Ephemeral hygiene verified
    assert not stale_q.exists()
    assert fresh_q.exists()
    assert not stale_stage.exists()
    assert not stale_lock.exists()
    assert not dup_tar.exists()
    assert not broken_marker.exists()

    # Giant Cut leaf & unreferenced Leck blob evicted; small old foundation lemma & hot file survived!
    assert not giant_cut.exists()
    assert not unreferenced_obj.exists()
    assert small_old.exists()
    assert hot_recent.exists()


def test_prune_lru_disk_free_guard_triggers_below_max_bytes(tmp_path: Path, monkeypatch) -> None:
    """When host free disk falls below min_free_gb, cache prunes even if under max_bytes."""
    import os
    import shutil
    import time
    from collections import namedtuple

    cache = SharedLocalCache(
        tmp_path / "cache",
        max_gb=100.0,
        min_free_gb=50.0,
        protect_age_s=60.0,
        ephemeral_sweep_interval_s=0.0,
    )
    now = time.time()
    p1 = cache.put_bytes(ArtifactKind.OLEAN, "a" * 64, b"x" * (2 * 1024 * 1024))
    os.utime(p1, (now - 600, now - 600))

    Usage = namedtuple("Usage", ["total", "used", "free"])
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: Usage(100 * 1024**3, 60 * 1024**3, 40 * 1024**3))

    evicted = cache.prune_lru()
    assert evicted >= 1
    assert not p1.exists()


async def test_worker_remote_leck_fetch_does_not_duplicate_tarball_locally(tmp_path: Path, monkeypatch) -> None:
    """Fetching LECK_RECORD from OSS must unpack into cache/leck/ without keeping a redundant .leck.tar.gz."""
    import asyncio
    from datetime import UTC, datetime, timedelta

    from goldbach_ci.shared.config import WorkerConfig
    from goldbach_ci.shared.protocol import (
        CacheGetResponse,
        JobMetrics,
        PresignedGrant,
        ResourceLimits,
        WorkerLeaseResponse,
    )
    from goldbach_ci.worker.agent import WorkerAgent

    src_store = tmp_path / "leck-src"
    (src_store / "objects").mkdir(parents=True)
    (src_store / "records").mkdir(parents=True)
    obj_bytes = b"remote-leck-delta-payload"
    obj_sha = hashlib.sha256(obj_bytes).hexdigest()
    rec_key = hashlib.sha256(b"remote-rec").hexdigest()
    rec_json = json.dumps(
        {
            "format": 1,
            "module": "Conjectures.CITest.RemoteDep",
            "key": rec_key,
            "object": obj_sha,
            "bytes": len(obj_bytes),
            "dependencies": [],
        }
    ).encode("utf-8")
    (src_store / "objects" / obj_sha).write_bytes(obj_bytes)
    (src_store / "records" / f"{rec_key}.leck").write_bytes(rec_json)
    bundle = export_module_leck_bundle(src_store, "Conjectures.CITest.RemoteDep")
    assert bundle is not None

    cfg = WorkerConfig(
        master_url="http://127.0.0.1:8780",
        worker_jwt="test-token",
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        mock_executor=True,
        cache_fetch_concurrency=4,
    )
    worker = WorkerAgent(cfg)
    worker._base_snapshot_id = "snap-test"

    mod = "Conjectures.CITest.RemoteDep"
    ext_dag = {mod: []}
    ext_hashes = {mod: "2" * 64}
    ext_keys = worker._compute_dag_cache_keys(ext_dag, ext_hashes, "snap-test", cfg.expected_lean_version)
    ckey = ext_keys[mod]
    worker.cache.put_bytes(ArtifactKind.OLEAN, ckey, b"fake-olean")

    async def _noop_report_phase(*_args, **_kwargs) -> None:
        return None

    class _FakeResp:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return CacheGetResponse(
                grants=[
                    PresignedGrant(
                        cache_key=ckey,
                        kind=ArtifactKind.LECK_RECORD,
                        method="GET",
                        url="https://oss.example/fake.leck.tar.gz",
                        expires_at=datetime.now(UTC) + timedelta(minutes=5),
                        sha256=hashlib.sha256(bundle).hexdigest(),
                    )
                ]
            ).model_dump(mode="json")

    class _FakeMasterClient:
        async def post(self, *_args, **_kwargs) -> _FakeResp:
            return _FakeResp()

    async def _fake_download_bytes(_url: str, *, client=None, **_kwargs) -> bytes:
        return bundle

    monkeypatch.setattr(worker, "_report_phase", _noop_report_phase)
    monkeypatch.setattr(worker, "_client", _FakeMasterClient())
    monkeypatch.setattr(worker, "_download_bytes", _fake_download_bytes)

    lease = WorkerLeaseResponse(
        job_id="job_remote_leck_1",
        attempt=1,
        lease_token="lease-tok",
        lease_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        task_id="L-test-remote-leck",
        module="Conjectures.CITest.Sub",
        kind=JobKind.VERIFY_PROOF,
        tier="grh",
        resource_limits=ResourceLimits(
            cpus=4.0,
            memory_mb=8192,
            cache_fetch_timeout_s=60,
            compile_timeout_s=300,
            replay_timeout_s=300,
        ),
        submission_dag={"Conjectures.CITest.Sub": [mod]},
        external_dag=ext_dag,
        external_sources_sha256=ext_hashes,
        remote_cache_enabled=True,
    )

    src_root = tmp_path / "src"
    out_root = tmp_path / "out"
    src_root.mkdir()
    out_root.mkdir()
    err = await worker._prepare_official_deps(
        lease=lease,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        metrics=JobMetrics(file_count=1),
        artifact_paths={},
        new_artifacts=[],
        log_line=lambda _msg: None,
        cancel_event=asyncio.Event(),
        stage_budget=lambda s: float(s),
        is_statement=False,
    )
    assert err is None
    assert worker.cache.is_leck_bundle_installed(ckey) is True
    # Crucial: NO redundant .leck.tar.gz persisted in cache/olean/!
    assert not worker.cache.path_for(ArtifactKind.LECK_RECORD, ckey).exists()


def test_sample_storage_breakdown_splits_tiers_and_excludes_hardlinks(tmp_path: Path, monkeypatch) -> None:
    """Storage telemetry splits <50MB vs >=50MB pools, ephemeral leck dirs, and excludes hardlinks in work_dir."""
    import os

    from goldbach_ci.worker import sysinfo as sysinfo_mod

    # Lower threshold to 10 KiB and scale _GIB to 1 KiB so the test runs fast with exact 2-decimal precision
    monkeypatch.setattr(sysinfo_mod, "_LARGE_CACHE_THRESHOLD_BYTES", 10 * 1024)
    monkeypatch.setattr(sysinfo_mod, "_GIB", 1024.0)

    cache_dir = tmp_path / "cache"
    work_dir = tmp_path / "work"
    (cache_dir / "olean").mkdir(parents=True)
    (cache_dir / "leck" / "objects").mkdir(parents=True)
    (cache_dir / "leck" / "records").mkdir(parents=True)
    (cache_dir / "leck" / "queries").mkdir(parents=True)
    (work_dir / "job-1").mkdir(parents=True)

    small_olean = cache_dir / "olean" / "small.olean"
    small_olean.write_bytes(b"s" * 4096)  # 4 KiB (< 10 KiB)
    large_olean = cache_dir / "olean" / "large.olean"
    large_olean.write_bytes(b"L" * (20 * 1024))  # 20 KiB (>= 10 KiB)
    large_obj = cache_dir / "leck" / "objects" / "obj1"
    large_obj.write_bytes(b"O" * (16 * 1024))  # 16 KiB (>= 10 KiB)
    small_rec = cache_dir / "leck" / "records" / "r1.leck"
    small_rec.write_bytes(b"r" * 2048)  # 2 KiB (< 10 KiB)
    eph_query = cache_dir / "leck" / "queries" / "q1.json"
    eph_query.write_bytes(b"q" * 8192)  # 8 KiB ephemeral

    # Hardlink large_olean into work_dir (should NOT be counted in work_used_gb!)
    os.link(large_olean, work_dir / "job-1" / "linked.olean")
    # Independent file in work_dir (SHOULD be counted)
    (work_dir / "job-1" / "fresh.olean").write_bytes(b"w" * (12 * 1024))

    bd = sysinfo_mod.sample_storage_breakdown(cache_dir, work_dir, ttl_s=60.0)
    assert bd["cache_small_files"] == 2
    assert bd["cache_large_files"] == 2
    assert bd["cache_small_gb"] == 6.0
    assert bd["cache_large_gb"] == 36.0
    assert bd["cache_ephemeral_gb"] == 8.0
    assert bd["work_used_gb"] == 12.0
    assert bd["cache_total_gb"] == 50.0

    # Shared snapshot file exists and is reused within ttl_s
    snap_file = cache_dir / ".storage_telemetry.json"
    assert snap_file.is_file()
    (work_dir / "job-1" / "fresh2.olean").write_bytes(b"x" * (64 * 1024))
    bd_cached = sysinfo_mod.sample_storage_breakdown(cache_dir, work_dir, ttl_s=60.0)
    assert bd_cached["work_used_gb"] == bd["work_used_gb"]


def test_pending_upload_pin_blocks_lru_and_emergency_eviction_until_unpinned(tmp_path: Path) -> None:
    """Artifacts pinned for OSS upload cannot be evicted by prune_lru()—even past protect_age or under disk pressure."""
    import os
    import time

    cache = SharedLocalCache(
        tmp_path / "cache",
        max_gb=0.5,
        low_watermark_ratio=0.5,
        protect_age_s=60.0,
        pending_upload_orphan_ttl_s=3600.0,
    )
    # Set tiny byte ceiling (10 KiB) & huge min_free_bytes (emergency deficit!) to force aggressive eviction
    cache.max_bytes = 10 * 1024
    cache.min_free_bytes = 10**18  # guaranteed emergency disk_deficit > 0

    pinned_ck = "a" * 64
    unpinned_ck = "b" * 64
    p_pinned = cache.put_bytes(ArtifactKind.OLEAN, pinned_ck, b"P" * (20 * 1024))
    p_unpinned = cache.put_bytes(ArtifactKind.OLEAN, unpinned_ck, b"U" * (20 * 1024))
    leck_obj = cache.leck_objects_dir / ("c" * 64)
    leck_obj.write_bytes(b"O" * (20 * 1024))

    # Backdate all files by 2 hours (well past protect_age_s=60s)
    old_ts = time.time() - 7200.0
    for p in (p_pinned, p_unpinned, leck_obj):
        os.utime(p, (old_ts, old_ts))

    cache.pin_pending_upload(pinned_ck, ArtifactKind.OLEAN)
    cache.pin_pending_upload(pinned_ck, ArtifactKind.LECK_RECORD, leck_files=[f"objects/{'c' * 64}"])

    evicted = cache.prune_lru()
    assert evicted >= 1
    assert not p_unpinned.exists()
    # Both pinned .olean and pinned leck object MUST survive even emergency disk_deficit eviction!
    assert p_pinned.is_file()
    assert leck_obj.is_file()

    # Once confirmed uploaded to OSS and unpinned, normal LRU eviction can reclaim them
    cache.unpin_pending_upload(pinned_ck, ArtifactKind.OLEAN)
    cache.unpin_pending_upload(pinned_ck, ArtifactKind.LECK_RECORD)
    evicted2 = cache.prune_lru()
    assert evicted2 >= 2
    assert not p_pinned.exists()
    assert not leck_obj.exists()


def test_pending_upload_orphan_reaping_respects_live_pid(tmp_path: Path, monkeypatch) -> None:
    """Orphan markers from dead workers are reaped after TTL, while live workers stay protected indefinitely."""
    import json as _json
    import time

    from goldbach_ci.worker import cache as cache_mod

    cache = SharedLocalCache(tmp_path / "cache", max_gb=0.5, pending_upload_orphan_ttl_s=60.0)
    live_ck = "1" * 64
    dead_ck = "2" * 64
    live_pin = cache.pending_upload_path(live_ck, ArtifactKind.OLEAN)
    dead_pin = cache.pending_upload_path(dead_ck, ArtifactKind.OLEAN)

    old_created = time.time() - 7200.0
    live_pin.write_text(
        _json.dumps({"cache_key": live_ck, "kind": "olean", "pid": 11111, "created_at": old_created}),
        encoding="utf-8",
    )
    dead_pin.write_text(
        _json.dumps({"cache_key": dead_ck, "kind": "olean", "pid": 22222, "created_at": old_created}),
        encoding="utf-8",
    )
    monkeypatch.setattr(cache_mod, "_pid_alive", lambda pid: pid == 11111)

    pinned_oleans, _ = cache._collect_pinned_upload_paths(time.time())
    assert f"{live_ck}.olean" in pinned_oleans
    assert f"{dead_ck}.olean" not in pinned_oleans
    assert live_pin.is_file()
    assert not dead_pin.exists()


async def test_upload_cache_grants_retries_and_only_unpins_after_confirmed(tmp_path: Path, monkeypatch) -> None:
    """Worker retries transient 503 PUTs, unpins only after /cache-uploaded 200 OK, and keeps pin on failure."""
    from types import SimpleNamespace

    from goldbach_ci.shared.config import WorkerConfig
    from goldbach_ci.worker.agent import WorkerAgent

    cfg = WorkerConfig(
        master_url="http://127.0.0.1:8780",
        worker_jwt="tok",
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        mock_executor=True,
        cache_fetch_concurrency=2,
    )
    worker = WorkerAgent(cfg)
    ck_ok = "a" * 64
    ck_fail = "b" * 64
    p_ok = worker.cache.put_bytes(ArtifactKind.OLEAN, ck_ok, b"good-olean")
    p_fail = worker.cache.put_bytes(ArtifactKind.OLEAN, ck_fail, b"fail-olean")
    worker.cache.pin_pending_upload(ck_ok, ArtifactKind.OLEAN)
    worker.cache.pin_pending_upload(ck_fail, ArtifactKind.OLEAN)

    put_counts = {ck_ok: 0, ck_fail: 0}
    confirmed_keys: list[str] = []

    class _FakeResp:
        def __init__(self, status_code: int) -> None:
            self.status_code = status_code

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

        def json(self) -> dict:
            return {"failed": []}

    class _FakeExtClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

        async def put(self, url: str, *, content, headers):
            async for _ in content:
                pass
            if ck_ok in url:
                put_counts[ck_ok] += 1
                # First attempt returns transient 503, second succeeds 200
                return _FakeResp(503 if put_counts[ck_ok] == 1 else 200)
            put_counts[ck_fail] += 1
            return _FakeResp(503)

    class _FakeMasterClient:
        async def post(self, path: str, *, json, headers, timeout=60.0):
            for item in json["uploaded"]:
                confirmed_keys.append(item["cache_key"])
            return _FakeResp(200)

    monkeypatch.setattr(worker, "_make_external_http_client", lambda **_kw: _FakeExtClient())
    monkeypatch.setattr(worker, "_client", _FakeMasterClient())

    async def _fast_sleep(_s: float) -> None:
        return None

    import asyncio as _asyncio

    monkeypatch.setattr(_asyncio, "sleep", _fast_sleep)

    grants = [
        SimpleNamespace(cache_key=ck_ok, kind=ArtifactKind.OLEAN, url=f"https://oss.example/{ck_ok}", headers={}),
        SimpleNamespace(cache_key=ck_fail, kind=ArtifactKind.OLEAN, url=f"https://oss.example/{ck_fail}", headers={}),
    ]
    await worker._upload_cache_grants(
        "job_retry_1",
        "lease-tok",
        grants,
        {(ck_ok, ArtifactKind.OLEAN): p_ok, (ck_fail, ArtifactKind.OLEAN): p_fail},
        {(ck_ok, ArtifactKind.OLEAN): "Mod.Ok", (ck_fail, ArtifactKind.OLEAN): "Mod.Fail"},
    )
    assert put_counts[ck_ok] == 2
    assert put_counts[ck_fail] == 3
    assert confirmed_keys == [ck_ok]
    # Confirmed upload was unpinned; failed upload stays pinned!
    assert not worker.cache.pending_upload_path(ck_ok, ArtifactKind.OLEAN).exists()
    assert worker.cache.pending_upload_path(ck_fail, ArtifactKind.OLEAN).is_file()


def test_leck_query_objects_and_verified_leck_cache_survive_multi_hour_replay(tmp_path: Path) -> None:
    """Default 24h ephemeral TTL protects long `leck match` goal objects, and verified Leck cache outranks .olean."""
    import os
    import time

    cache = SharedLocalCache(
        tmp_path / "cache",
        max_gb=0.5,
        low_watermark_ratio=0.85,
        protect_age_s=60.0,
        ephemeral_sweep_interval_s=0.0,
    )
    cache.max_bytes = 6 * 1024 * 1024  # 6 MiB cap -> 5.1 MiB low watermark
    now = time.time()
    four_hours_ago = now - (4 * 3600.0)
    thirty_hours_ago = now - (30 * 3600.0)

    # 1. Goal object created 4h ago during a long `leck match` MUST NOT be deleted (default TTL = 24h)
    q_obj_dir = cache.leck_queries_dir / "objects"
    q_obj_dir.mkdir(parents=True, exist_ok=True)
    active_goal_obj = q_obj_dir / ("a" * 64)
    active_goal_obj.write_bytes(b"g" * 4096)
    os.utime(active_goal_obj, (four_hours_ago, four_hours_ago))

    # 30h old query object IS cleaned
    old_goal_obj = q_obj_dir / ("f" * 64)
    old_goal_obj.write_bytes(b"o" * 4096)
    os.utime(old_goal_obj, (thirty_hours_ago, thirty_hours_ago))

    # 2. In-flight unreferenced Leck object written 4h ago (< 12h grace) MUST NOT be evicted by normal LRU
    inflight_obj = cache.leck_objects_dir / ("b" * 64)
    inflight_obj.write_bytes(b"i" * (2 * 1024 * 1024))
    os.utime(inflight_obj, (four_hours_ago, four_hours_ago))

    # 3. Equal-size, equal-age (4h old) installed Leck object vs raw .olean -> .olean MUST be evicted first!
    installed_ck = "c" * 64
    installed_obj_rel = f"objects/{'d' * 64}"
    installed_obj = cache.leck_dir / installed_obj_rel
    installed_obj.write_bytes(b"L" * (3 * 1024 * 1024))
    os.utime(installed_obj, (four_hours_ago, four_hours_ago))
    cache.mark_leck_bundle_installed(installed_ck, [installed_obj_rel])

    raw_olean = cache.put_bytes(ArtifactKind.OLEAN, "e" * 64, b"O" * (3 * 1024 * 1024))
    os.utime(raw_olean, (four_hours_ago, four_hours_ago))

    # Total = 2 + 3 + 3 = 8 MiB > 6 MiB cap -> evict down to <= 3 MiB; raw_olean evicted first!
    cache.prune_lru(force_ephemeral=True)
    assert active_goal_obj.is_file()
    assert not old_goal_obj.exists()
    assert inflight_obj.is_file()
    assert not raw_olean.exists()
    assert installed_obj.is_file()


def test_first_writer_wins_cache_race_seal(tmp_path: Path) -> None:
    """Parallel workers compiling the same uncached module cannot overwrite each other's cache."""
    from goldbach_ci.shared.config import StorageConfig

    # 1. SharedLocalCache first-writer-wins on both put_bytes and put_from_file
    cache = SharedLocalCache(tmp_path / "local-cache")
    ck = "a" * 64
    p1 = cache.put_bytes(ArtifactKind.OLEAN, ck, b"worker-A-olean")
    p2 = cache.put_bytes(ArtifactKind.OLEAN, ck, b"worker-B-olean")
    assert p1 == p2
    assert p1.read_bytes() == b"worker-A-olean"

    src_a = tmp_path / "src_a.olean"
    src_b = tmp_path / "src_b.olean"
    src_a.write_bytes(b"file-A")
    src_b.write_bytes(b"file-B")
    ck2 = "b" * 64
    pf1 = cache.put_from_file(ArtifactKind.OLEAN, ck2, src_a)
    pf2 = cache.put_from_file(ArtifactKind.OLEAN, ck2, src_b)
    assert pf1 == pf2
    assert pf1.read_bytes() == b"file-A"

    # 2. SQLite cache_objects first-writer-wins while available, allows re-register after eviction
    store = MasterStore(tmp_path / "master.sqlite", tmp_path / "logs")
    store.register_cache_objects(
        [
            {
                "cache_key": ck,
                "kind": ArtifactKind.OLEAN,
                "module": "Conjectures.Race.Mod",
                "base_snapshot_id": "snap1",
                "storage_key": "artifacts/Conjectures/Race/Mod/a.olean.zst",
                "size_bytes": 100,
                "sha256": "1" * 64,
                "compression": "zstd:4",
            }
        ]
    )
    # Second racing worker tries to overwrite an already-available cache entry -> MUST be ignored
    store.register_cache_objects(
        [
            {
                "cache_key": ck,
                "kind": ArtifactKind.OLEAN,
                "module": "Conjectures.Race.Mod",
                "base_snapshot_id": "snap1",
                "storage_key": "artifacts/Conjectures/Race/Mod/b.olean.zst",
                "size_bytes": 200,
                "sha256": "2" * 64,
                "compression": "zstd:4",
            }
        ]
    )
    row = store.lookup_cache_object(ck, ArtifactKind.OLEAN)
    assert row is not None
    assert row["sha256"] == "1" * 64
    assert row["size_bytes"] == 100

    # After explicit eviction, re-registering MUST succeed
    store._conn.execute("UPDATE cache_objects SET status = 'evicted' WHERE cache_key = ?", (ck,))
    store._conn.commit()
    store.register_cache_object(
        cache_key=ck,
        kind=ArtifactKind.OLEAN,
        module="Conjectures.Race.Mod",
        base_snapshot_id="snap1",
        storage_key="artifacts/Conjectures/Race/Mod/c.olean.zst",
        size_bytes=300,
        sha256="3" * 64,
        compression="zstd:4",
    )
    row2 = store.lookup_cache_object(ck, ArtifactKind.OLEAN)
    assert row2 is not None
    assert row2["sha256"] == "3" * 64

    # 3. MasterRuntime in-flight upload grant deduplication
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master2.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="admin-tok",
        web_token="web-tok-1234",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.ensure_runtime_secrets()
    cfg.cache.remote_sync = True
    store2 = MasterStore(Path(cfg.db_path), Path(cfg.logs_dir))
    storage = LocalStorage(Path(cfg.storage.local_dir), cfg.public_url, cfg.jwt_secret)
    repo = ProofRepoManager(cfg.github_sync)
    runtime = MasterRuntime(cfg, store2, storage, repo)

    art = ArtifactDescriptor(
        cache_key="c" * 64,
        kind=ArtifactKind.OLEAN,
        module="Conjectures.Race.Mod",
        size_bytes=512,
        sha256="4" * 64,
        compression="zstd:4",
    )
    job_row = {"job_id": "j1", "kind": JobKind.VERIFY_PROOF.value, "module": "Conjectures.Race.Mod"}
    grants_a = runtime.issue_upload_grants_for_result(
        job_row=job_row, verdict=Verdict.ACCEPTED, artifacts=[art], trust=TrustLevel.TRUSTED
    )
    assert len(grants_a) == 1
    # Second racing worker finishing before Worker A completes upload gets NO duplicate grant
    grants_b = runtime.issue_upload_grants_for_result(
        job_row={**job_row, "job_id": "j2"}, verdict=Verdict.ACCEPTED, artifacts=[art], trust=TrustLevel.TRUSTED
    )
    assert grants_b == []
    # Once released (e.g., if upload failed without registering), grant can be re-issued
    runtime.release_inflight_uploads([(art.cache_key, art.kind)])
    grants_c = runtime.issue_upload_grants_for_result(
        job_row={**job_row, "job_id": "j3"}, verdict=Verdict.ACCEPTED, artifacts=[art], trust=TrustLevel.TRUSTED
    )
    assert len(grants_c) == 1
    store.close()
    store2.close()




