"""Split olean persistence, bounded wire transport and accepted-only publication regressions."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import runpy
import sqlite3
import struct
import threading
from compression import zstd
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.shared import hashing
from goldbach_ci.shared.config import CacheConfig, MasterConfig, StorageConfig, WorkerConfig
from goldbach_ci.shared.hashing import (
    OLEAN_SPLIT_COMPRESSION,
    OLEAN_SPLIT_MAGIC,
    OLEAN_SPLIT_NAMES,
    OleanPartDigest,
    decode_olean_file,
    olean_part_paths,
    pack_olean_bundle,
    sha256_bytes,
    sha256_file,
    unpack_olean_bundle,
)
from goldbach_ci.shared.protocol import (
    ArtifactDescriptor,
    ArtifactKind,
    CacheGetRequest,
    CacheKeyQuery,
    JobKind,
    JobMetrics,
    JobResultRequest,
    PresignedGrant,
    ResourceLimits,
    TrustLevel,
    Verdict,
    WorkerLeaseResponse,
)
from goldbach_ci.worker import agent as agent_module
from goldbach_ci.worker import cache as cache_module
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.cache import SharedLocalCache
from goldbach_ci.worker.leck_runner import LeckOutcome


def _write_parts(path: Path, tag: bytes = b"accepted") -> list[bytes]:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = [b"olean-" + tag, b"server-" + tag, b"private-" + tag]
    for suffix, payload in zip(("", ".server", ".private"), data, strict=True):
        Path(str(path) + suffix).write_bytes(payload)
    return data


def _read_parts(path: Path) -> list[bytes]:
    return [part.read_bytes() for part in olean_part_paths(path)]


def _worker(tmp_path: Path, client: httpx2.AsyncClient | None = None, *, level: int = 0) -> WorkerAgent:
    return WorkerAgent(
        WorkerConfig(
            master_url=str(client.base_url).rstrip("/") if client is not None else "http://master.local",
            work_dir=str(tmp_path / "work"),
            cache_dir=str(tmp_path / "cache"),
            base_dir=str(tmp_path / "base"),
            goal_env_dir=str(tmp_path / "goal"),
            mock_executor=True,
            olean_zstd_level=level,
        ),
        http_client=client,
    )


def _lease(**overrides) -> WorkerLeaseResponse:
    values = dict(
        job_id="job-split",
        attempt=1,
        kind=JobKind.VERIFY_PROOF,
        task_id="task-split",
        tier="standard",
        lease_token="lease-token",
        lease_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        module="Conjectures.Split.Target",
        entry_file="lean/Conjectures/Split/Target.lean",
        submission_dag={"Conjectures.Split.Target": []},
        bundle_get_url="http://master.local/bundle",
        frozen_statement="True",
        precompiled=True,
        resource_limits=ResourceLimits(cpus=2, memory_mb=2048, compile_timeout_s=60, replay_timeout_s=60),
    )
    values.update(overrides)
    return WorkerLeaseResponse(**values)


def test_split_local_publication_copy_and_legacy_upgrade(tmp_path: Path, monkeypatch) -> None:
    src = tmp_path / "src" / "Mod.olean"
    data = _write_parts(src)
    cache = SharedLocalCache(tmp_path / "cache")
    key = "a" * 64
    stored = cache.put_bytes(ArtifactKind.OLEAN, key, data[0])
    cache.put_olean_sha256(key, sha256_bytes(data[0]), len(data[0]))
    cache.put_from_file(ArtifactKind.OLEAN, key, src)
    assert _read_parts(stored) == data
    assert Path(str(stored) + ".split").is_file()
    assert not cache.olean_hash_path(key).exists()

    dst = tmp_path / "out" / "Mod.olean"
    cache.link_or_copy(stored, dst)
    assert _read_parts(dst) == data

    def cross_device(*args, **kwargs):
        raise OSError(errno.EXDEV, "forced copy fallback")

    monkeypatch.setattr(cache_module.os, "link", cross_device)
    copied = cache.put_from_file(ArtifactKind.OLEAN, "b" * 64, src)
    cache.link_or_copy(copied, dst)
    assert _read_parts(copied) == data
    assert _read_parts(dst) == data

    legacy = tmp_path / "legacy.olean"
    legacy.write_bytes(b"legacy-single")
    cache.link_or_copy(legacy, dst)
    assert _read_parts(dst) == [b"legacy-single"]
    assert all(not Path(str(dst) + suffix).exists() for suffix in (".server", ".private", ".split"))


@pytest.mark.parametrize("missing", [(".server",), (".private",), (".server", ".private")])
def test_incomplete_split_is_a_miss_and_retry_repairs_it(tmp_path: Path, missing) -> None:
    src = tmp_path / "Mod.olean"
    data = _write_parts(src)
    cache = SharedLocalCache(tmp_path / "cache")
    key = "a" * 64
    stored = cache.put_from_file(ArtifactKind.OLEAN, key, src)
    for suffix in missing:
        Path(str(stored) + suffix).unlink()
    assert cache.get(ArtifactKind.OLEAN, key) is None
    cache.put_from_file(ArtifactKind.OLEAN, key, src)
    assert _read_parts(stored) == data


def test_partial_input_and_symlinks_cannot_be_cached(tmp_path: Path) -> None:
    src = tmp_path / "Mod.olean"
    src.write_bytes(b"primary")
    Path(str(src) + ".server").write_bytes(b"server")
    cache = SharedLocalCache(tmp_path / "cache")
    with pytest.raises(OSError):
        cache.put_from_file(ArtifactKind.OLEAN, "a" * 64, src)
    Path(str(src) + ".private").symlink_to(src)
    with pytest.raises(OSError):
        cache.put_from_file(ArtifactKind.OLEAN, "a" * 64, src)
    assert cache.get(ArtifactKind.OLEAN, "a" * 64) is None


def test_primary_is_published_last_and_partial_failure_is_retryable(tmp_path: Path, monkeypatch) -> None:
    src = tmp_path / "Mod.olean"
    data = _write_parts(src)
    cache = SharedLocalCache(tmp_path / "cache")
    stored = cache.path_for(ArtifactKind.OLEAN, "a" * 64)
    real_replace = os.replace
    fail_private = True

    def replace(source, destination):
        destination = Path(destination)
        if destination == Path(str(stored) + ".private") and fail_private:
            raise OSError("injected companion publication failure")
        if destination == stored:
            assert not stored.exists()
            assert Path(str(stored) + ".server").is_file()
            assert Path(str(stored) + ".private").is_file()
        return real_replace(source, destination)

    monkeypatch.setattr(cache_module.os, "replace", replace)
    with pytest.raises(OSError):
        cache.put_from_file(ArtifactKind.OLEAN, "a" * 64, src)
    assert all(not Path(str(stored) + suffix).exists() for suffix in ("", ".server", ".private", ".split"))
    fail_private = False
    cache.put_from_file(ArtifactKind.OLEAN, "a" * 64, src)
    assert _read_parts(stored) == data


def test_concurrent_cache_instances_publish_one_complete_generation(tmp_path: Path) -> None:
    sources = [tmp_path / "one" / "Mod.olean", tmp_path / "two" / "Mod.olean"]
    generations = [_write_parts(sources[0], b"one"), _write_parts(sources[1], b"two")]
    caches = [SharedLocalCache(tmp_path / "cache"), SharedLocalCache(tmp_path / "cache")]
    barrier = threading.Barrier(2)

    def publish(index: int) -> Path:
        barrier.wait(timeout=10)
        return caches[index].put_from_file(ArtifactKind.OLEAN, "a" * 64, sources[index])

    with ThreadPoolExecutor(max_workers=2) as pool:
        paths = list(pool.map(publish, (0, 1)))
    assert paths[0] == paths[1]
    assert _read_parts(paths[0]) in generations


def test_prune_removes_interrupted_olean_staging(tmp_path: Path) -> None:
    cache = SharedLocalCache(tmp_path / "cache")
    abandoned = cache.olean_dir / ".olean-publish-interrupted"
    _write_parts(abandoned / "module.olean")
    source = tmp_path / "Mod.olean"
    expected = _write_parts(source)
    cached = cache.put_from_file(ArtifactKind.OLEAN, "a" * 64, source)
    cache.prune_lru(force_ephemeral=True)
    assert not abandoned.exists()
    assert _read_parts(cached) == expected


def test_prewarm_registration_preserves_compression_and_available_first_writer(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parents[1] / "tools" / "prewarm_cache.py"
    register = runpy.run_path(str(script))["register_olean_in_db"]
    database = tmp_path / "cache.sqlite"
    with sqlite3.connect(database) as connection:
        connection.execute("""
            CREATE TABLE cache_objects (
                cache_key TEXT, kind TEXT, module TEXT, base_snapshot_id TEXT,
                storage_key TEXT, size_bytes INTEGER, sha256 TEXT, compression TEXT,
                status TEXT, created_at TEXT, PRIMARY KEY (cache_key, kind)
            )
        """)
    first = dict(
        cache_key="a" * 64, module="Conjectures.Split.Dep",
        storage_key="artifacts/dep.olean.prewarm-first", size_bytes=123,
        sha256="1" * 64, compression=OLEAN_SPLIT_COMPRESSION,
    )
    register(database, **first)
    competitor = dict(
        first, storage_key="artifacts/dep.olean.prewarm-other", size_bytes=456,
        sha256="2" * 64, compression="",
    )
    register(database, **competitor)
    with sqlite3.connect(database) as connection:
        record = connection.execute(
            "SELECT storage_key, size_bytes, sha256, compression, status FROM cache_objects"
        ).fetchone()
        assert record == (first["storage_key"], 123, first["sha256"], OLEAN_SPLIT_COMPRESSION, "available")
        connection.execute("UPDATE cache_objects SET status='missing'")
    register(database, **competitor)
    with sqlite3.connect(database) as connection:
        record = connection.execute(
            "SELECT storage_key, size_bytes, sha256, compression, status FROM cache_objects"
        ).fetchone()
        assert record == (competitor["storage_key"], 456, competitor["sha256"], "", "available")


def test_lru_pin_size_accounting_and_explicit_eviction_keep_pairs(tmp_path: Path) -> None:
    src = tmp_path / "Mod.olean"
    data = _write_parts(src)
    cache = SharedLocalCache(tmp_path / "cache", protect_age_s=0)
    key = "a" * 64
    stored = cache.put_from_file(ArtifactKind.OLEAN, key, src)
    cache.put_olean_sha256(key, sha256_bytes(data[0]), len(data[0]))
    cache.max_bytes = len(data[0]) + 1
    cache.pin_pending_upload(key, ArtifactKind.OLEAN)
    cache.prune_lru()
    assert _read_parts(stored) == data
    cache.unpin_pending_upload(key, ArtifactKind.OLEAN)
    cache.prune_lru()
    assert all(not Path(str(stored) + suffix).exists() for suffix in ("", ".server", ".private", ".split"))
    assert not cache.olean_hash_path(key).exists()
    cache.put_from_file(ArtifactKind.OLEAN, key, src)
    cache.evict_keys([key])
    assert all(not Path(str(stored) + suffix).exists() for suffix in ("", ".server", ".private", ".split"))


@pytest.mark.parametrize("level", [0, 4])
def test_split_wire_and_primary_sidecar_have_distinct_digests(tmp_path: Path, level: int) -> None:
    src = tmp_path / "Mod.olean"
    data = _write_parts(src)
    cache = SharedLocalCache(tmp_path / "cache")
    key = "a" * 64
    stored = cache.put_from_file(ArtifactKind.OLEAN, key, src)
    upload, wire_size, wire_sha, _, compression = cache.stage_olean_for_upload(
        stored, key, tmp_path / "upload", level=level
    )
    assert compression == OLEAN_SPLIT_COMPRESSION
    assert (wire_size, wire_sha) == (upload.stat().st_size, sha256_file(upload))
    assert wire_sha != sha256_bytes(data[0])
    decoded = tmp_path / "received" / "Mod.olean"
    primary_size, primary_sha = decode_olean_file(upload, decoded, compression=compression)
    assert _read_parts(decoded) == data
    assert (primary_size, primary_sha) == (len(data[0]), sha256_bytes(data[0]))
    cache.put_olean_sha256(key, primary_sha, primary_size)
    assert json.loads(cache.olean_hash_path(key).read_text()) == {"sha256": primary_sha, "size": primary_size}


@pytest.mark.parametrize("damage", ["name", "order", "missing", "duplicate", "truncated", "trailing", "oversize"])
def test_bundle_rejects_malformed_members_before_primary_publication(tmp_path: Path, damage: str) -> None:
    src = tmp_path / "Mod.olean"
    _write_parts(src)
    wire = tmp_path / "bundle"
    pack_olean_bundle(src, wire)
    payload = wire.read_bytes()
    entries = [(name, b"payload") for name in OLEAN_SPLIT_NAMES]
    if damage == "name":
        entries[0] = (b"/odule.olean", b"payload")
    elif damage == "order":
        entries[0], entries[1] = entries[1], entries[0]
    elif damage == "missing":
        entries.pop()
    elif damage == "duplicate":
        entries[1] = entries[0]
    elif damage == "truncated":
        payload = payload[:-1]
    elif damage == "trailing":
        payload += b"extra"
    else:
        payload = OLEAN_SPLIT_MAGIC + OLEAN_SPLIT_NAMES[0] + b"\x00" + struct.pack(">Q", hashing.OLEAN_MAX_BYTES + 1)
    if damage in {"name", "order", "missing", "duplicate"}:
        payload = OLEAN_SPLIT_MAGIC + b"".join(
            name + b"\x00" + struct.pack(">Q", len(content)) + content for name, content in entries
        )
    wire.write_bytes(payload)
    dst = tmp_path / "out" / "Mod.olean"
    with pytest.raises(ValueError):
        unpack_olean_bundle(wire, dst)
    assert not dst.exists()
    assert not Path(str(dst) + ".server").exists()
    assert not Path(str(dst) + ".private").exists()


def test_legacy_raw_zstd_limits_and_split_metadata(tmp_path: Path, monkeypatch) -> None:
    src = tmp_path / "Mod.olean"
    _write_parts(src)
    bundle = tmp_path / "bundle"
    pack_olean_bundle(src, bundle)
    dst = tmp_path / "out.olean"
    with pytest.raises(ValueError, match="compression metadata"):
        decode_olean_file(bundle, dst)
    legacy = b"legacy-primary"
    raw = tmp_path / "raw"
    raw.write_bytes(legacy)
    compressed = tmp_path / "compressed"
    compressed.write_bytes(zstd.compress(legacy))
    assert decode_olean_file(raw, dst) == (len(legacy), sha256_bytes(legacy))
    assert decode_olean_file(compressed, dst) == (len(legacy), sha256_bytes(legacy))
    assert decode_olean_file(compressed, dst, compression="zstd") == (len(legacy), sha256_bytes(legacy))
    assert decode_olean_file(compressed, dst, compression="zstd:4") == (len(legacy), sha256_bytes(legacy))
    dst.unlink()
    monkeypatch.setattr(hashing, "OLEAN_MAX_BYTES", len(legacy) - 1)
    for wire in (raw, compressed):
        with pytest.raises(ValueError, match="size limit"):
            decode_olean_file(wire, dst)
        assert not dst.exists()
    with pytest.raises(ValueError, match="size limit"):
        unpack_olean_bundle(bundle, dst)


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", ["none", "sha", "size", "evict_local", "evict_remote"])
async def test_dependency_fetch_preserves_split_and_checks_wire_metadata(tmp_path: Path, monkeypatch, damage: str) -> None:
    src = tmp_path / "source" / "Mod.olean"
    data = _write_parts(src)
    wire = tmp_path / "wire"
    wire_size, wire_sha, _ = pack_olean_bundle(src, wire)
    lease = _lease(
        external_dag={"Conjectures.Split.Dep": []},
        external_sources_sha256={"Conjectures.Split.Dep": "1" * 64},
        remote_cache_enabled=True,
    )
    cache_key = "a" * 64

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return httpx2.Response(200, json={"grants": [{
                "cache_key": cache_key,
                "kind": "olean",
                "method": "GET",
                "url": "http://master.local/api/storage/v1/obj/dep.olean",
                "size_bytes": wire_size + 1 if damage == "size" else wire_size,
                "sha256": "0" * 64 if damage == "sha" else wire_sha,
                "compression": OLEAN_SPLIT_COMPRESSION,
                "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
            }], "missing_sources": []})
        return httpx2.Response(200, content=wire.read_bytes())

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler), base_url="http://master.local") as client:
        worker = _worker(tmp_path / "worker", client)
        monkeypatch.setattr(worker, "_compute_dag_cache_keys", lambda *args: {"Conjectures.Split.Dep": cache_key})
        if damage == "evict_local":
            worker.cache.put_from_file(ArtifactKind.OLEAN, cache_key, src)
        if damage in {"evict_local", "evict_remote"}:
            install = worker.cache.link_or_copy
            evict_before_install = True

            def evict_then_install(source, destination):
                nonlocal evict_before_install
                if evict_before_install and source == worker.cache.path_for(ArtifactKind.OLEAN, cache_key):
                    evict_before_install = False
                    worker.cache.evict_keys([cache_key])
                return install(source, destination)

            monkeypatch.setattr(worker.cache, "link_or_copy", evict_then_install)

        async def no_report(*args, **kwargs):
            return None

        monkeypatch.setattr(worker, "_report_phase", no_report)
        out_root = tmp_path / "job" / "out"
        src_root = tmp_path / "job" / "src"
        out_root.mkdir(parents=True)
        src_root.mkdir()
        try:
            error = await worker._prepare_official_deps(
                lease=lease, src_root=src_root, out_root=out_root, base_olean_dirs=[],
                metrics=JobMetrics(), artifact_paths={}, new_artifacts=[], log_line=lambda line: None,
                cancel_event=asyncio.Event(), stage_budget=float,
            )
            if damage in {"sha", "size"}:
                assert error is not None
                assert error.error_code == "precompiled_dependency_missing"
                assert worker.cache.get(ArtifactKind.OLEAN, cache_key) is None
            else:
                assert error is None
                assert _read_parts(out_root / "Conjectures/Split/Dep.olean") == data
                stored = worker.cache.get(ArtifactKind.OLEAN, cache_key)
                if damage == "evict_remote":
                    assert stored is None
                else:
                    assert stored is not None
                    assert _read_parts(stored) == data
                    assert worker.cache.get_olean_sha256(cache_key, expected_size=len(data[0])) == sha256_bytes(data[0])
        finally:
            await worker.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("audit_verdict,replay_verdict", [
    (Verdict.ACCEPTED, Verdict.ACCEPTED),
    (Verdict.REJECTED, Verdict.ACCEPTED),
    (Verdict.ERROR, Verdict.ACCEPTED),
    (Verdict.ACCEPTED, Verdict.REJECTED),
    (Verdict.ACCEPTED, Verdict.ERROR),
])
async def test_precompiled_submission_cache_requires_audit_and_replay_acceptance(
    tmp_path: Path, monkeypatch, audit_verdict: Verdict, replay_verdict: Verdict,
) -> None:
    worker = _worker(tmp_path / "worker")
    lease = _lease()
    job = tmp_path / "job"
    job.mkdir()
    source_rel = "lean/Conjectures/Split/Target.lean"
    source = b"theorem Conjectures.Split.Target : True := trivial\n"
    data: list[bytes] = []
    replay_calls = 0

    def extract(raw, **kwargs):
        data.extend(_write_parts(kwargs["artifact_root"] / "Conjectures/Split/Target.olean"))
        return {source_rel: source}, []

    async def download(*args, **kwargs):
        return b"bundle"

    async def no_report(*args, **kwargs):
        return None

    async def audit(**kwargs):
        assert worker.cache.get(ArtifactKind.OLEAN, "a" * 64) is None
        return LeckOutcome(audit_verdict)

    async def replay(**kwargs):
        nonlocal replay_calls
        replay_calls += 1
        assert worker.cache.get(ArtifactKind.OLEAN, "a" * 64) is None
        assert kwargs["precompiled"] is True
        return LeckOutcome(replay_verdict)

    monkeypatch.setattr(agent_module, "extract_and_validate_tar_gz", extract)
    monkeypatch.setattr(agent_module, "index_leck_records", lambda *args, **kwargs: {})
    monkeypatch.setattr(agent_module, "export_module_leck_bundle_to_file", lambda *args, **kwargs: None)
    monkeypatch.setattr(worker, "_download_bytes", download)
    monkeypatch.setattr(worker, "_report_phase", no_report)
    monkeypatch.setattr(worker, "_compute_dag_cache_keys", lambda *args: {lease.module: "a" * 64})
    monkeypatch.setattr(worker.leck, "audit_precompiled", audit)
    monkeypatch.setattr(worker.leck, "verify_submission", replay)
    try:
        result, paths = await worker._run_proof_job(lease, job, lambda line: None, asyncio.Event())
        accepted = audit_verdict == replay_verdict == Verdict.ACCEPTED
        assert replay_calls == int(audit_verdict == Verdict.ACCEPTED)
        stored = worker.cache.get(ArtifactKind.OLEAN, "a" * 64)
        if accepted:
            assert result.verdict == Verdict.ACCEPTED
            assert stored is not None and _read_parts(stored) == data
            descriptor = next(art for art in result.new_artifacts if art.kind == ArtifactKind.OLEAN)
            upload = paths[(descriptor.cache_key, descriptor.kind)]
            assert descriptor.compression == OLEAN_SPLIT_COMPRESSION
            assert descriptor.sha256 == sha256_file(upload)
            assert descriptor.size_bytes == upload.stat().st_size
            sidecar = json.loads(worker.cache.olean_hash_path(descriptor.cache_key).read_text())
            assert sidecar["size"] == len(data[0])
            assert sidecar["sha256"] == sha256_bytes(data[0])
        else:
            assert stored is None
            assert result.new_artifacts == []
            assert paths == {}
    finally:
        await worker.close()


@pytest.mark.asyncio
async def test_master_roundtrip_keeps_split_wire_metadata(tmp_path: Path) -> None:
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="z" * 40,
        web_token="web-secret-token-1234",
        admin_token="admin-secret-token",
        tiers={"standard": ResourceLimits(cpus=4, memory_mb=4096, compile_timeout_s=60, replay_timeout_s=60)},
        cache=CacheConfig(remote_sync=True),
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.ensure_runtime_secrets()
    app = create_app(cfg, start_loops=False)
    store: MasterStore = app.state.store

    source = tmp_path / "split" / "Target.olean"
    expected_parts = _write_parts(source)
    raw_olean = expected_parts[0]
    raw_sha = sha256_bytes(raw_olean)
    wire_file = tmp_path / "payload"
    pack_olean_bundle(source, wire_file)
    wire_bytes = wire_file.read_bytes()
    wire_sha = sha256_bytes(wire_bytes)
    ckey = "b" * 64

    # Create a leased job so worker can call /result, /cache-uploaded, and /cache-get
    from goldbach_ci.master.db_schema import utc_now

    store.create_job(
        job_id="job-split-1",
        task_id="T-1",
        kind=JobKind.VERIFY_PROOF,
        tier="standard",
        module="Conjectures.Split.Target",
        entry_file="lean/Conjectures/Split/Target.lean",
        frozen_statement="theorem t : True := trivial",
        statement_sha256="0" * 64,
        statement_imports=[],
        submission_dag={"Conjectures.Split.Target": []},
        external_dag={},
        external_sources_sha256={},
        submitter="tester",
        submitter_github_id=1,
        submitted_at=utc_now(),
        model="m",
        harness="h",
        harness_version="1",
        callback_url=None,
        bundle_key=None,
        bundle_sha256=None,
        file_count=1,
        max_attempts=1,
        target_main_sha="1" * 40,
    )
    leased = store.lease_next_job(worker_id="w-1", tier="standard", base_snapshot_id=None, lease_timeout_s=300)
    assert leased is not None
    lease_token = leased["lease_token"]

    jwt_tok = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="w-1",
        tier="standard",
        trust=TrustLevel.TRUSTED,
    ).jwt
    headers = {"Authorization": f"Bearer {jwt_tok}"}

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Submit the complete split-container descriptor.
        res = await client.post(
            "/api/worker/v1/jobs/job-split-1/result",
            headers=headers,
            json=JobResultRequest(
                lease_token=lease_token,
                verdict=Verdict.ACCEPTED,
                new_artifacts=[
                    ArtifactDescriptor(
                        cache_key=ckey,
                        module="Conjectures.Split.Target",
                        kind=ArtifactKind.OLEAN,
                        size_bytes=len(wire_bytes),
                        sha256=wire_sha,
                        compression=OLEAN_SPLIT_COMPRESSION,
                    )
                ],
            ).model_dump(mode="json"),
        )
        assert res.status_code == 200
        grants = res.json()["upload_grants"]
        assert len(grants) == 1
        assert grants[0]["url"].split("?")[0].endswith(".olean")
        assert grants[0]["compression"] == OLEAN_SPLIT_COMPRESSION

        worker1 = _worker(tmp_path / "w1", client, level=4)
        worker1.cfg.worker_jwt = jwt_tok
        try:
            stored = worker1.cache.put_from_file(ArtifactKind.OLEAN, ckey, source)
            worker1.cache.pin_pending_upload(ckey, ArtifactKind.OLEAN)
            upload_path, upload_size, upload_sha, _, upload_comp = worker1._stage_olean_for_upload(
                stored, ckey, len(raw_olean), raw_sha, None, tmp_path / "upload"
            )
            assert (upload_size, upload_sha, upload_comp) == (len(wire_bytes), wire_sha, OLEAN_SPLIT_COMPRESSION)
            await worker1._upload_cache_grants(
                "job-split-1",
                lease_token,
                [PresignedGrant.model_validate(grant) for grant in grants],
                {(ckey, ArtifactKind.OLEAN): upload_path},
                {(ckey, ArtifactKind.OLEAN): "Conjectures.Split.Target"},
                {(ckey, ArtifactKind.OLEAN): (upload_sha, upload_size)},
                {(ckey, ArtifactKind.OLEAN): upload_comp},
            )
            assert not worker1.cache.pending_upload_path(ckey, ArtifactKind.OLEAN).exists()
        finally:
            await worker1.close()

        # Verify the DB preserves the container metadata and wire size.
        rec = store.lookup_cache_object(ckey, ArtifactKind.OLEAN)
        assert rec is not None
        assert rec["storage_key"].endswith(".olean")
        assert rec["compression"] == OLEAN_SPLIT_COMPRESSION
        assert rec["size_bytes"] == len(wire_bytes)

        # Fetch using a fresh WorkerAgent and verify all three raw files.
        cg_resp = await client.post(
            "/api/worker/v1/jobs/job-split-1/cache-get",
            headers=headers,
            json=CacheGetRequest(
                lease_token=lease_token,
                items=[CacheKeyQuery(module="Conjectures.Split.Target", cache_key=ckey, kind=ArtifactKind.OLEAN)],
            ).model_dump(mode="json"),
        )
        assert cg_resp.status_code == 200
        get_grants = cg_resp.json()["grants"]
        assert len(get_grants) == 1
        assert get_grants[0]["compression"] == OLEAN_SPLIT_COMPRESSION

        wcfg = WorkerConfig(
            master_url="http://testserver",
            work_dir=str(tmp_path / "w2_work"),
            cache_dir=str(tmp_path / "w2_cache"),
            base_dir=str(tmp_path / "w2_base"),
            goal_env_dir=str(tmp_path / "w2_goal"),
            mock_executor=True,
        )
        worker2 = WorkerAgent(wcfg, http_client=client)
        try:
            dst = tmp_path / "fetched.olean"
            w_sz, w_sha, r_sz, r_sha = await worker2._download_olean_to_file(
                get_grants[0]["url"],
                dst,
                compression=get_grants[0]["compression"],
                client=client,
            )
            assert (w_sz, w_sha) == (len(wire_bytes), wire_sha)
            assert (r_sz, r_sha) == (len(raw_olean), raw_sha)
            assert _read_parts(dst) == expected_parts
        finally:
            await worker2.close()
    store.close()


def test_sidecar_recalibrates_after_eviction_and_recreation(tmp_path: Path, monkeypatch) -> None:
    cache = SharedLocalCache(tmp_path / "cache")
    key = "a" * 64
    old = cache.put_bytes(ArtifactKind.OLEAN, key, b"old")
    old_digest = OleanPartDigest.from_path(old, sha256_bytes(b"old"))
    assert old_digest is not None
    installed = tmp_path / "installed.olean"
    cache.link_or_copy(old, installed)
    cache.evict_keys([key])
    current = cache.put_bytes(ArtifactKind.OLEAN, key, b"new")
    cache.put_olean_sha256(key, old_digest.sha256, old_digest.size, digest=old_digest)
    assert cache.get_olean_sha256(key, expected_size=3) == sha256_bytes(b"new")
    assert cache.get_olean_sha256(key, expected_path=installed) is None
    assert cache.get_olean_sha256(key, expected_path=current) == sha256_bytes(b"new")

    current_digest = OleanPartDigest.from_path(current, sha256_bytes(b"new"))
    assert current_digest is not None

    def unexpected_hash(*args, **kwargs):
        raise AssertionError("a matching stat-bound primary digest must be reused")

    monkeypatch.setattr(cache_module, "sha256_file", unexpected_hash)
    cache.put_olean_sha256(key, current_digest.sha256, current_digest.size, digest=current_digest)
    assert cache.get_olean_sha256(key) == sha256_bytes(b"new")


def test_decoder_publication_failure_cleans_group_and_retry_succeeds(tmp_path: Path, monkeypatch) -> None:
    source = tmp_path / "source.olean"
    expected = _write_parts(source)
    wire = tmp_path / "wire"
    pack_olean_bundle(source, wire)
    dst = tmp_path / "decoded.olean"
    real_replace = os.replace
    fail_private = True

    def replace(source, destination):
        destination = Path(destination)
        if destination == Path(str(dst) + ".private") and fail_private:
            raise OSError("injected unpack publication failure")
        if destination == dst:
            assert not dst.exists()
            assert Path(str(dst) + ".server").is_file()
            assert Path(str(dst) + ".private").is_file()
        return real_replace(source, destination)

    monkeypatch.setattr(hashing.os, "replace", replace)
    with pytest.raises(OSError):
        decode_olean_file(wire, dst, compression=OLEAN_SPLIT_COMPRESSION)
    assert all(not Path(str(dst) + suffix).exists() for suffix in ("", ".server", ".private", ".split"))
    fail_private = False
    decode_olean_file(wire, dst, compression=OLEAN_SPLIT_COMPRESSION)
    assert _read_parts(dst) == expected


def test_legacy_decode_replaces_stale_split_companions(tmp_path: Path) -> None:
    dst = tmp_path / "decoded.olean"
    _write_parts(dst)
    Path(str(dst) + ".split").write_bytes(b"1\n")
    wire = tmp_path / "wire"
    wire.write_bytes(b"legacy-single")
    decode_olean_file(wire, dst)
    assert _read_parts(dst) == [b"legacy-single"]
    assert all(not Path(str(dst) + suffix).exists() for suffix in (".server", ".private", ".split"))


@pytest.mark.asyncio
async def test_download_wire_limit_keeps_destination_unpublished(tmp_path: Path, monkeypatch) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, content=b"too-large")

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler), base_url="http://master.local") as client:
        worker = _worker(tmp_path / "worker", client)
        monkeypatch.setattr(agent_module, "OLEAN_SPLIT_MAX_WIRE_BYTES", 4)
        dst = tmp_path / "decoded.olean"
        try:
            with pytest.raises(ValueError, match="wire size limit"):
                await worker._download_olean_to_file("http://master.local/api/storage/v1/obj/large", dst)
            assert not dst.exists()
            assert not list(tmp_path.glob(".olean-wire-*"))
        finally:
            await worker.close()


@pytest.mark.asyncio
async def test_mock_cancellation_before_acceptance_publishes_no_submission(tmp_path: Path, monkeypatch) -> None:
    worker = _worker(tmp_path / "worker")
    lease = _lease(bundle_get_url=None, precompiled=False)
    job = tmp_path / "job"
    job.mkdir()
    cancel = asyncio.Event()

    async def report(lease, phase, *args, **kwargs):
        if phase.value == "replaying":
            cancel.set()

    monkeypatch.setattr(worker, "_report_phase", report)
    try:
        result, paths = await worker._run_mock_job(lease, job, lambda line: None, cancel)
        assert result.verdict == Verdict.ERROR
        assert result.error_code == "cancelled"
        assert not list(worker.cache.olean_dir.glob("*.olean"))
        assert result.new_artifacts == []
        assert paths == {}
    finally:
        await worker.close()


@pytest.mark.asyncio
async def test_upload_confirmation_partial_failure_keeps_pin_for_retry(tmp_path: Path) -> None:
    key = "a" * 64
    confirmation_fails = True

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "PUT":
            return httpx2.Response(200, json={"stored": True})
        return httpx2.Response(200, json={
            "registered": 0 if confirmation_fails else 1,
            "failed": [key] if confirmation_fails else [],
        })

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler), base_url="http://master.local") as client:
        worker = _worker(tmp_path / "worker", client)
        source = tmp_path / "source.olean"
        _write_parts(source)
        cached = worker.cache.put_from_file(ArtifactKind.OLEAN, key, source)
        upload, size, sha, _, compression = worker.cache.stage_olean_for_upload(cached, key, tmp_path / "upload")
        grant = PresignedGrant(
            cache_key=key, kind=ArtifactKind.OLEAN, method="PUT",
            url="http://master.local/api/storage/v1/obj/cache.olean",
            size_bytes=size, sha256=sha, compression=compression,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
        worker.cache.pin_pending_upload(key, ArtifactKind.OLEAN)
        try:
            await worker._upload_cache_grants("job", "lease", [grant], {(key, ArtifactKind.OLEAN): upload})
            assert worker.cache.pending_upload_path(key, ArtifactKind.OLEAN).is_file()
            confirmation_fails = False
            await worker._upload_cache_grants("job", "lease", [grant], {(key, ArtifactKind.OLEAN): upload})
            assert not worker.cache.pending_upload_path(key, ArtifactKind.OLEAN).exists()
        finally:
            await worker.close()
