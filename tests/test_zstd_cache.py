"""Tests for dual-mode Zstd cache compression (.olean/.olean.zst and .leck.tar.gz/.leck.tar.zst)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from compression import zstd
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.master.scheduler import MasterRuntime
from goldbach_ci.shared.config import CacheConfig, MasterConfig, StorageConfig, WorkerConfig
from goldbach_ci.shared.hashing import compress_file_zstd, sha256_bytes
from goldbach_ci.shared.protocol import (
    ArtifactDescriptor,
    ArtifactKind,
    CacheGetRequest,
    CacheKeyQuery,
    CacheUploadedRequest,
    JobResultRequest,
    ResourceLimits,
    TrustLevel,
    UploadedItem,
    Verdict,
)
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.leck_runner import (
    export_module_leck_bundle_to_file,
    install_leck_bundle_manifest,
    install_leck_bundle_manifest_from_file,
)


def test_db_schema_migrates_cache_objects_compression(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.sqlite"
    logs_dir = tmp_path / "logs"
    # Create legacy cache_objects table without `compression` column
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE cache_objects (
            cache_key TEXT NOT NULL,
            kind TEXT NOT NULL,
            module TEXT NOT NULL,
            base_snapshot_id TEXT NOT NULL DEFAULT '',
            storage_key TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'available',
            hit_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            last_hit_at TEXT,
            PRIMARY KEY (cache_key, kind)
        )
        """
    )
    conn.execute(
        "INSERT INTO cache_objects VALUES ('k1','olean','Conjectures.A','','artifacts/Conjectures/A/k1.olean',100,'abc','available',0,'2026-12-08T00:00:00Z',NULL)"
    )
    conn.execute(
        "INSERT INTO cache_objects VALUES ('k1','leck_record','Conjectures.A','','artifacts/Conjectures/A/k1.leck.tar.gz',50,'def','available',0,'2026-12-08T00:00:00Z',NULL)"
    )
    conn.commit()
    conn.close()

    store = MasterStore(db_path, logs_dir)
    try:
        ol = store.lookup_cache_object("k1", ArtifactKind.OLEAN)
        lk = store.lookup_cache_object("k1", ArtifactKind.LECK_RECORD)
        assert ol is not None and ol["compression"] == ""
        assert lk is not None and lk["compression"] == "gzip:1"
    finally:
        store.close()


def test_cache_storage_key_respects_compression() -> None:
    assert (
        MasterRuntime.cache_storage_key(ArtifactKind.OLEAN, "abc", "Conjectures.Goldbach.X", compression="")
        == "artifacts/Conjectures/Goldbach/X/abc.olean"
    )
    assert (
        MasterRuntime.cache_storage_key(ArtifactKind.OLEAN, "abc", "Conjectures.Goldbach.X", compression="zstd:4")
        == "artifacts/Conjectures/Goldbach/X/abc.olean.zst"
    )
    assert (
        MasterRuntime.cache_storage_key(ArtifactKind.LECK_RECORD, "abc", "Conjectures.Goldbach.X", compression="gzip:1")
        == "artifacts/Conjectures/Goldbach/X/abc.leck.tar.gz"
    )
    assert (
        MasterRuntime.cache_storage_key(ArtifactKind.LECK_RECORD, "abc", "Conjectures.Goldbach.X", compression="zstd:4")
        == "artifacts/Conjectures/Goldbach/X/abc.leck.tar.zst"
    )


def test_leck_bundle_dual_mode_gz_and_zst(tmp_path: Path) -> None:
    src_store = tmp_path / "src_leck"
    (src_store / "objects").mkdir(parents=True)
    (src_store / "records").mkdir(parents=True)

    obj_bytes = b"olean\x02\x014" + (b"payload-pattern-" * 4000)
    obj_sha = hashlib.sha256(obj_bytes).hexdigest()
    rec_key = "a" * 64
    (src_store / "objects" / obj_sha).write_bytes(obj_bytes)
    rec_json = json.dumps({"module": "Conjectures.Test.M", "key": rec_key, "object": obj_sha}).encode("utf-8")
    (src_store / "records" / f"{rec_key}.leck").write_bytes(rec_json)

    gz_path = tmp_path / "bundle.leck.tar.gz"
    zst_path = tmp_path / "bundle.leck.tar.zst"
    gz_sz = export_module_leck_bundle_to_file(src_store, "Conjectures.Test.M", gz_path, compresslevel=1, zstd_level=0)
    zst_sz = export_module_leck_bundle_to_file(src_store, "Conjectures.Test.M", zst_path, zstd_level=4)
    assert gz_sz and zst_sz and zst_sz < len(obj_bytes)

    # Stream unpack both .tar.gz and .tar.zst into fresh stores
    for idx, bundle_p in enumerate((gz_path, zst_path)):
        dst_file = tmp_path / f"dst_file_{idx}"
        manifest = install_leck_bundle_manifest_from_file(dst_file, bundle_p)
        assert manifest == [f"objects/{obj_sha}", f"records/{rec_key}.leck"]
        assert (dst_file / "objects" / obj_sha).read_bytes() == obj_bytes

        dst_mem = tmp_path / f"dst_mem_{idx}"
        manifest_mem = install_leck_bundle_manifest(dst_mem, bundle_p.read_bytes())
        assert manifest_mem == [f"objects/{obj_sha}", f"records/{rec_key}.leck"]
        assert (dst_mem / "objects" / obj_sha).read_bytes() == obj_bytes


@pytest.mark.asyncio
async def test_download_olean_dual_mode_streaming_and_magic(tmp_path: Path) -> None:
    raw_olean = b"olean\x02\x014" + (b"lean-proof-term-block-" * 5000)
    raw_sha = sha256_bytes(raw_olean)
    src_file = tmp_path / "src.olean"
    src_file.write_bytes(raw_olean)
    zst_file = tmp_path / "src.olean.zst"
    zst_size, zst_sha, _ = compress_file_zstd(src_file, zst_file, level=4)
    zst_bytes = zst_file.read_bytes()
    assert zst_size < len(raw_olean) // 2

    # Serve both raw and zst via mock httpx2 transport with tiny 2-byte first chunk to test magic buffering
    class _ChunkedStream(httpx2.AsyncByteStream):
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        async def __aiter__(self):
            yield self._payload[:2]
            yield self._payload[2:10]
            yield self._payload[10:]

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith(".olean.zst") or request.url.path.endswith("/magic_only"):
            return httpx2.Response(200, stream=_ChunkedStream(zst_bytes))
        return httpx2.Response(200, content=raw_olean)

    wcfg = WorkerConfig(
        master_url="http://master.local",
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        goal_env_dir=str(tmp_path / "goal"),
        mock_executor=True,
    )
    client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler), base_url="http://master.local")
    worker = WorkerAgent(wcfg, http_client=client)
    try:
        # 1. Raw .olean
        out_raw = tmp_path / "out_raw.olean"
        w_sz, w_sha, r_sz, r_sha = await worker._download_olean_to_file(
            "http://master.local/api/storage/v1/obj/a.olean", out_raw, client=client
        )
        assert (w_sz, w_sha, r_sz, r_sha) == (len(raw_olean), raw_sha, len(raw_olean), raw_sha)
        assert out_raw.read_bytes() == raw_olean

        # 2. Compressed .olean.zst via URL suffix / expect_zstd
        out_zst = tmp_path / "out_zst.olean"
        w_sz, w_sha, r_sz, r_sha = await worker._download_olean_to_file(
            "http://master.local/api/storage/v1/obj/a.olean.zst", out_zst, expect_zstd=True, client=client
        )
        assert (w_sz, w_sha) == (zst_size, zst_sha)
        assert (r_sz, r_sha) == (len(raw_olean), raw_sha)
        assert out_zst.read_bytes() == raw_olean

        # 3. Compressed payload without .zst suffix -> detected via 4-byte Zstd magic across 2-byte chunk split
        out_magic = tmp_path / "out_magic.olean"
        w_sz, w_sha, r_sz, r_sha = await worker._download_olean_to_file(
            "http://master.local/api/storage/v1/obj/magic_only", out_magic, expect_zstd=False, client=client
        )
        assert (w_sz, w_sha) == (zst_size, zst_sha)
        assert (r_sz, r_sha) == (len(raw_olean), raw_sha)
        assert out_magic.read_bytes() == raw_olean
    finally:
        await worker.close()
        await client.aclose()


@pytest.mark.asyncio
async def test_e2e_master_worker_zstd_upload_and_dual_mode_fetch(tmp_path: Path) -> None:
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

    raw_olean = b"olean\x02\x014" + (b"goldbach-zstd-e2e-" * 3000)
    raw_sha = sha256_bytes(raw_olean)
    zst_bytes = zstd.compress(raw_olean, level=4)
    zst_sha = sha256_bytes(zst_bytes)
    ckey = "b" * 64

    # Create a leased job so worker can call /result, /cache-uploaded, and /cache-get
    from goldbach_ci.master.db_schema import utc_now
    from goldbach_ci.shared.protocol import JobKind

    store.create_job(
        job_id="job-zstd-1",
        task_id="T-1",
        kind=JobKind.VERIFY_PROOF,
        tier="standard",
        module="Conjectures.Goldbach.ZstdTest",
        entry_file="lean/Conjectures/Goldbach/ZstdTest.lean",
        frozen_statement="theorem t : True := trivial",
        statement_sha256="0" * 64,
        statement_imports=[],
        submission_dag={"Conjectures.Goldbach.ZstdTest": []},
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
        # 1. Submit result with zstd:4 olean descriptor
        res = await client.post(
            "/api/worker/v1/jobs/job-zstd-1/result",
            headers=headers,
            json=JobResultRequest(
                lease_token=lease_token,
                verdict=Verdict.ACCEPTED,
                new_artifacts=[
                    ArtifactDescriptor(
                        cache_key=ckey,
                        module="Conjectures.Goldbach.ZstdTest",
                        kind=ArtifactKind.OLEAN,
                        size_bytes=len(zst_bytes),
                        sha256=zst_sha,
                        compression="zstd:4",
                    )
                ],
            ).model_dump(mode="json"),
        )
        assert res.status_code == 200
        grants = res.json()["upload_grants"]
        assert len(grants) == 1
        assert grants[0]["url"].split("?")[0].endswith(".olean.zst")
        assert grants[0]["compression"] == "zstd:4"

        # 2. PUT the compressed .olean.zst via presigned URL
        put_resp = await client.put(grants[0]["url"], content=zst_bytes)
        assert put_resp.status_code in (200, 201)

        # 3. Confirm via /cache-uploaded
        up_resp = await client.post(
            "/api/worker/v1/jobs/job-zstd-1/cache-uploaded",
            headers=headers,
            json=CacheUploadedRequest(
                lease_token=lease_token,
                uploaded=[
                    UploadedItem(
                        cache_key=ckey,
                        kind=ArtifactKind.OLEAN,
                        module="Conjectures.Goldbach.ZstdTest",
                        size_bytes=len(zst_bytes),
                        sha256=zst_sha,
                        compression="zstd:4",
                    )
                ],
            ).model_dump(mode="json"),
        )
        assert up_resp.status_code == 200
        assert up_resp.json() == {"registered": 1, "failed": []}

        # Verify DB row stores .olean.zst storage_key and compression='zstd:4'
        rec = store.lookup_cache_object(ckey, ArtifactKind.OLEAN)
        assert rec is not None
        assert rec["storage_key"].endswith(".olean.zst")
        assert rec["compression"] == "zstd:4"
        assert rec["size_bytes"] == len(zst_bytes)

        # 4. Fetch back via /cache-get using a fresh WorkerAgent and verify transparent decompression + raw sha256
        cg_resp = await client.post(
            "/api/worker/v1/jobs/job-zstd-1/cache-get",
            headers=headers,
            json=CacheGetRequest(
                lease_token=lease_token,
                items=[CacheKeyQuery(module="Conjectures.Goldbach.ZstdTest", cache_key=ckey, kind=ArtifactKind.OLEAN)],
            ).model_dump(mode="json"),
        )
        assert cg_resp.status_code == 200
        get_grants = cg_resp.json()["grants"]
        assert len(get_grants) == 1
        assert get_grants[0]["compression"] == "zstd:4"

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
                expect_zstd=get_grants[0]["compression"].startswith("zstd"),
                client=client,
            )
            assert (w_sz, w_sha) == (len(zst_bytes), zst_sha)
            assert (r_sz, r_sha) == (len(raw_olean), raw_sha)
            assert dst.read_bytes() == raw_olean
        finally:
            await worker2.close()
    store.close()
