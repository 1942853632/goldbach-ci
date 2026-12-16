#!/usr/bin/env python3
"""Low-priority, resumable Zstd OSS cache recompression daemon for Goldbach CI v4.

Streams uncompressed OSS `.olean` objects (largest-first) to `.olean.zst` at the chosen
Zstd level, atomically switches `cache_objects` (`storage_key`, `size_bytes`, `sha256`,
`compression='zstd:<level>'`), and defers deleting the replaced `.olean` until after
`delete_delay_s` (> `presign_ttl_seconds`) so in-flight workers holding previously issued
presigned GET URLs never encounter HTTP 404.
"""

from __future__ import annotations

import argparse
import asyncio
import gzip
import json
import logging
import os
import signal
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

import httpx2
import psutil

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from goldbach_ci.master.scheduler import MasterRuntime  # noqa: E402
from goldbach_ci.master.storage import OssStorage, build_storage  # noqa: E402
from goldbach_ci.shared.config import MasterConfig, WorkerConfig  # noqa: E402
from goldbach_ci.shared.hashing import (  # noqa: E402
    _zstd,
    compress_file_zstd,
    sha256_and_md5_b64_file,
    sha256_file,
)
from goldbach_ci.shared.protocol import ArtifactKind  # noqa: E402

LOG = logging.getLogger("gbci.recompress_zstd")


def transcode_leck_tar_to_zstd(src_path: Path, dst_path: Path, *, level: int = 4) -> tuple[int, str, str]:
    """Stream-transcode a `.leck.tar.gz` (or raw `.tar`) archive to `.leck.tar.zst` with O(1) RAM."""
    if _zstd is None:
        raise RuntimeError("Python 3.14 compression.zstd is required for Zstd transcoding")
    with src_path.open("rb") as probe:
        magic = probe.read(2)
    opener = gzip.open if magic == b"\x1f\x8b" else open
    with opener(src_path, "rb") as src_fh, _zstd.open(dst_path, "wb", level=level) as dst_fh:
        while True:
            chunk = src_fh.read(1024 * 1024)
            if not chunk:
                break
            dst_fh.write(chunk)
    size_bytes = dst_path.stat().st_size
    sha_hex, md5_b64 = sha256_and_md5_b64_file(dst_path)
    return size_bytes, sha_hex, md5_b64


def _open_rw_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=20.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout = 20000")
    conn.execute("PRAGMA wal_autocheckpoint = 0")
    return conn


def _open_ro_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=20.0)
    conn.execute("PRAGMA busy_timeout = 20000")
    return conn


def _load_delete_queue(queue_path: Path) -> list[dict]:
    if not queue_path.is_file():
        return []
    items: list[dict] = []
    for line in queue_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items


def _save_delete_queue(queue_path: Path, items: list[dict]) -> None:
    queue_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = queue_path.with_suffix(".jsonl.tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        for item in items:
            fh.write(json.dumps(item, ensure_ascii=False) + "\n")
    os.replace(tmp, queue_path)


def _append_delete_queue(queue_path: Path, item: dict) -> None:
    queue_path.parent.mkdir(parents=True, exist_ok=True)
    with queue_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(item, ensure_ascii=False) + "\n")


async def _oss_get_to_file(
    client: httpx2.AsyncClient,
    storage: OssStorage,
    storage_key: str,
    dst_path: Path,
) -> tuple[int, str]:
    import hashlib

    fk = storage._full_key(storage_key)
    url = f"{storage.scheme}://{storage.host}/{quote(fk, safe='/')}"
    h = hashlib.sha256()
    total = 0
    for attempt in range(3):
        try:
            headers = storage._sign_header("GET", fk)
            h = hashlib.sha256()
            total = 0
            with dst_path.open("wb") as fh:
                async with client.stream("GET", url, headers=headers) as resp:
                    resp.raise_for_status()
                    async for chunk in resp.aiter_bytes(chunk_size=1024 * 1024):
                        if not chunk:
                            continue
                        total += len(chunk)
                        h.update(chunk)
                        await asyncio.to_thread(fh.write, chunk)
            return total, h.hexdigest()
        except Exception:
            if attempt == 2:
                raise
            await asyncio.sleep(1.0 * (attempt + 1))
    raise RuntimeError("unreachable")


async def _oss_put_file(
    client: httpx2.AsyncClient,
    storage: OssStorage,
    storage_key: str,
    src_path: Path,
    size_bytes: int,
    md5_b64: str,
) -> None:
    fk = storage._full_key(storage_key)
    url = f"{storage.scheme}://{storage.host}/{quote(fk, safe='/')}"

    async def _stream():
        with src_path.open("rb") as fh:
            while True:
                chunk = await asyncio.to_thread(fh.read, 1024 * 1024)
                if not chunk:
                    break
                yield chunk

    for attempt in range(3):
        try:
            headers = storage._sign_header(
                "PUT",
                fk,
                content_md5=md5_b64,
                content_type="application/octet-stream",
            )
            headers["Content-Length"] = str(size_bytes)
            resp = await client.put(url, content=_stream(), headers=headers)
            if resp.status_code in (200, 201):
                return
            if resp.status_code < 500 and resp.status_code != 429:
                raise RuntimeError(f"OSS PUT {storage_key} HTTP {resp.status_code}: {resp.text[:200]}")
            if attempt == 2:
                raise RuntimeError(f"OSS PUT {storage_key} HTTP {resp.status_code}")
        except Exception:
            if attempt == 2:
                raise
        await asyncio.sleep(1.0 * (attempt + 1))


async def _oss_delete(client: httpx2.AsyncClient, storage: OssStorage, storage_key: str) -> bool:
    fk = storage._full_key(storage_key)
    url = f"{storage.scheme}://{storage.host}/{quote(fk, safe='/')}"
    for attempt in range(3):
        try:
            headers = storage._sign_header("DELETE", fk)
            resp = await client.delete(url, headers=headers)
            if resp.status_code in (200, 204, 404):
                return True
        except Exception:
            if attempt == 2:
                return False
        await asyncio.sleep(0.5 * (attempt + 1))
    return False


async def _reap_due_deletes(
    client: httpx2.AsyncClient,
    storage: OssStorage,
    db_path: Path,
    queue_path: Path,
    queue_lock: asyncio.Lock,
) -> tuple[int, int]:
    """Delete old OSS objects whose grace window has elapsed and are no longer referenced."""
    async with queue_lock:
        items = _load_delete_queue(queue_path)
        if not items:
            return 0, 0
        now = time.time()
        due = [it for it in items if float(it.get("delete_after_ts", 0)) <= now]
        if not due:
            return 0, len(items)

    ro = _open_ro_db(db_path)
    try:
        still_referenced: set[str] = set()
        for it in due:
            old_sk = str(it.get("old_storage_key") or "")
            if not old_sk:
                continue
            row = ro.execute(
                "SELECT 1 FROM cache_objects WHERE storage_key = ? AND status = 'available' LIMIT 1",
                (old_sk,),
            ).fetchone()
            if row is not None:
                still_referenced.add(old_sk)
    finally:
        ro.close()

    sem = asyncio.Semaphore(16)
    deleted = 0
    retry_later: list[dict] = []

    async def _do_del(it: dict) -> None:
        nonlocal deleted
        old_sk = str(it.get("old_storage_key") or "")
        if not old_sk or old_sk in still_referenced:
            return
        async with sem:
            ok = await _oss_delete(client, storage, old_sk)
        if ok:
            deleted += 1
        else:
            retry_later.append(it)

    await asyncio.gather(*(_do_del(it) for it in due))

    async with queue_lock:
        # Merge any newly appended entries while we were deleting
        current = _load_delete_queue(queue_path)
        due_keys = {(it.get("old_storage_key"), it.get("delete_after_ts")) for it in due}
        kept = [it for it in current if (it.get("old_storage_key"), it.get("delete_after_ts")) not in due_keys]
        kept.extend(retry_later)
        _save_delete_queue(queue_path, kept)
        remaining = len(kept)

    if deleted:
        LOG.info("Reaped %d expired old OSS object(s) (pending_delete=%d)", deleted, remaining)
    return deleted, remaining


async def run(args: argparse.Namespace) -> None:
    mcfg = MasterConfig.load(Path(args.master_config))
    wcfg = WorkerConfig.load(Path(args.worker_config))
    db_path = Path(mcfg.db_path)
    local_olean_dir = Path(wcfg.cache_dir) / "olean"
    queue_path = Path(args.delete_queue)
    storage = build_storage(mcfg)
    if not isinstance(storage, OssStorage):
        raise RuntimeError(f"recompress_cache_zstd requires OssStorage, got {type(storage)}")

    if args.kind not in ("olean", "leck_record"):
        raise RuntimeError(f"Unsupported --kind (got {args.kind!r})")
    artifact_kind = ArtifactKind.OLEAN if args.kind == "olean" else ArtifactKind.LECK_RECORD

    target_comp = f"zstd:{args.level}"
    delete_delay_s = max(int(args.delete_delay_s), int(mcfg.storage.presign_ttl_seconds) + 300)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    # Query initial candidate set (largest-first so giant files shrink immediately)
    ro = _open_ro_db(db_path)
    try:
        candidates = ro.execute(
            """
            SELECT cache_key, module, storage_key, size_bytes, sha256
            FROM cache_objects
            WHERE kind = ?
              AND status = 'available'
              AND compression NOT LIKE 'zstd:%'
              AND size_bytes >= ?
            ORDER BY size_bytes DESC
            """,
            (args.kind, int(args.min_bytes)),
        ).fetchall()
    finally:
        ro.close()

    total_candidates = len(candidates)
    total_raw_gb = sum(int(r[3] or 0) for r in candidates) / (1024**3)
    LOG.info(
        "Starting %s Zstd recompression: target=%s candidates=%d (%.2f GiB) lanes=%d cpu_guard=%.0f%% delete_delay=%ds",
        args.kind,
        target_comp,
        total_candidates,
        total_raw_gb,
        args.max_lanes,
        args.max_cpu_pct,
        delete_delay_s,
    )

    queue_lock = asyncio.Lock()
    db_lock = asyncio.Lock()
    sem = asyncio.Semaphore(max(1, int(args.max_lanes)))
    work_root = Path(args.work_dir)
    work_root.mkdir(parents=True, exist_ok=True)

    done_count = 0
    skip_count = 0
    fail_count = 0
    local_hit_count = 0
    oss_fetch_count = 0
    bytes_before = 0
    bytes_after = 0
    t_start = time.monotonic()

    psutil.cpu_percent(interval=None)

    async def _wait_cpu_guard() -> None:
        while not stop_event.is_set():
            cpu = psutil.cpu_percent(interval=None)
            if cpu <= args.max_cpu_pct:
                return
            await asyncio.sleep(2.0)

    async with httpx2.AsyncClient(timeout=300.0) as client:
        # Reap any previously queued due deletes at startup
        await _reap_due_deletes(client, storage, db_path, queue_path, queue_lock)

        async def _reaper_bg() -> None:
            while not stop_event.is_set():
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=120.0)
                except TimeoutError:
                    pass
                try:
                    await _reap_due_deletes(client, storage, db_path, queue_path, queue_lock)
                except Exception:
                    LOG.exception("Delayed delete reaper error")

        reaper_task = asyncio.create_task(_reaper_bg())

        async def _process_one(row: tuple[str, str, str, int, str]) -> None:
            nonlocal done_count, skip_count, fail_count, local_hit_count, oss_fetch_count, bytes_before, bytes_after
            ck, mod, old_sk, expected_size, expected_sha = row
            expected_size = int(expected_size or 0)
            if stop_event.is_set():
                return
            async with sem:
                if stop_event.is_set():
                    return
                await _wait_cpu_guard()
                if stop_event.is_set():
                    return

                new_sk = MasterRuntime.cache_storage_key(artifact_kind, ck, mod, compression=target_comp)
                if new_sk == old_sk:
                    skip_count += 1
                    return

                t_item = time.monotonic()
                tmp_dir = Path(tempfile.mkdtemp(prefix=f"zst-{ck[:10]}-", dir=work_root))
                try:
                    src_path: Path | None = None
                    if args.kind == "olean":
                        local_cand = local_olean_dir / f"{ck}.olean"
                        if local_cand.is_file():
                            try:
                                if local_cand.stat().st_size == expected_size:
                                    actual_sha = await asyncio.to_thread(sha256_file, local_cand)
                                    if actual_sha == expected_sha:
                                        src_path = local_cand
                                        local_hit_count += 1
                            except OSError:
                                src_path = None

                    if src_path is None:
                        dl_ext = ".olean" if args.kind == "olean" else ".leck.tar.gz"
                        dl_path = tmp_dir / f"{ck}{dl_ext}"
                        dl_sz, dl_sha = await _oss_get_to_file(client, storage, old_sk, dl_path)
                        if dl_sz != expected_size or dl_sha != expected_sha:
                            LOG.warning(
                                "Skip %s (%s): OSS digest/size mismatch (got %d/%s expected %d/%s)",
                                mod,
                                ck[:12],
                                dl_sz,
                                dl_sha[:12],
                                expected_size,
                                expected_sha[:12],
                            )
                            fail_count += 1
                            return
                        src_path = dl_path
                        oss_fetch_count += 1

                    if args.kind == "olean":
                        zst_path = tmp_dir / f"{ck}.olean.zst"
                        zst_size, zst_sha, zst_md5 = await asyncio.to_thread(
                            compress_file_zstd, src_path, zst_path, level=args.level
                        )
                    else:
                        zst_path = tmp_dir / f"{ck}.leck.tar.zst"
                        zst_size, zst_sha, zst_md5 = await asyncio.to_thread(
                            transcode_leck_tar_to_zstd, src_path, zst_path, level=args.level
                        )

                    await _oss_put_file(client, storage, new_sk, zst_path, zst_size, zst_md5)

                    # Atomically switch cache_objects row with optimistic lock on old storage_key
                    updated = 0
                    async with db_lock:
                        def _update_db() -> int:
                            for db_attempt in range(8):
                                rw = _open_rw_db(db_path)
                                try:
                                    rw.execute("BEGIN IMMEDIATE")
                                    try:
                                        cur = rw.execute(
                                            """
                                            UPDATE cache_objects
                                            SET storage_key = ?, size_bytes = ?, sha256 = ?, compression = ?
                                            WHERE cache_key = ?
                                              AND kind = ?
                                              AND status = 'available'
                                              AND storage_key = ?
                                            """,
                                            (new_sk, zst_size, zst_sha, target_comp, ck, args.kind, old_sk),
                                        )
                                        rw.execute("COMMIT")
                                        return int(cur.rowcount or 0)
                                    except Exception:
                                        try:
                                            rw.execute("ROLLBACK")
                                        except Exception:
                                            pass
                                        raise
                                except sqlite3.OperationalError as db_exc:
                                    if "locked" in str(db_exc).lower() and db_attempt < 7:
                                        time.sleep(0.5 * (db_attempt + 1))
                                        continue
                                    raise
                                finally:
                                    rw.close()
                            return 0

                        updated = await asyncio.to_thread(_update_db)

                    if updated == 0:
                        # Row was concurrently evicted or updated; clean up newly uploaded zst object
                        await _oss_delete(client, storage, new_sk)
                        skip_count += 1
                        return

                    async with queue_lock:
                        _append_delete_queue(
                            queue_path,
                            {
                                "cache_key": ck,
                                "module": mod,
                                "old_storage_key": old_sk,
                                "old_size_bytes": expected_size,
                                "delete_after_ts": time.time() + delete_delay_s,
                            },
                        )

                    done_count += 1
                    bytes_before += expected_size
                    bytes_after += zst_size
                    elapsed_item = time.monotonic() - t_item
                    if done_count <= 20 or done_count % 50 == 0 or expected_size >= 200 * 1024 * 1024:
                        ratio = bytes_before / max(bytes_after, 1)
                        LOG.info(
                            "OK #%d/%d %s %.1fM -> %.1fM (%.2fx, %.1fs) | saved=%.2f GiB (%.2fx) local=%d oss=%d fail=%d",
                            done_count,
                            total_candidates,
                            mod,
                            expected_size / (1024 * 1024),
                            zst_size / (1024 * 1024),
                            expected_size / max(zst_size, 1),
                            elapsed_item,
                            (bytes_before - bytes_after) / (1024**3),
                            ratio,
                            local_hit_count,
                            oss_fetch_count,
                            fail_count,
                        )
                except Exception as exc:
                    fail_count += 1
                    LOG.warning("Failed recompressing %s (%s): %s", mod, ck[:12], exc)
                finally:
                    try:
                        for p in tmp_dir.iterdir():
                            p.unlink(missing_ok=True)
                        tmp_dir.rmdir()
                    except OSError:
                        pass

        # Feed candidates in bounded batches so we never queue 42k coroutines at once
        batch_n = max(16, int(args.max_lanes) * 8)
        for offset in range(0, len(candidates), batch_n):
            if stop_event.is_set():
                break
            chunk = candidates[offset : offset + batch_n]
            await asyncio.gather(*(_process_one(r) for r in chunk))

        LOG.info(
            "Compression pass finished in %.1fs: done=%d skip=%d fail=%d | %.2f GiB -> %.2f GiB (saved %.2f GiB)",
            time.monotonic() - t_start,
            done_count,
            skip_count,
            fail_count,
            bytes_before / (1024**3),
            bytes_after / (1024**3),
            (bytes_before - bytes_after) / (1024**3),
        )

        # Wait to reap remaining delayed deletes so old OSS objects are reclaimed automatically
        while not stop_event.is_set():
            _, remaining = await _reap_due_deletes(client, storage, db_path, queue_path, queue_lock)
            if remaining == 0:
                break
            LOG.info("Waiting for delayed delete grace window (%d old OSS object(s) pending)...", remaining)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=300.0)
            except TimeoutError:
                pass

        reaper_task.cancel()
        await asyncio.gather(reaper_task, return_exceptions=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Background Zstd OSS cache recompression tool for Goldbach CI v4")
    parser.add_argument("--master-config", default="/etc/goldbach-ci-v4/master.toml")
    parser.add_argument("--worker-config", default="/etc/goldbach-ci-v4/worker.toml")
    parser.add_argument("--kind", choices=["olean", "leck_record"], default="olean")
    parser.add_argument("--level", type=int, default=4)
    parser.add_argument("--max-lanes", type=int, default=4)
    parser.add_argument("--max-cpu-pct", type=float, default=75.0)
    parser.add_argument("--min-bytes", type=int, default=0)
    parser.add_argument("--delete-delay-s", type=int, default=7500)
    parser.add_argument("--delete-queue", default="/var/lib/goldbach-ci-v4/zstd-delete-queue.jsonl")
    parser.add_argument("--work-dir", default="/var/lib/goldbach-ci-v4/work/recompress-zstd")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s [recompress-zstd] %(message)s",
    )
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
