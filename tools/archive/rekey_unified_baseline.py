#!/usr/bin/env python3
"""Zero-replay unified-baseline Leck cache re-keyer for Goldbach CI v4.

Aligns legacy `standard`-baseline (`[Mathlib, ResearchSupport.Defs]`) cached `leck_record`
artifacts onto the unified full base (`[Mathlib, ResearchSupport.Defs, Main, Statements]`)
WITHOUT running any Lean kernel replay:

1. Parses the full official `Conjectures/**/*.lean` import DAG from `proof-repo.git`.
2. Hashes local `.olean` files (reusing & persisting `cache/olean_hashes/<ckey>.json`)
   and streams remote `standard`-candidate `.olean.zst` files from OSS in O(1) RAM.
3. Topologically derives exact `leck.kernel.v1` keys + direct dependencies for BOTH
   `standard` and `unified full` baselines.
4. For every module whose existing `.leck` record matches `(std_key, std_deps)` bit-for-bit
   (256-bit cryptographic verification):
   - Builds the exact `unified full` `.leck` record JSON pointing to the identical
     `objects/<obj_sha>` payload;
   - Packages `<ckey>.u.leck.tar.zst` (Zstd level 4) and uploads to OSS;
   - Atomically switches `cache_objects` (`storage_key`, `size_bytes`, `sha256`, `compression`);
   - Appends the replaced `storage_key` to a delayed delete queue (reaped after presign TTL);
   - Installs `records/<full_key>.leck` + updates `cache/leck/installed/<ckey>.json` locally
     and records `(cache_key, std_key, full_key)` in `rekey_done.jsonl` for remote worker
     marker invalidation.
5. Any module whose existing `.leck` record matches neither `full` nor `standard` (e.g.
   pre-v4.5.21 parallel `.olean` overwrite races) is NEVER blindly overwritten; it is
   logged to `rekey_mismatches.jsonl` for optional clean replay backfill.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import io
import json
import logging
import os
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

import httpx2
import psutil

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from goldbach_ci.master.storage import OssStorage, build_storage  # noqa: E402
from goldbach_ci.shared.config import MasterConfig, WorkerConfig  # noqa: E402
from goldbach_ci.shared.hashing import (  # noqa: E402
    _zstd,
    sha256_and_md5_b64_file,
    sha256_file,
)
from goldbach_ci.shared.policy import module_from_relpath, parse_imports_fast  # noqa: E402
from goldbach_ci.worker.leck_runner import (  # noqa: E402
    compute_baseline_identity,
    discover_base_olean_dirs,
)

LOG = logging.getLogger("gbci.rekey_unified")

STD_MODS = ["Mathlib", "ResearchSupport.Defs"]
FULL_MODS = ["Mathlib", "ResearchSupport.Defs", "Main", "Statements"]
ARCH = "x86_64"


def _open_ro_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=20.0)
    conn.execute("PRAGMA busy_timeout = 20000")
    return conn


def _open_rw_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=20.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout = 20000")
    conn.execute("PRAGMA wal_autocheckpoint = 0")
    return conn


def _parse_repo_imports(repo_dir: Path) -> dict[str, list[str]]:
    ls = subprocess.check_output(
        ["git", "-C", str(repo_dir), "ls-tree", "-r", "refs/heads/main", "lean/Conjectures"],
        text=True,
    )
    blobs: list[tuple[str, str]] = []
    for line in ls.splitlines():
        meta, path = line.split("\t", 1)
        if path.endswith(".lean"):
            blobs.append((module_from_relpath(path), meta.split()[2]))

    proc = subprocess.Popen(
        ["git", "-C", str(repo_dir), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _feed() -> None:
        assert proc.stdin is not None
        proc.stdin.write(("\n".join(sha for _, sha in blobs) + "\n").encode("ascii"))
        proc.stdin.close()

    th = threading.Thread(target=_feed, daemon=True)
    th.start()

    out: dict[str, list[str]] = {}
    for mod, _sha in blobs:
        hdr = proc.stdout.readline().decode("utf-8")
        sz = int(hdr.split()[2])
        body = proc.stdout.read(sz)
        proc.stdout.read(1)
        out[mod] = parse_imports_fast(body[:65536].decode("utf-8", errors="ignore"))
    th.join()
    proc.wait()
    return out


def _read_or_compute_local_olean_sha(olean_dir: Path, oh_dir: Path, cache_key: str) -> str | None:
    p = olean_dir / f"{cache_key}.olean"
    if not p.is_file():
        return None
    sz = p.stat().st_size
    hf = oh_dir / f"{cache_key}.json"
    if hf.is_file():
        try:
            d = json.loads(hf.read_text(encoding="utf-8"))
            if d.get("size") == sz and isinstance(d.get("sha256"), str) and len(d["sha256"]) == 64:
                return d["sha256"]
        except Exception:
            pass
    digest = sha256_file(p)
    # Persist sidecar so future worker jobs skip re-hashing
    try:
        oh_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=oh_dir, prefix=".ohash-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(json.dumps({"sha256": digest, "size": sz}, separators=(",", ":")).encode("utf-8"))
            os.chmod(tmp, 0o644)
            os.replace(tmp, hf)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    except OSError:
        pass
    return digest


async def _oss_get_to_file(client: httpx2.AsyncClient, storage: OssStorage, skey: str, dst: Path) -> int:
    fk = storage._full_key(skey)
    url = f"{storage.scheme}://{storage.host}/{quote(fk, safe='/')}"
    for attempt in range(3):
        try:
            headers = storage._sign_header("GET", fk)
            total = 0
            with dst.open("wb") as fh:
                async with client.stream("GET", url, headers=headers) as resp:
                    resp.raise_for_status()
                    async for chunk in resp.aiter_bytes(chunk_size=1024 * 1024):
                        if chunk:
                            total += len(chunk)
                            await asyncio.to_thread(fh.write, chunk)
            return total
        except Exception:
            if attempt == 2:
                raise
            await asyncio.sleep(1.0 * (attempt + 1))
    raise RuntimeError("unreachable")


async def _oss_put_file(
    client: httpx2.AsyncClient,
    storage: OssStorage,
    skey: str,
    src: Path,
    size_bytes: int,
    md5_b64: str,
) -> None:
    fk = storage._full_key(skey)
    url = f"{storage.scheme}://{storage.host}/{quote(fk, safe='/')}"

    async def _stream():
        with src.open("rb") as fh:
            while True:
                chunk = await asyncio.to_thread(fh.read, 1024 * 1024)
                if not chunk:
                    break
                yield chunk

    for attempt in range(3):
        try:
            headers = storage._sign_header(
                "PUT", fk, content_md5=md5_b64, content_type="application/octet-stream"
            )
            headers["Content-Length"] = str(size_bytes)
            resp = await client.put(url, content=_stream(), headers=headers)
            if resp.status_code in (200, 201):
                return
            if resp.status_code < 500 and resp.status_code != 429:
                raise RuntimeError(f"OSS PUT {skey} HTTP {resp.status_code}: {resp.text[:200]}")
            if attempt == 2:
                raise RuntimeError(f"OSS PUT {skey} HTTP {resp.status_code}")
        except Exception:
            if attempt == 2:
                raise
        await asyncio.sleep(1.0 * (attempt + 1))


async def _oss_delete(client: httpx2.AsyncClient, storage: OssStorage, skey: str) -> bool:
    fk = storage._full_key(skey)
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


def _sha256_olean_archive(path: Path, compression: str) -> str:
    h = hashlib.sha256()
    if compression.startswith("zstd") or str(path).endswith(".zst"):
        assert _zstd is not None
        with _zstd.open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
    else:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
    return h.hexdigest()


def _extract_leck_from_tar(archive_path: Path) -> tuple[dict, bytes]:
    rec_data: dict | None = None
    obj_bytes: bytes | None = None
    with tarfile.open(archive_path, mode="r:*") as tf:
        for member in tf:
            if not member.isfile():
                continue
            f = tf.extractfile(member)
            if f is None:
                continue
            name = member.name.replace("\\", "/").lstrip("./")
            if name.startswith("records/") and name.endswith(".leck"):
                rec_data = json.loads(f.read().decode("utf-8"))
            elif name.startswith("objects/"):
                obj_bytes = f.read()
    if rec_data is None or obj_bytes is None:
        raise RuntimeError(f"Incomplete leck tar archive {archive_path}")
    return rec_data, obj_bytes


def _write_rekeyed_zst_tar(
    dst_path: Path,
    *,
    full_key: str,
    rec_bytes: bytes,
    obj_sha: str,
    obj_path: Path | None = None,
    obj_bytes: bytes | None = None,
    zstd_level: int = 4,
) -> tuple[int, str, str]:
    def _norm(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.mtime = 0
        ti.uid = 0
        ti.gid = 0
        ti.uname = ""
        ti.gname = ""
        ti.mode = 0o644
        return ti

    with tarfile.open(dst_path, mode="w:zst", level=zstd_level) as tf:
        ti_r = _norm(tarfile.TarInfo(name=f"records/{full_key}.leck"))
        ti_r.size = len(rec_bytes)
        tf.addfile(ti_r, io.BytesIO(rec_bytes))
        if obj_path is not None:
            tf.add(obj_path, arcname=f"objects/{obj_sha}", filter=_norm)
        elif obj_bytes is not None:
            ti_o = _norm(tarfile.TarInfo(name=f"objects/{obj_sha}"))
            ti_o.size = len(obj_bytes)
            tf.addfile(ti_o, io.BytesIO(obj_bytes))
        else:
            raise RuntimeError("Missing object source")
    sz = dst_path.stat().st_size
    sha_hex, md5_b64 = sha256_and_md5_b64_file(dst_path)
    return sz, sha_hex, md5_b64


def _compute_leck_keys(
    order: list[str],
    all_imps: dict[str, list[str]],
    sha_by_mod: dict[str, str],
    lean_commit: str,
    b_mods: list[str],
    b_id: str,
) -> tuple[dict[str, str], dict[str, list[str]]]:
    keys: dict[str, str] = {}
    deps_map: dict[str, list[str]] = {}
    for m in order:
        imps = [
            {"module": "Init", "importAll": False, "isExported": True, "isMeta": False},
            {"module": "Init", "importAll": False, "isExported": True, "isMeta": True},
        ]
        for raw_imp in all_imps.get(m, ()):
            imps.append({"module": raw_imp, "importAll": False, "isExported": True, "isMeta": False})
        direct: list[str] = []
        edges: list[list[object]] = []
        for imp in imps:
            tgt = imp["module"]
            if tgt in keys:
                direct.append(keys[tgt])
                edges.append([imp, keys[tgt]])
            else:
                edges.append([imp, None])
        payload = json.dumps(
            ["leck.kernel.v1", lean_commit, ARCH, b_mods, b_id, m, [sha_by_mod[m]], edges],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        keys[m] = hashlib.sha256(payload).hexdigest()
        deps_map[m] = direct
    return keys, deps_map


async def run(args: argparse.Namespace) -> None:
    t0 = time.monotonic()
    mcfg = MasterConfig.load(Path(args.master_config))
    wcfg = WorkerConfig.load(Path(args.worker_config))
    db_path = Path(mcfg.db_path)
    storage = build_storage(mcfg)
    if not isinstance(storage, OssStorage):
        raise RuntimeError(f"OssStorage required, got {type(storage)}")

    base_dir = Path(wcfg.base_dir)
    base_dirs = discover_base_olean_dirs(base_dir)
    std_id = compute_baseline_identity(base_dir, base_dirs, STD_MODS)
    full_id = compute_baseline_identity(base_dir, base_dirs, FULL_MODS)
    lean_commit = subprocess.check_output([wcfg.lean_bin, "--githash"], text=True).strip()
    LOG.info("Lean=%s std_id=%s full_id=%s dry_run=%s", lean_commit[:12], std_id[:16], full_id[:16], args.dry_run)

    cache_root = Path(wcfg.cache_dir)
    olean_dir = cache_root / "olean"
    oh_dir = cache_root / "olean_hashes"
    leck_root = cache_root / "leck"
    inst_dir = leck_root / "installed"
    rec_dir = leck_root / "records"

    # 1. Load DB inventory + repo imports
    ro = _open_ro_db(db_path)
    try:
        leck_rows = {
            mod: (ck, sk, int(sz), str(comp or ""), str(ca or ""))
            for ck, mod, sk, sz, comp, ca in ro.execute(
                "SELECT cache_key, module, storage_key, size_bytes, compression, created_at "
                "FROM cache_objects WHERE kind='leck_record' AND status='available'"
            ).fetchall()
        }
        olean_rows = {
            mod: (ck, sk, int(sz), str(comp or ""))
            for ck, mod, sk, sz, comp in ro.execute(
                "SELECT cache_key, module, storage_key, size_bytes, compression "
                "FROM cache_objects WHERE kind='olean' AND status='available'"
            ).fetchall()
        }
        job_rows = ro.execute(
            "SELECT module, tier, finished_at FROM jobs "
            "WHERE kind='verify_proof' AND verdict='accepted' ORDER BY finished_at"
        ).fetchall()
    finally:
        ro.close()

    mod_tier: dict[str, str] = {}
    pref_tier: dict[str, str] = {}
    for jm, jt, _ in job_rows:
        mod_tier[jm] = jt
        parts = jm.split(".")
        if len(parts) >= 3:
            pref_tier[".".join(parts[:3])] = jt

    def _guess_tier(m: str) -> str:
        if m in mod_tier:
            return mod_tier[m]
        parts = m.split(".")
        if len(parts) >= 3 and ".".join(parts[:3]) in pref_tier:
            return pref_tier[".".join(parts[:3])]
        return "unknown"

    all_imps = await asyncio.to_thread(_parse_repo_imports, Path(args.proof_repo))
    LOG.info("[%.1fs] Loaded %d leck_records, %d repo modules", time.monotonic() - t0, len(leck_rows), len(all_imps))

    # 2. Identify covered module set: all closed_local + all remote non-grh-old std candidates + ancestors
    local_olean = {
        mod for mod, (ck, *_rest) in leck_rows.items() if (olean_dir / f"{ck}.olean").is_file()
    }
    memo_local: dict[str, bool] = {}

    def _is_closed_local(m: str) -> bool:
        if m in memo_local:
            return memo_local[m]
        if m not in local_olean:
            memo_local[m] = False
            return False
        memo_local[m] = True
        for d in all_imps.get(m, ()):
            if d in leck_rows and not _is_closed_local(d):
                memo_local[m] = False
                return False
        return True

    covered: set[str] = {m for m in local_olean if _is_closed_local(m)}
    if args.include_remote_std:
        not_closed = [m for m in leck_rows if m not in covered]
        rem_cands = [
            m
            for m in not_closed
            if _guess_tier(m) != "grh"
            or leck_rows[m][4] >= "2026-12-14T17:50:00"
            or "ProgressionsPort" in m
        ]

        def _add_anc(m: str) -> None:
            if m in covered or m not in leck_rows:
                return
            covered.add(m)
            for d in all_imps.get(m, ()):
                _add_anc(d)

        for m in rem_cands:
            _add_anc(m)

    need_remote_oleans = [m for m in covered if m not in local_olean and m in olean_rows]
    LOG.info(
        "[%.1fs] Covered=%d/%d modules (local=%d, remote_olean_fetch=%d / %.2f GiB)",
        time.monotonic() - t0,
        len(covered),
        len(leck_rows),
        len(covered) - len(need_remote_oleans),
        len(need_remote_oleans),
        sum(olean_rows[m][2] for m in need_remote_oleans) / (1024**3),
    )

    # 3. Hash all local oleans (reusing & saving olean_hashes sidecars)
    sha_by_mod: dict[str, str] = {}
    local_targets = [m for m in covered if m in local_olean]

    def _hash_local_one(m: str) -> tuple[str, str | None]:
        return m, _read_or_compute_local_olean_sha(olean_dir, oh_dir, leck_rows[m][0])

    done_h = 0
    with ThreadPoolExecutor(max_workers=int(args.hash_threads)) as pool:
        for m, dig in pool.map(_hash_local_one, local_targets):
            if dig:
                sha_by_mod[m] = dig
            done_h += 1
            if done_h % 5000 == 0 or done_h == len(local_targets):
                LOG.info("[%.1fs] Local olean hashes: %d/%d", time.monotonic() - t0, done_h, len(local_targets))

    # 4. Stream-hash remote std-candidate oleans (persist digest cache in state file so restarts skip)
    remote_hash_cache_path = Path(args.state_dir) / "remote_olean_hashes.json"
    remote_hash_cache_path.parent.mkdir(parents=True, exist_ok=True)
    remote_hash_cache: dict[str, str] = {}
    if remote_hash_cache_path.is_file():
        try:
            remote_hash_cache = json.loads(remote_hash_cache_path.read_text(encoding="utf-8"))
        except Exception:
            remote_hash_cache = {}

    to_fetch_remote = []
    for m in need_remote_oleans:
        ck = olean_rows[m][0]
        if ck in remote_hash_cache:
            sha_by_mod[m] = remote_hash_cache[ck]
        else:
            to_fetch_remote.append(m)

    work_root = Path(args.work_dir)
    work_root.mkdir(parents=True, exist_ok=True)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    async with httpx2.AsyncClient(timeout=300.0) as client:
        if to_fetch_remote:
            LOG.info("[%.1fs] Fetching & hashing %d remote oleans...", time.monotonic() - t0, len(to_fetch_remote))
            sem_dl = asyncio.Semaphore(int(args.max_lanes))
            dl_done = 0

            async def _fetch_hash_one(m: str) -> None:
                nonlocal dl_done
                if stop_event.is_set():
                    return
                ck, sk, _sz, comp = olean_rows[m]
                tmp_p = work_root / f"ol-{ck[:16]}.tmp"
                try:
                    async with sem_dl:
                        await _oss_get_to_file(client, storage, sk, tmp_p)
                    dig = await asyncio.to_thread(_sha256_olean_archive, tmp_p, comp)
                    sha_by_mod[m] = dig
                    remote_hash_cache[ck] = dig
                except Exception as exc:
                    LOG.warning("Failed remote olean %s (%s): %s", m, ck[:12], exc)
                finally:
                    tmp_p.unlink(missing_ok=True)
                dl_done += 1
                if dl_done % 500 == 0 or dl_done == len(to_fetch_remote):
                    LOG.info("[%.1fs] Remote olean hashes: %d/%d", time.monotonic() - t0, dl_done, len(to_fetch_remote))

            await asyncio.gather(*(_fetch_hash_one(m) for m in to_fetch_remote))
            remote_hash_cache_path.write_text(json.dumps(remote_hash_cache), encoding="utf-8")

        if stop_event.is_set():
            LOG.warning("Stopped early during olean hashing")
            return

        # 5. Topological sort over all modules with known olean SHA-256
        valid_mods = set(sha_by_mod)
        # Ensure every transitive Conjectures.* dep in leck_rows is also in valid_mods
        memo_ok: dict[str, bool] = {}

        def _all_hashed(m: str) -> bool:
            if m in memo_ok:
                return memo_ok[m]
            if m not in valid_mods:
                memo_ok[m] = False
                return False
            memo_ok[m] = True
            for d in all_imps.get(m, ()):
                if d in leck_rows and not _all_hashed(d):
                    memo_ok[m] = False
                    return False
            return True

        ready_set = {m for m in valid_mods if _all_hashed(m)}
        visited: set[str] = set()
        order: list[str] = []

        def _dfs(m: str) -> None:
            if m in visited:
                return
            visited.add(m)
            for d in all_imps.get(m, ()):
                if d in ready_set:
                    _dfs(d)
            order.append(m)

        for m in sorted(ready_set):
            _dfs(m)

        std_k, std_d = _compute_leck_keys(order, all_imps, sha_by_mod, lean_commit, STD_MODS, std_id)
        full_k, full_d = _compute_leck_keys(order, all_imps, sha_by_mod, lean_commit, FULL_MODS, full_id)
        LOG.info("[%.1fs] Computed exact std/full keys for %d modules", time.monotonic() - t0, len(order))

        # 6. Process every ready module: skip already-full, re-key verified std, record mismatches
        state_dir = Path(args.state_dir)
        done_log = state_dir / "rekey_done.jsonl"
        mismatch_log = state_dir / "rekey_mismatches.jsonl"
        del_queue_path = state_dir / "rekey_delete_queue.jsonl"
        delete_delay_s = max(int(mcfg.storage.presign_ttl_seconds) + 300, 1800)

        counts = {"already_full": 0, "rekeyed": 0, "would_rekey": 0, "mismatch": 0, "error": 0}
        bytes_rekeyed = 0
        sem = asyncio.Semaphore(int(args.max_lanes))
        db_lock = asyncio.Lock()
        io_lock = asyncio.Lock()
        psutil.cpu_percent(interval=None)

        async def _cpu_guard() -> None:
            while not stop_event.is_set():
                if psutil.cpu_percent(interval=None) <= float(args.max_cpu_pct):
                    return
                await asyncio.sleep(1.5)

        async def _process_one(m: str) -> None:
            nonlocal bytes_rekeyed
            if stop_event.is_set():
                return
            ck, old_sk, old_sz, _comp, _ca = leck_rows[m]
            # Try local installed record first (0 OSS GET!)
            local_rec: dict | None = None
            local_obj_path: Path | None = None
            ip = inst_dir / f"{ck}.json"
            if ip.is_file():
                try:
                    files = json.loads(ip.read_text(encoding="utf-8")).get("files") or []
                    rec_rels = [f for f in files if isinstance(f, str) and f.startswith("records/")]
                    obj_rels = [f for f in files if isinstance(f, str) and f.startswith("objects/")]
                    if rec_rels and obj_rels:
                        rp = leck_root / rec_rels[0]
                        op = leck_root / obj_rels[0]
                        if rp.is_file() and op.is_file():
                            local_rec = json.loads(rp.read_text(encoding="utf-8"))
                            local_obj_path = op
                except Exception:
                    local_rec = None

            tmp_dl: Path | None = None
            tmp_out: Path | None = None
            obj_bytes: bytes | None = None
            try:
                if local_rec is not None:
                    rec = local_rec
                else:
                    # Fetch from OSS
                    tmp_dl = work_root / f"lr-{ck[:16]}.tar.zst"
                    async with sem:
                        await _oss_get_to_file(client, storage, old_sk, tmp_dl)
                    rec, obj_bytes = await asyncio.to_thread(_extract_leck_from_tar, tmp_dl)

                cur_k = str(rec.get("key") or "")
                cur_deps = list(rec.get("dependencies") or [])
                if cur_k == full_k[m] and cur_deps == full_d[m]:
                    counts["already_full"] += 1
                    return

                if cur_k != std_k[m] or cur_deps != std_d[m]:
                    counts["mismatch"] += 1
                    async with io_lock:
                        with mismatch_log.open("a", encoding="utf-8") as fh:
                            fh.write(
                                json.dumps(
                                    {
                                        "module": m,
                                        "cache_key": ck,
                                        "actual_key": cur_k,
                                        "expected_full": full_k[m],
                                        "expected_std": std_k[m],
                                        "size_bytes": old_sz,
                                    }
                                )
                                + "\n"
                            )
                    return

                if args.dry_run:
                    counts["would_rekey"] += 1
                    bytes_rekeyed += old_sz
                    return

                await _cpu_guard()
                obj_sha = str(rec["object"])
                new_rec = {
                    "format": int(rec.get("format", 1)),
                    "module": m,
                    "key": full_k[m],
                    "object": obj_sha,
                    "bytes": int(rec["bytes"]),
                    "dependencies": full_d[m],
                }
                rec_bytes = json.dumps(new_rec, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

                # Compute new storage_key (guaranteed distinct from old_sk so in-flight presigned GETs never 404/mismatch)
                if old_sk.endswith(".u.leck.tar.zst"):
                    new_sk = old_sk.removesuffix(".u.leck.tar.zst") + ".u2.leck.tar.zst"
                elif old_sk.endswith(".leck.tar.zst"):
                    new_sk = old_sk.removesuffix(".leck.tar.zst") + ".u.leck.tar.zst"
                elif old_sk.endswith(".leck.tar.gz"):
                    new_sk = old_sk.removesuffix(".leck.tar.gz") + ".u.leck.tar.zst"
                else:
                    new_sk = old_sk + ".u.zst"

                tmp_out = work_root / f"out-{ck[:16]}.u.leck.tar.zst"
                async with sem:
                    zst_sz, zst_sha, zst_md5 = await asyncio.to_thread(
                        _write_rekeyed_zst_tar,
                        tmp_out,
                        full_key=full_k[m],
                        rec_bytes=rec_bytes,
                        obj_sha=obj_sha,
                        obj_path=local_obj_path,
                        obj_bytes=obj_bytes,
                        zstd_level=int(args.zstd_level),
                    )
                    await _oss_put_file(client, storage, new_sk, tmp_out, zst_sz, zst_md5)

                # Atomically switch cache_objects row with optimistic lock on old storage_key
                async with db_lock:
                    def _update_db() -> int:
                        for attempt in range(8):
                            rw = _open_rw_db(db_path)
                            try:
                                rw.execute("BEGIN IMMEDIATE")
                                try:
                                    cur = rw.execute(
                                        """
                                        UPDATE cache_objects
                                        SET storage_key = ?, size_bytes = ?, sha256 = ?, compression = ?
                                        WHERE cache_key = ?
                                          AND kind = 'leck_record'
                                          AND status = 'available'
                                          AND storage_key = ?
                                        """,
                                        (new_sk, zst_sz, zst_sha, f"zstd:{args.zstd_level}", ck, old_sk),
                                    )
                                    rw.execute("COMMIT")
                                    return int(cur.rowcount or 0)
                                except Exception:
                                    rw.execute("ROLLBACK")
                                    raise
                            except sqlite3.OperationalError as exc:
                                if "locked" in str(exc).lower() and attempt < 7:
                                    time.sleep(0.5 * (attempt + 1))
                                    continue
                                raise
                            finally:
                                rw.close()
                        return 0

                    updated = await asyncio.to_thread(_update_db)

                if updated == 0:
                    await _oss_delete(client, storage, new_sk)
                    return

                # Update local g9ae Leck store & installed marker atomically
                if local_obj_path is not None:
                    rec_dir.mkdir(parents=True, exist_ok=True)
                    new_rec_path = rec_dir / f"{full_k[m]}.leck"
                    fd, tmp_r = tempfile.mkstemp(dir=rec_dir, prefix=".rekey-")
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(rec_bytes)
                        os.chmod(tmp_r, 0o644)
                        os.replace(tmp_r, new_rec_path)
                    finally:
                        if os.path.exists(tmp_r):
                            os.unlink(tmp_r)
                    # Update installed marker to point to new unified key
                    inst_doc = json.dumps(
                        {"files": sorted([f"objects/{obj_sha}", f"records/{full_k[m]}.leck"]), "bundle_bytes": zst_sz},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    fd2, tmp_m = tempfile.mkstemp(dir=inst_dir, prefix=".inst-")
                    try:
                        with os.fdopen(fd2, "wb") as fh:
                            fh.write(inst_doc)
                        os.chmod(tmp_m, 0o644)
                        os.replace(tmp_m, ip)
                    finally:
                        if os.path.exists(tmp_m):
                            os.unlink(tmp_m)

                async with io_lock:
                    with del_queue_path.open("a", encoding="utf-8") as fh:
                        fh.write(
                            json.dumps(
                                {
                                    "cache_key": ck,
                                    "module": m,
                                    "old_storage_key": old_sk,
                                    "delete_after_ts": time.time() + delete_delay_s,
                                }
                            )
                            + "\n"
                        )
                    with done_log.open("a", encoding="utf-8") as fh:
                        fh.write(
                            json.dumps(
                                {
                                    "cache_key": ck,
                                    "module": m,
                                    "std_key": std_k[m],
                                    "full_key": full_k[m],
                                    "obj_sha": obj_sha,
                                    "size_bytes": zst_sz,
                                }
                            )
                            + "\n"
                        )

                counts["rekeyed"] += 1
                bytes_rekeyed += zst_sz
                total_done = sum(counts.values())
                if counts["rekeyed"] <= 10 or counts["rekeyed"] % 500 == 0:
                    LOG.info(
                        "[%.1fs] progress %d/%d: rekeyed=%d (%.2f GiB) already_full=%d mismatch=%d err=%d",
                        time.monotonic() - t0,
                        total_done,
                        len(order),
                        counts["rekeyed"],
                        bytes_rekeyed / (1024**3),
                        counts["already_full"],
                        counts["mismatch"],
                        counts["error"],
                    )
            except Exception as exc:
                counts["error"] += 1
                LOG.warning("Error processing %s (%s): %s", m, ck[:12], exc)
            finally:
                if tmp_dl is not None:
                    tmp_dl.unlink(missing_ok=True)
                if tmp_out is not None:
                    tmp_out.unlink(missing_ok=True)

        # Process in bounded chunks to keep memory flat
        chunk_size = 256
        for i in range(0, len(order), chunk_size):
            if stop_event.is_set():
                break
            batch = order[i : i + chunk_size]
            await asyncio.gather(*(_process_one(m) for m in batch))

        LOG.info(
            "[%.1fs] FINISHED: ready=%d rekeyed=%d would_rekey=%d (%.2f GiB) already_full=%d mismatch=%d error=%d",
            time.monotonic() - t0,
            len(order),
            counts["rekeyed"],
            counts["would_rekey"],
            bytes_rekeyed / (1024**3),
            counts["already_full"],
            counts["mismatch"],
            counts["error"],
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-replay unified-baseline Leck re-keyer")
    parser.add_argument("--master-config", default="/etc/goldbach-ci-v4/master.toml")
    parser.add_argument("--worker-config", default="/etc/goldbach-ci-v4/worker.toml")
    parser.add_argument("--proof-repo", default="/var/lib/goldbach-ci-v4/proof-repo.git")
    parser.add_argument("--state-dir", default="/var/lib/goldbach-ci-v4/rekey_state")
    parser.add_argument("--work-dir", default="/var/lib/goldbach-ci-v4/rekey_work")
    parser.add_argument("--max-lanes", type=int, default=12)
    parser.add_argument("--hash-threads", type=int, default=16)
    parser.add_argument("--max-cpu-pct", type=float, default=75.0)
    parser.add_argument("--zstd-level", type=int, default=4)
    parser.add_argument("--include-remote-std", action="store_true", default=True)
    parser.add_argument("--no-include-remote-std", dest="include_remote_std", action="store_false")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
