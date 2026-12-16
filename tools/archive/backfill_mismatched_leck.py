#!/usr/bin/env python3
"""Low-priority background Leck replay backfill for race-mismatched cache_objects.

Reads `/var/lib/goldbach-ci-v4/rekey_state/rekey_mismatches.jsonl` (produced by
`tools/rekey_unified_baseline.py` for pre-v4.5.21 parallel `.olean` overwrite races
or non-standard import headers), replays each mismatched module cleanly with
`leck verify --prepared` under the unified full base snapshot, publishes the fresh
Zstd-compressed `.r.leck.tar.zst` to OSS, atomically updates `master.sqlite`, and
queues the replaced OSS object for delayed deletion.

Also supports `--reap-deletes` to reap expired objects from `rekey_delete_queue.jsonl`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict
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
from goldbach_ci.shared.policy import module_from_relpath, parse_imports_fast, relpath_from_module  # noqa: E402
from goldbach_ci.worker.leck_runner import (  # noqa: E402
    _parse_json_tail,
    compute_baseline_identity,
    discover_base_olean_dirs,
    export_module_leck_bundle_to_file,
    install_leck_bundle_manifest_from_file,
)

LOG = logging.getLogger("gbci.backfill_mismatches")

FULL_MODS = ["Mathlib", "ResearchSupport.Defs", "Main", "Statements"]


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
        out[mod] = [
            imp
            for imp in parse_imports_fast(body[:65536].decode("utf-8", errors="ignore"))
            if imp.startswith("Conjectures.")
        ]
    th.join()
    proc.wait()
    return out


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


def _decompress_zst(src: Path, dst: Path) -> None:
    assert _zstd is not None
    dst.parent.mkdir(parents=True, exist_ok=True)
    with _zstd.open(src, "rb") as in_fh, dst.open("wb") as out_fh:
        while True:
            chunk = in_fh.read(1024 * 1024)
            if not chunk:
                break
            out_fh.write(chunk)


async def _reap_delete_queue(
    client: httpx2.AsyncClient,
    storage: OssStorage,
    db_path: Path,
    queue_path: Path,
) -> tuple[int, int]:
    if not queue_path.is_file():
        return 0, 0
    items: list[dict] = []
    for line in queue_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if not items:
        return 0, 0
    now = time.time()
    due = [it for it in items if float(it.get("delete_after_ts", 0)) <= now]
    pending = [it for it in items if float(it.get("delete_after_ts", 0)) > now]
    if not due:
        return 0, len(pending)

    ro = _open_ro_db(db_path)
    try:
        still_ref: set[str] = set()
        for it in due:
            sk = str(it.get("old_storage_key") or "")
            if not sk:
                continue
            row = ro.execute(
                "SELECT 1 FROM cache_objects WHERE storage_key = ? AND status = 'available' LIMIT 1",
                (sk,),
            ).fetchone()
            if row is not None:
                still_ref.add(sk)
    finally:
        ro.close()

    sem = asyncio.Semaphore(16)
    deleted = 0
    retry: list[dict] = []

    async def _del_one(it: dict) -> None:
        nonlocal deleted
        sk = str(it.get("old_storage_key") or "")
        if not sk or sk in still_ref:
            return
        async with sem:
            ok = await _oss_delete(client, storage, sk)
        if ok:
            deleted += 1
        else:
            retry.append(it)

    await asyncio.gather(*(_del_one(it) for it in due))
    kept = [*pending, *retry]
    tmp = queue_path.with_suffix(".jsonl.tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        for it in kept:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")
    os.replace(tmp, queue_path)
    LOG.info("Reaped %d expired old OSS object(s) (remaining=%d)", deleted, len(kept))
    return deleted, len(kept)


async def run(args: argparse.Namespace) -> None:
    t0 = time.monotonic()
    mcfg = MasterConfig.load(Path(args.master_config))
    wcfg = WorkerConfig.load(Path(args.worker_config))
    db_path = Path(mcfg.db_path)
    storage = build_storage(mcfg)
    if not isinstance(storage, OssStorage):
        raise RuntimeError(f"OssStorage required, got {type(storage)}")

    state_dir = Path(args.state_dir)
    del_queue_path = state_dir / "rekey_delete_queue.jsonl"

    async with httpx2.AsyncClient(timeout=300.0) as client:
        if args.reap_deletes:
            await _reap_delete_queue(client, storage, db_path, del_queue_path)
            if args.reap_only:
                return

        mismatch_path = state_dir / "rekey_mismatches.jsonl"
        done_path = state_dir / "backfill_done.jsonl"
        if not mismatch_path.is_file():
            LOG.info("No mismatch file at %s; nothing to backfill.", mismatch_path)
            return

        already_done: set[str] = set()
        if done_path.is_file():
            for line in done_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    already_done.add(str(json.loads(line).get("cache_key") or ""))
                except json.JSONDecodeError:
                    continue

        mismatches: dict[str, str] = {}  # module -> cache_key
        for line in mismatch_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                mod = str(d.get("module") or "")
                ck = str(d.get("cache_key") or "")
                if mod and ck and ck not in already_done:
                    mismatches[mod] = ck
            except json.JSONDecodeError:
                continue

        if not mismatches:
            LOG.info("All mismatches already backfilled (%d done).", len(already_done))
            return

        ro = _open_ro_db(db_path)
        try:
            olean_rows = {
                mod: (ck, sk, int(sz), str(comp or ""))
                for ck, mod, sk, sz, comp in ro.execute(
                    "SELECT cache_key, module, storage_key, size_bytes, compression "
                    "FROM cache_objects WHERE kind='olean' AND status='available'"
                ).fetchall()
            }
            leck_rows = {
                mod: (ck, sk, int(sz), str(comp or ""))
                for ck, mod, sk, sz, comp in ro.execute(
                    "SELECT cache_key, module, storage_key, size_bytes, compression "
                    "FROM cache_objects WHERE kind='leck_record' AND status='available'"
                ).fetchall()
            }
        finally:
            ro.close()

        all_imps = await asyncio.to_thread(_parse_repo_imports, Path(args.proof_repo))
        base_dir = Path(wcfg.base_dir)
        base_dirs = discover_base_olean_dirs(base_dir)
        full_id = compute_baseline_identity(base_dir, base_dirs, FULL_MODS)

        cache_root = Path(wcfg.cache_dir)
        olean_dir = cache_root / "olean"
        oh_dir = cache_root / "olean_hashes"
        leck_root = cache_root / "leck"
        inst_dir = leck_root / "installed"
        work_root = Path(args.work_dir)
        work_root.mkdir(parents=True, exist_ok=True)
        delete_delay_s = max(int(mcfg.storage.presign_ttl_seconds) + 300, 1800)

        # Group mismatches into weakly connected components over their induced subgraph
        parent: dict[str, str] = {m: m for m in mismatches}

        def _find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def _union(a: str, b: str) -> None:
            ra, rb = _find(a), _find(b)
            if ra != rb:
                parent[ra] = rb

        for m in mismatches:
            for d in all_imps.get(m, ()):
                if d in mismatches:
                    _union(m, d)

        comp_map: dict[str, list[str]] = defaultdict(list)
        for m in mismatches:
            comp_map[_find(m)].append(m)

        # Sort smallest components first for quick wins
        components = sorted(comp_map.values(), key=len)
        LOG.info(
            "[%.1fs] Backfilling %d mismatched modules across %d components (jobs=%d)",
            time.monotonic() - t0,
            len(mismatches),
            len(components),
            args.leck_jobs,
        )

        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass

        psutil.cpu_percent(interval=None)
        lean_bin_dir = str(Path(wcfg.lean_bin).resolve().parent)

        ok_mods = 0
        fail_mods = 0

        for comp_idx, comp_targets in enumerate(components, 1):
            if stop_event.is_set():
                break

            # Pause if cluster CPU is very busy
            while not stop_event.is_set() and psutil.cpu_percent(interval=None) > float(args.max_cpu_pct):
                await asyncio.sleep(2.0)

            # Collect full transitive closure of Conjectures.* deps
            closure: list[str] = []
            seen: set[str] = set()
            missing_dep = False

            def _dfs(m: str) -> None:
                nonlocal missing_dep
                if m in seen:
                    return
                seen.add(m)
                for d in all_imps.get(m, ()):
                    if d in olean_rows:
                        _dfs(d)
                if m not in olean_rows:
                    missing_dep = True
                else:
                    closure.append(m)

            for t in comp_targets:
                _dfs(t)

            if missing_dep or not closure:
                LOG.warning("[%d/%d] Skipping component (%d mods): missing olean in DB", comp_idx, len(components), len(comp_targets))
                fail_mods += len(comp_targets)
                continue

            comp_dir = Path(tempfile.mkdtemp(prefix=f"bf-{comp_idx}-", dir=work_root))
            out_root = comp_dir / "out"
            out_root.mkdir(parents=True, exist_ok=True)
            try:
                # 1. Stage .olean files + install non-target ancestor leck bundles
                sem_dl = asyncio.Semaphore(8)
                target_set = set(comp_targets)
                prepared_modules: list[dict] = []

                async def _stage_one(m: str) -> dict:
                    ck, sk, _sz, comp = olean_rows[m]
                    rel = relpath_from_module(m).removeprefix("lean/")
                    dst_olean = (out_root / rel).with_suffix(".olean")
                    dst_olean.parent.mkdir(parents=True, exist_ok=True)
                    local_ol = olean_dir / f"{ck}.olean"
                    sha_hex: str | None = None
                    if local_ol.is_file():
                        try:
                            os.link(local_ol, dst_olean)
                        except OSError:
                            await asyncio.to_thread(shutil.copyfile, local_ol, dst_olean)
                        hf = oh_dir / f"{ck}.json"
                        if hf.is_file():
                            try:
                                d = json.loads(hf.read_text(encoding="utf-8"))
                                if d.get("size") == dst_olean.stat().st_size:
                                    sha_hex = d.get("sha256")
                            except Exception:
                                pass
                    else:
                        tmp_ol = comp_dir / f"ol-{ck[:16]}.tmp"
                        async with sem_dl:
                            await _oss_get_to_file(client, storage, sk, tmp_ol)
                        if comp.startswith("zstd") or sk.endswith(".zst"):
                            await asyncio.to_thread(_decompress_zst, tmp_ol, dst_olean)
                            tmp_ol.unlink(missing_ok=True)
                        else:
                            os.replace(tmp_ol, dst_olean)
                    if not sha_hex:
                        sha_hex = await asyncio.to_thread(sha256_file, dst_olean)

                    # Ensure ancestor leck bundle is installed locally so leck verify reuses it in 0ms
                    if m not in target_set and m in leck_rows:
                        lck, lsk, _lsz, _lcomp = leck_rows[m]
                        if not (inst_dir / f"{lck}.json").is_file():
                            tmp_lr = comp_dir / f"lr-{lck[:16]}.tar.zst"
                            try:
                                async with sem_dl:
                                    await _oss_get_to_file(client, storage, lsk, tmp_lr)
                                await asyncio.to_thread(install_leck_bundle_manifest_from_file, leck_root, tmp_lr)
                            except Exception as exc:
                                LOG.debug("Ancestor leck prefetch skip %s: %s", m, exc)
                            finally:
                                tmp_lr.unlink(missing_ok=True)

                    return {"name": m, "path": str(dst_olean), "sha256": [sha_hex]}

                prepared_modules = await asyncio.gather(*(_stage_one(m) for m in closure))

                manifest = {
                    "targets": comp_targets,
                    "modules": prepared_modules,
                    "baseline": {
                        "modules": FULL_MODS,
                        "identity": full_id,
                        "search_path": [str(d) for d in base_dirs],
                    },
                }
                prep_file = comp_dir / "prepared.json"
                prep_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

                env = dict(os.environ)
                env["PATH"] = f"{lean_bin_dir}:{env.get('PATH', '')}"
                env["LEAN_PATH"] = os.pathsep.join([str(out_root), *(str(d) for d in base_dirs)])
                env["LECK_WORKER"] = wcfg.leck_worker_bin
                env["RUST_MIN_STACK"] = str(128 * 1024 * 1024)
                env["TMPDIR"] = str(comp_dir)

                # Run leck verify (with 2j1t -> 1j1t OOM fallback)
                report: dict | None = None
                ladder = [args.leck_jobs, 1] if args.leck_jobs > 1 else [1]
                t_rep = time.monotonic()
                for j_val in ladder:
                    cmd = [
                        wcfg.leck_bin,
                        "verify",
                        "--prepared",
                        str(prep_file),
                        "--artifact-dir",
                        str(leck_root),
                        "-j",
                        str(j_val),
                        "-t",
                        "1",
                        "--json",
                    ]
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        cmd,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=int(args.timeout_s),
                    )
                    report = _parse_json_tail(proc.stdout)
                    if proc.returncode == 0 and report is not None:
                        break
                    LOG.warning(
                        "[%d/%d] leck verify -j%d rc=%d err=%s",
                        comp_idx,
                        len(components),
                        j_val,
                        proc.returncode,
                        (proc.stderr or proc.stdout or "")[-240:],
                    )

                if not report or not isinstance(report.get("modules"), list):
                    fail_mods += len(comp_targets)
                    continue

                # Map verified module keys from report (`leck verify` uses `name`, `leck match` uses `module`)
                key_by_mod: dict[str, str] = {}
                for entry in report["modules"]:
                    if not isinstance(entry, dict):
                        continue
                    mod_key_name = entry.get("name") or entry.get("module")
                    if mod_key_name and entry.get("key"):
                        if entry.get("state") in ("replayed", "reused") or entry.get("outcome") == "verified":
                            key_by_mod[str(mod_key_name)] = str(entry["key"])

                # Upload fresh .r.leck.tar.zst for every target in this component
                comp_ok = 0
                for m in comp_targets:
                    rkey = key_by_mod.get(m)
                    if not rkey or m not in leck_rows:
                        fail_mods += 1
                        continue
                    ck, old_sk, _old_sz, _old_comp = leck_rows[m]
                    if old_sk.endswith(".r.leck.tar.zst"):
                        new_sk = old_sk.removesuffix(".r.leck.tar.zst") + ".r2.leck.tar.zst"
                    elif old_sk.endswith(".u.leck.tar.zst"):
                        new_sk = old_sk.removesuffix(".u.leck.tar.zst") + ".r.leck.tar.zst"
                    elif old_sk.endswith(".leck.tar.zst"):
                        new_sk = old_sk.removesuffix(".leck.tar.zst") + ".r.leck.tar.zst"
                    elif old_sk.endswith(".leck.tar.gz"):
                        new_sk = old_sk.removesuffix(".leck.tar.gz") + ".r.leck.tar.zst"
                    else:
                        new_sk = old_sk + ".r.zst"

                    pkg_path = comp_dir / f"{ck[:16]}.r.leck.tar.zst"
                    manifest_files: list[str] = []
                    pkg_sz = await asyncio.to_thread(
                        export_module_leck_bundle_to_file,
                        leck_root,
                        m,
                        pkg_path,
                        zstd_level=int(args.zstd_level),
                        out_manifest=manifest_files,
                        record_key=rkey,
                    )
                    if not pkg_sz or not manifest_files:
                        fail_mods += 1
                        continue

                    zst_sha, zst_md5 = await asyncio.to_thread(sha256_and_md5_b64_file, pkg_path)
                    await _oss_put_file(client, storage, new_sk, pkg_path, pkg_sz, zst_md5)

                    def _update_db(
                        _new_sk: str = new_sk,
                        _pkg_sz: int = pkg_sz,
                        _zst_sha: str = zst_sha,
                        _ck: str = ck,
                        _old_sk: str = old_sk,
                    ) -> int:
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
                                        (_new_sk, _pkg_sz, _zst_sha, f"zstd:{args.zstd_level}", _ck, _old_sk),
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
                        continue

                    # Update local installed marker
                    inst_doc = json.dumps(
                        {"files": sorted(manifest_files), "bundle_bytes": pkg_sz},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    ip = inst_dir / f"{ck}.json"
                    fd, tmp_m = tempfile.mkstemp(dir=inst_dir, prefix=".inst-")
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(inst_doc)
                        os.chmod(tmp_m, 0o644)
                        os.replace(tmp_m, ip)
                    finally:
                        if os.path.exists(tmp_m):
                            os.unlink(tmp_m)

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
                    with done_path.open("a", encoding="utf-8") as fh:
                        fh.write(
                            json.dumps(
                                {
                                    "cache_key": ck,
                                    "module": m,
                                    "full_key": rkey,
                                    "size_bytes": pkg_sz,
                                }
                            )
                            + "\n"
                        )
                    comp_ok += 1
                    ok_mods += 1

                LOG.info(
                    "[%d/%d] Backfilled %d/%d mods in %.1fs (total ok=%d fail=%d)",
                    comp_idx,
                    len(components),
                    comp_ok,
                    len(comp_targets),
                    time.monotonic() - t_rep,
                    ok_mods,
                    fail_mods,
                )
            except Exception as exc:
                LOG.warning("[%d/%d] Component error: %s", comp_idx, len(components), exc)
                fail_mods += len(comp_targets)
            finally:
                shutil.rmtree(comp_dir, ignore_errors=True)

        LOG.info(
            "[%.1fs] BACKFILL FINISHED: ok=%d fail=%d",
            time.monotonic() - t0,
            ok_mods,
            fail_mods,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Backfill race-mismatched Leck records via leck verify")
    parser.add_argument("--master-config", default="/etc/goldbach-ci-v4/master.toml")
    parser.add_argument("--worker-config", default="/etc/goldbach-ci-v4/worker.toml")
    parser.add_argument("--proof-repo", default="/var/lib/goldbach-ci-v4/proof-repo.git")
    parser.add_argument("--state-dir", default="/var/lib/goldbach-ci-v4/rekey_state")
    parser.add_argument("--work-dir", default="/var/lib/goldbach-ci-v4/backfill_work")
    parser.add_argument("--leck-jobs", type=int, default=2)
    parser.add_argument("--timeout-s", type=int, default=1800)
    parser.add_argument("--max-cpu-pct", type=float, default=75.0)
    parser.add_argument("--zstd-level", type=int, default=4)
    parser.add_argument("--reap-deletes", action="store_true")
    parser.add_argument("--reap-only", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
