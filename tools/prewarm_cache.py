#!/opt/goldbach-ci-v4/.venv/bin/python
"""Low-priority bottom-up topological .olean cache pre-warmer for Goldbach CI v4.

Compiles uncached official modules from `proof-repo.git` (`refs/heads/main`) strictly in
bottom-up DAG dependency order, publishes `.olean`s into SharedLocalCache + OSS + `master.sqlite`,
and dynamically yields whenever live CI has queued jobs, high worker occupancy, or low RAM/disk.
"""

from __future__ import annotations

import argparse
import asyncio
import heapq
import json
import logging
import os
import shutil
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import psutil

from goldbach_ci.master.scheduler import MasterRuntime
from goldbach_ci.master.storage import build_storage
from goldbach_ci.shared.config import MasterConfig, WorkerConfig
from goldbach_ci.shared.hashing import (
    OLEAN_SPLIT_MAX_WIRE_BYTES,
    compute_cache_key,
    decode_olean_file,
    sha256_and_md5_b64_file,
    sha256_bytes,
    sha256_file,
)
from goldbach_ci.shared.policy import parse_imports_fast, relpath_from_module
from goldbach_ci.shared.protocol import ArtifactKind
from goldbach_ci.worker.cache import SharedLocalCache
from goldbach_ci.worker.leck_runner import discover_base_olean_dirs

LOG = logging.getLogger("goldbach_ci.prewarm")


def utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def load_repo_dag(repo_dir: Path, active_snap: str, lean_version: str):
    """Read all lean/Conjectures/**/*.lean from refs/heads/main and compute exact DAG + cache keys."""
    head_sha = subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", "refs/heads/main"], text=True
    ).strip()
    ls_out = subprocess.check_output(
        ["git", "-C", str(repo_dir), "ls-tree", "-r", "refs/heads/main", "lean/Conjectures"],
        text=True,
    )
    entries: list[tuple[str, str, str]] = []
    for line in ls_out.splitlines():
        meta, path = line.split("\t", 1)
        if not path.endswith(".lean"):
            continue
        _, typ, oid = meta.split(" ", 2)
        if typ == "blob":
            mod = path.removeprefix("lean/").removesuffix(".lean").replace("/", ".")
            entries.append((mod, path, oid))

    all_mods = {m for m, _, _ in entries}
    mod_oid = {m: oid for m, _, oid in entries}
    mod_rel = {m: path for m, path, _ in entries}

    proc = subprocess.Popen(
        ["git", "-C", str(repo_dir), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _feed() -> None:
        for _, _, oid in entries:
            proc.stdin.write((oid + "\n").encode("ascii"))
        proc.stdin.close()

    th = threading.Thread(target=_feed, daemon=True)
    th.start()

    mod_sha: dict[str, str] = {}
    mod_size: dict[str, int] = {}
    mod_deps: dict[str, list[str]] = {}

    for mod, _path, _oid in entries:
        header = proc.stdout.readline().decode("ascii")
        _, _, sz_s = header.strip().split(" ", 2)
        sz = int(sz_s)
        data = proc.stdout.read(sz)
        proc.stdout.read(1)
        mod_sha[mod] = sha256_bytes(data)
        mod_size[mod] = sz
        text = data.decode("utf-8", errors="replace")
        mod_deps[mod] = [imp for imp in parse_imports_fast(text) if imp in all_mods]

    th.join()
    proc.wait()

    cache_keys: dict[str, str] = {}
    visiting: set[str] = set()

    def _resolve(m: str) -> str:
        if m in cache_keys:
            return cache_keys[m]
        if m in visiting:
            return "cycle"
        visiting.add(m)
        dep_keys = [_resolve(d) for d in mod_deps.get(m, [])]
        visiting.remove(m)
        ck = compute_cache_key(
            base_snapshot_id=active_snap,
            lean_version_id=lean_version,
            module=m,
            source_sha256=mod_sha[m],
            direct_import_keys=dep_keys,
        )
        cache_keys[m] = ck
        return ck

    for m in sorted(all_mods):
        _resolve(m)

    return head_sha, all_mods, mod_oid, mod_rel, mod_size, mod_deps, cache_keys


def read_blob(repo_dir: Path, oid: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(repo_dir), "cat-file", "blob", oid])


def query_available_olean_keys(db_path: Path) -> set[str]:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15.0)
    try:
        return {
            r[0]
            for r in con.execute(
                "SELECT cache_key FROM cache_objects WHERE kind = 'olean' AND status = 'available'"
            )
        }
    finally:
        con.close()


def register_olean_in_db(
    db_path: Path,
    *,
    cache_key: str,
    module: str,
    storage_key: str,
    size_bytes: int,
    sha256: str,
    compression: str = "",
) -> None:
    con = sqlite3.connect(str(db_path), timeout=30.0, isolation_level="IMMEDIATE")
    try:
        con.execute("PRAGMA busy_timeout = 30000")
        con.execute("PRAGMA synchronous = NORMAL")
        con.execute("PRAGMA wal_autocheckpoint = 0")
        con.execute(
            """
            INSERT INTO cache_objects (
                cache_key, kind, module, base_snapshot_id, storage_key, size_bytes, sha256, compression, status, created_at
            ) VALUES (?, 'olean', ?, '', ?, ?, ?, ?, 'available', ?)
            ON CONFLICT(cache_key, kind) DO UPDATE SET
                storage_key = excluded.storage_key,
                size_bytes = excluded.size_bytes,
                sha256 = excluded.sha256,
                compression = excluded.compression,
                status = 'available'
            WHERE cache_objects.status != 'available'
            """,
            (cache_key, module, storage_key, size_bytes, sha256, compression, utc_iso()),
        )
        con.commit()
    except Exception:
        try:
            con.rollback()
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()


def prewarm_priority_key(
    module: str, *, depth: int, reach: int, size_bytes: int
) -> tuple[int, int, int, int, int, str]:
    """Schedule shared dependency foundations (`reach > 0`) ahead of leaf-only modules (`reach == 0`).

    This ensures high-fanout prerequisites across all namespaces (OddPerfect, Erdos,
    EmberEdisonNumberTheory, Goldbach, etc.) are warmed before grinding 100-500 MiB
    zero-reach leaf `Cuts/Task*` files.
    """
    ns = module.split(".")[1] if "." in module else module
    ns_rank = 0 if ns in ("Goldbach", "Cuts") else 1
    leaf_rank = 0 if reach > 0 else 1
    return (leaf_rank, depth, -reach, ns_rank, size_bytes, module)


def compute_module_timeout(src_bytes: int, module_timeout_s: int) -> int:
    """Return effective per-module compile timeout in seconds."""
    base = max(60, int(module_timeout_s))
    if src_bytes >= 1024 * 1024:
        return max(base, 1800)
    return base


def is_interrupted_returncode(rc: int | None) -> bool:
    """Return True when a child process exited due to SIGTERM/SIGINT rather than a build failure."""
    return rc in (-15, -2, 143, 130)


def is_retryable_failure_reason(reason: str) -> bool:
    """Return True for prior failure records caused by timeout, external signal, OOM (empty rc=1), or thread/resource exhaustion."""
    r = (reason or "").strip()
    if r in ("rc=1", "rc=1:"):
        return True
    return r.startswith(("timeout", "rc=-15", "rc=-2", "rc=143", "rc=130", "rc=255"))


def desired_concurrency(
    db_path: Path, cache_root: Path, max_lanes: int, mem_max_mb: int = 24576
) -> tuple[int, str]:
    """Return (allowed_lanes, reason). Dynamically yields to live CI load, RAM, and disk."""
    du = shutil.disk_usage(cache_root)
    free_gb = du.free / (1024**3)
    if free_gb < 100.0:
        return 0, f"disk_low({free_gb:.1f}GiB)"

    vm = psutil.virtual_memory()
    avail_gb = vm.available / (1024**3)
    if avail_gb < 48.0:
        return 0, f"ram_low({avail_gb:.1f}GiB)"

    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    try:
        queued = con.execute("SELECT COUNT(*) FROM jobs WHERE status = 'queued'").fetchone()[0]
        running_grh = con.execute(
            "SELECT COUNT(*) FROM jobs WHERE tier = 'grh' AND status IN ('running', 'leased')"
        ).fetchone()[0]
    finally:
        con.close()

    if queued > 0:
        return 0, f"queue_active(queued={queued}, running_grh={running_grh})"
    if running_grh >= 6:
        return 0, f"grh_busy(running_grh={running_grh})"
    if running_grh >= 4 or avail_gb < 80.0:
        return min(2, max_lanes), f"moderate(running_grh={running_grh}, ram={avail_gb:.0f}GiB)"
    lane_ram_gb = max(10.0, (max(4096, int(mem_max_mb)) / 1024.0) * 0.5)
    ram_budget_lanes = max(1, int((avail_gb - 64.0) // lane_ram_gb))
    if running_grh >= 2 or avail_gb < 140.0:
        mid_cap = max(3, max_lanes // 2)
        return min(mid_cap, max_lanes, ram_budget_lanes), f"light(running_grh={running_grh}, ram={avail_gb:.0f}GiB)"
    return min(max_lanes, ram_budget_lanes), f"idle(running_grh={running_grh}, ram={avail_gb:.0f}GiB)"


async def main() -> None:
    parser = argparse.ArgumentParser(description="Bottom-up topological .olean cache pre-warmer")
    parser.add_argument("--plan-only", action="store_true", help="Print DAG layer plan and exit")
    parser.add_argument("--max-lanes", type=int, default=3, help="Max concurrent compile lanes (default 3)")
    parser.add_argument("--threads", type=int, default=2, help="Lean threads per lane (default 2)")
    parser.add_argument(
        "--module-timeout",
        type=int,
        default=600,
        help="Per-module compile timeout in seconds (default 600; >=1 MiB modules get at least 1800s)",
    )
    parser.add_argument(
        "--mem-max-mb",
        type=int,
        default=65536,
        help="cgroup MemoryMax in MiB per compile lane (default 65536)",
    )
    parser.add_argument(
        "--mem-swap-mb",
        type=int,
        default=0,
        help="cgroup MemorySwapMax in MiB per compile lane (default 0 = 1:1 with --mem-max-mb)",
    )
    parser.add_argument(
        "--tasks-max",
        type=int,
        default=4096,
        help="cgroup TasksMax per compile lane (default 4096)",
    )
    parser.add_argument(
        "--retry-timeouts",
        action="store_true",
        help="Drop prior timeout/interrupted/transient (rc=255) entries from prewarm-failed.json before sweeping",
    )
    parser.add_argument("--limit", type=int, default=0, help="Optional cap on modules to compile (0=all)")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s [prewarm] %(message)s",
    )

    mcfg = MasterConfig.load(Path("/etc/goldbach-ci-v4/master.toml"))
    wcfg = WorkerConfig.load(Path("/etc/goldbach-ci-v4/worker.toml"))
    db_path = Path(mcfg.db_path)
    repo_dir = Path(mcfg.github_sync.local_git_dir)
    cache = SharedLocalCache(Path(wcfg.cache_dir), max_gb=wcfg.max_cache_gb)
    base_dir = Path(wcfg.base_dir)
    snap_file = base_dir / "SNAPSHOT_ID"
    active_snap = snap_file.read_text(encoding="ascii").strip() if snap_file.is_file() else ""
    base_olean_dirs = discover_base_olean_dirs(base_dir)

    LOG.info("Scanning %s (SNAPSHOT_ID=%r)...", repo_dir, active_snap)
    head_sha, all_mods, mod_oid, mod_rel, mod_size, mod_deps, cache_keys = load_repo_dag(
        repo_dir, active_snap, wcfg.expected_lean_version
    )
    avail_keys = query_available_olean_keys(db_path)

    uncached = {m for m in all_mods if cache_keys[m] not in avail_keys}
    LOG.info(
        "HEAD=%s total=%d cached=%d uncached=%d",
        head_sha[:12],
        len(all_mods),
        len(all_mods) - len(uncached),
        len(uncached),
    )

    if not uncached:
        LOG.info("All official modules are already cached! Nothing to do.")
        return

    # Build strict bottom-up DAG over uncached modules
    in_degree: dict[str, int] = {}
    dependents: dict[str, list[str]] = defaultdict(list)
    uncached_deps: dict[str, list[str]] = {}
    for m in uncached:
        udeps = [d for d in mod_deps[m] if d in uncached]
        uncached_deps[m] = udeps
        in_degree[m] = len(udeps)
        for d in udeps:
            dependents[d].append(m)

    # Compute exact topological depth (0 = zero uncached deps, pure bottom layer)
    topo_depth: dict[str, int] = {}
    visiting: set[str] = set()

    def _depth(m: str) -> int:
        if m in topo_depth:
            return topo_depth[m]
        if m in visiting:
            return 0
        visiting.add(m)
        udeps = uncached_deps.get(m, [])
        d = 0 if not udeps else 1 + max(_depth(x) for x in udeps)
        visiting.remove(m)
        topo_depth[m] = d
        return d

    for m in uncached:
        _depth(m)

    # Compute transitive downstream reach (how many uncached modules depend on m)
    reach_cache: dict[str, int] = {}

    def _downstream_set(m: str, seen: set[str]) -> set[str]:
        if m in seen:
            return set()
        seen.add(m)
        res: set[str] = set()
        for ch in dependents.get(m, []):
            res.add(ch)
            res |= _downstream_set(ch, seen)
        return res

    for m in uncached:
        reach_cache[m] = len(_downstream_set(m, set()))

    depth_hist = Counter(topo_depth.values())
    LOG.info("Bottom-up DAG layers (depth -> count): %s", sorted(depth_hist.items()))
    top_roots = sorted(
        (m for m in uncached if in_degree[m] == 0),
        key=lambda m: (-reach_cache[m], mod_size[m], m),
    )[:15]
    LOG.info("Top 15 depth-0 root uncached modules by downstream reach:")
    for m in top_roots:
        LOG.info("  depth=0 reach=%4d size=%7dB  %s", reach_cache[m], mod_size[m], m)

    if args.plan_only:
        return

    storage = build_storage(mcfg)
    log_jsonl = Path(mcfg.logs_dir) / "prewarm.jsonl"
    failed_state_path = Path("/var/lib/goldbach-ci-v4/prewarm-failed.json")
    prior_failed: dict[str, str] = {}
    if failed_state_path.is_file():
        try:
            prior_failed = json.loads(failed_state_path.read_text(encoding="utf-8"))
        except Exception:
            prior_failed = {}

    def _save_failed_state() -> None:
        tmp = failed_state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(prior_failed, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, failed_state_path)

    if args.retry_timeouts and prior_failed:
        pruned = [k for k, v in prior_failed.items() if is_retryable_failure_reason(v)]
        if pruned:
            for k in pruned:
                prior_failed.pop(k, None)
            _save_failed_state()
            LOG.info(
                "Pruned %d retryable entries from %s (%d remaining)",
                len(pruned),
                failed_state_path,
                len(prior_failed),
            )

    work_base = Path(wcfg.work_dir) / "prewarm-v4"
    src_root = work_base / "src"
    out_root = work_base / "out"
    src_root.mkdir(parents=True, exist_ok=True)
    out_root.mkdir(parents=True, exist_ok=True)
    for d in (work_base, src_root, out_root):
        try:
            os.chmod(d, 0o777)
        except OSError:
            pass

    def _ensure_dir_777(p: Path) -> None:
        p.mkdir(parents=True, exist_ok=True)
        cur = p
        while cur != work_base.parent:
            try:
                os.chmod(cur, 0o777)
            except OSError:
                break
            cur = cur.parent

    # Priority tuple: shared foundations (reach > 0) before leaf-only modules -> bottom-most layer -> highest reach
    def _prio(m: str) -> tuple[int, int, int, int, int, str]:
        return prewarm_priority_key(m, depth=topo_depth[m], reach=reach_cache[m], size_bytes=mod_size[m])

    ready_heap: list[tuple[tuple[int, int, int, int, int, str], str]] = []
    for m in uncached:
        if in_degree[m] == 0:
            heapq.heappush(ready_heap, (_prio(m), m))

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    linked_deps: set[str] = set()
    link_lock = asyncio.Lock()

    async def _ensure_deps_linked(mod: str, client: httpx2.AsyncClient) -> bool:
        """Hardlink all transitive Conjectures.* .olean dependencies of `mod` into out_root."""
        stack = list(mod_deps.get(mod, []))
        closure: set[str] = set()
        while stack:
            d = stack.pop()
            if d in closure:
                continue
            closure.add(d)
            for dd in mod_deps.get(d, []):
                if dd not in closure:
                    stack.append(dd)

        missing_local: list[tuple[str, str]] = []
        async with link_lock:
            for d in closure:
                if d in linked_deps:
                    continue
                d_ck = cache_keys[d]
                hit = cache.get(ArtifactKind.OLEAN, d_ck)
                if hit is not None:
                    rel = relpath_from_module(d).removeprefix("lean/")
                    dst = out_root / Path(rel).with_suffix(".olean")
                    _ensure_dir_777(dst.parent)
                    try:
                        cache.link_or_copy(hit, dst)
                    except OSError:
                        missing_local.append((d, d_ck))
                        continue
                    linked_deps.add(d)
                else:
                    missing_local.append((d, d_ck))

        if not missing_local:
            return True

        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15.0)
        try:
            rows = {}
            for d, d_ck in missing_local:
                r = con.execute(
                    "SELECT storage_key, sha256, size_bytes, compression FROM cache_objects WHERE cache_key=? AND kind='olean' AND status='available'",
                    (d_ck,),
                ).fetchone()
                if r:
                    rows[d] = (d_ck, r[0], r[1] or "", r[2] or 0, r[3] or "")
        finally:
            con.close()

        if len(rows) != len(missing_local):
            return False

        for d, (d_ck, skey, exp_sha, sz, compression) in rows.items():
            grant = storage.presign_get(
                skey, cache_key=d_ck, kind=ArtifactKind.OLEAN, size_bytes=sz, sha256=exp_sha,
                compression=compression, ttl_s=600,
            )
            with tempfile.TemporaryDirectory(dir=work_base, prefix=".prewarm-download-") as temp:
                wire = Path(temp) / "payload"
                downloaded = Path(temp) / "module.olean"
                size = 0
                async with client.stream("GET", grant.url) as resp:
                    resp.raise_for_status()
                    with wire.open("wb") as fh:
                        async for chunk in resp.aiter_bytes(chunk_size=1024 * 1024):
                            size += len(chunk)
                            if size > OLEAN_SPLIT_MAX_WIRE_BYTES:
                                raise ValueError("prewarm cache wire size limit exceeded")
                            await asyncio.to_thread(fh.write, chunk)
                if (sz and size != sz) or (exp_sha and await asyncio.to_thread(sha256_file, wire) != exp_sha):
                    return False
                primary_size, primary_sha = await asyncio.to_thread(
                    decode_olean_file, wire, downloaded, compression=compression,
                    expect_zstd=skey.endswith(".zst"),
                )
                stored = await asyncio.to_thread(cache.put_from_file, ArtifactKind.OLEAN, d_ck, downloaded)
                await asyncio.to_thread(cache.put_olean_sha256, d_ck, primary_sha, primary_size)
                async with link_lock:
                    rel = relpath_from_module(d).removeprefix("lean/")
                    dst = out_root / Path(rel).with_suffix(".olean")
                    _ensure_dir_777(dst.parent)
                    try:
                        cache.link_or_copy(stored, dst)
                    except OSError:
                        cache.link_or_copy(downloaded, dst)
                    linked_deps.add(d)
        return True

    def _append_log(rec: dict) -> None:
        log_jsonl.parent.mkdir(parents=True, exist_ok=True)
        with log_jsonl.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def _record_failed(ckey: str, reason: str) -> None:
        prior_failed[ckey] = reason
        _save_failed_state()

    def _clear_failed(ckey: str) -> None:
        if ckey in prior_failed:
            prior_failed.pop(ckey, None)
            _save_failed_state()

    lean_path_str = os.pathsep.join([str(out_root), *(str(d) for d in base_olean_dirs if d.exists())])
    lean_bin = wcfg.lean_bin
    lean_bin_dir = str(Path(lean_bin).resolve().parent)

    stats = {
        "compiled": 0,
        "skipped_already": 0,
        "skipped_prior_fail": 0,
        "failed": 0,
        "interrupted": 0,
        "blocked": 0,
        "bytes": 0,
    }
    t_start = time.monotonic()

    def _mark_blocked_descendants(root_mod: str) -> int:
        cnt = 0
        q = list(dependents.get(root_mod, []))
        seen = set()
        while q:
            ch = q.pop()
            if ch in seen:
                continue
            seen.add(ch)
            cnt += 1
            for nxt in dependents.get(ch, []):
                if nxt not in seen:
                    q.append(nxt)
        return cnt

    async def _compile_and_publish(mod: str, client: httpx2.AsyncClient) -> bool:
        ckey = cache_keys[mod]
        t0 = time.monotonic()

        if ckey in prior_failed:
            stats["skipped_prior_fail"] += 1
            return False

        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
        try:
            exists = con.execute(
                "SELECT 1 FROM cache_objects WHERE cache_key=? AND kind='olean' AND status='available'",
                (ckey,),
            ).fetchone()
        finally:
            con.close()
        if exists:
            _clear_failed(ckey)
            stats["skipped_already"] += 1
            return True

        deps_ok = await _ensure_deps_linked(mod, client)
        if not deps_ok:
            stats["failed"] += 1
            _append_log({"ts": utc_iso(), "module": mod, "cache_key": ckey, "status": "dep_missing"})
            return False

        rel = mod_rel[mod].removeprefix("lean/")
        src_file = src_root / rel
        olean_file = out_root / Path(rel).with_suffix(".olean")
        _ensure_dir_777(src_file.parent)
        _ensure_dir_777(olean_file.parent)

        raw_src = await asyncio.to_thread(read_blob, repo_dir, mod_oid[mod])
        await asyncio.to_thread(src_file.write_bytes, raw_src)
        try:
            os.chmod(src_file, 0o644)
        except OSError:
            pass
        for suffix in ("", ".server", ".private", ".split"):
            Path(str(olean_file) + suffix).unlink(missing_ok=True)

        timeout_s = compute_module_timeout(mod_size[mod], args.module_timeout)
        mem_max_mb = max(4096, int(args.mem_max_mb))
        mem_swap_mb = max(16384, int(args.mem_swap_mb)) if int(args.mem_swap_mb) > 0 else max(16384, mem_max_mb)
        tasks_max = max(1024, int(args.tasks_max))
        unit_name = f"gbci-prewarm-{uuid.uuid4().hex[:12]}"
        cmd = [
            "systemd-run",
            f"--unit={unit_name}",
            "--slice=goldbach-ci-workers.slice",
            "--pipe",
            "--wait",
            "--collect",
            "--quiet",
            f"--working-directory={src_root}",
            "--property=MemoryAccounting=yes",
            f"--property=CPUQuota={args.threads * 100}%",
            "--property=Nice=15",
            "--property=IOSchedulingClass=idle",
            f"--property=MemoryMax={mem_max_mb}M",
            f"--property=MemorySwapMax={mem_swap_mb}M",
            f"--property=TasksMax={tasks_max}",
            "--property=LimitFSIZE=1073741824",
            "--property=LimitSTACK=536870912",
            "--property=LimitCORE=0",
            "--property=PrivateNetwork=yes",
            "--property=PrivateTmp=yes",
            "--property=ProtectSystem=strict",
            "--property=NoNewPrivileges=yes",
            f"--uid={wcfg.sandbox_user}",
            f"--setenv=PATH={lean_bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
            f"--setenv=LEAN_PATH={lean_path_str}",
            f"--setenv=LEAN_NUM_THREADS={args.threads}",
            f"--setenv=TMPDIR={work_base}",
            f"--property=ReadOnlyPaths={base_dir}",
            f"--property=ReadOnlyPaths={lean_bin_dir}",
            f"--property=ReadWritePaths={work_base}",
            "--",
            lean_bin,
            f"-j{args.threads}",
            "--tstack=400000",
            f"--root={src_root}",
            "-o",
            str(olean_file),
            str(src_file),
        ]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        timed_out = False
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        except TimeoutError:
            timed_out = True
            proc.kill()
            subprocess.run(["systemctl", "stop", f"{unit_name}.service"], capture_output=True)
            await proc.wait()
            stdout_b, stderr_b = b"", b""

        elapsed_ms = int((time.monotonic() - t0) * 1000)

        if timed_out or proc.returncode != 0 or not olean_file.is_file():
            err_tail = (stderr_b + stdout_b).decode("utf-8", errors="replace").strip()[-400:]
            reason = "timeout" if timed_out else f"rc={proc.returncode}"
            if not timed_out and (stop_event.is_set() or is_interrupted_returncode(proc.returncode)):
                stats["interrupted"] += 1
                _append_log(
                    {
                        "ts": utc_iso(),
                        "module": mod,
                        "cache_key": ckey,
                        "depth": topo_depth[mod],
                        "src_bytes": mod_size[mod],
                        "elapsed_ms": elapsed_ms,
                        "status": "interrupted",
                        "reason": reason,
                    }
                )
                LOG.info("INTR  d=%d %s (%s, %.1fs; not blacklisted)", topo_depth[mod], mod, reason, elapsed_ms / 1000.0)
                src_file.unlink(missing_ok=True)
                return False
            stats["failed"] += 1
            _record_failed(ckey, f"{reason}: {err_tail[:180]}")
            _append_log(
                {
                    "ts": utc_iso(),
                    "module": mod,
                    "cache_key": ckey,
                    "depth": topo_depth[mod],
                    "src_bytes": mod_size[mod],
                    "elapsed_ms": elapsed_ms,
                    "status": "failed",
                    "reason": reason,
                    "tail": err_tail[:240],
                }
            )
            LOG.warning("FAIL  d=%d %s (%s, %.1fs)", topo_depth[mod], mod, reason, elapsed_ms / 1000.0)
            src_file.unlink(missing_ok=True)
            return False

        cache.pin_pending_upload(ckey, ArtifactKind.OLEAN)
        stored_path = await asyncio.to_thread(cache.put_from_file, ArtifactKind.OLEAN, ckey, olean_file)
        primary_size = stored_path.stat().st_size
        primary_sha, primary_md5 = await asyncio.to_thread(sha256_and_md5_b64_file, stored_path)
        await asyncio.to_thread(cache.put_olean_sha256, ckey, primary_sha, primary_size, md5_b64=primary_md5)
        with tempfile.TemporaryDirectory(dir=work_base, prefix=".prewarm-upload-") as temp:
            upload_path, olean_size, sha_hex, md5_b64, compression = await asyncio.to_thread(
                cache.stage_olean_for_upload, stored_path, ckey, Path(temp), level=wcfg.olean_zstd_level
            )
            skey = MasterRuntime.cache_storage_key(ArtifactKind.OLEAN, ckey, mod, compression=compression)
            # Prewarm has no leased upload grant. A digest-qualified key avoids racing a leased PUT.
            skey = f"{skey}.prewarm-{sha_hex}"
            put_grant = storage.presign_put(
                skey,
                cache_key=ckey,
                kind=ArtifactKind.OLEAN,
                size_bytes=olean_size,
                sha256=sha_hex,
                md5_b64=md5_b64,
                compression=compression,
                ttl_s=1800,
            )

            async def _stream(p: Path):
                def _rd(fh):
                    return fh.read(1024 * 1024)

                with p.open("rb") as fh:
                    while True:
                        chunk = await asyncio.to_thread(_rd, fh)
                        if not chunk:
                            break
                        yield chunk

            headers = {**put_grant.headers, "Content-Length": str(olean_size)}
            resp = await client.put(put_grant.url, content=_stream(upload_path), headers=headers)
            resp.raise_for_status()

            await asyncio.to_thread(
                register_olean_in_db,
                db_path,
                cache_key=ckey,
                module=mod,
                storage_key=skey,
                size_bytes=olean_size,
                sha256=sha_hex,
                compression=compression,
            )

        async with link_lock:
            cache.link_or_copy(stored_path, olean_file)
            linked_deps.add(mod)
        cache.unpin_pending_upload(ckey, ArtifactKind.OLEAN)

        src_file.unlink(missing_ok=True)
        _clear_failed(ckey)

        stats["compiled"] += 1
        stats["bytes"] += olean_size
        _append_log(
            {
                "ts": utc_iso(),
                "module": mod,
                "cache_key": ckey,
                "depth": topo_depth[mod],
                "reach": reach_cache[mod],
                "src_bytes": mod_size[mod],
                "olean_bytes": olean_size,
                "elapsed_ms": elapsed_ms,
                "status": "ok",
            }
        )
        if stats["compiled"] % 10 == 0 or olean_size >= 20 * 1024 * 1024 or stats["compiled"] <= 5:
            LOG.info(
                "OK #%d d=%d reach=%d %s (%.2f MiB, %.1fs) | total=%.2f GiB fail=%d ready=%d",
                stats["compiled"],
                topo_depth[mod],
                reach_cache[mod],
                mod,
                olean_size / (1024 * 1024),
                elapsed_ms / 1000.0,
                stats["bytes"] / (1024**3),
                stats["failed"],
                len(ready_heap),
            )
        return True

    in_flight: dict[asyncio.Task[bool], str] = {}
    last_yield_log = 0.0

    try:
        async with httpx2.AsyncClient(
            timeout=httpx2.Timeout(600.0, connect=30.0),
            limits=httpx2.Limits(max_connections=12, max_keepalive_connections=8),
            http2=True,
        ) as client:
            while (ready_heap or in_flight) and not stop_event.is_set():
                if args.limit > 0 and stats["compiled"] >= args.limit:
                    break

                allowed, reason = desired_concurrency(db_path, cache.root, args.max_lanes, args.mem_max_mb)
                if allowed == 0 and not in_flight:
                    now = time.monotonic()
                    if now - last_yield_log >= 60.0:
                        LOG.info("Yielding to live CI: %s (ready=%d compiled=%d)", reason, len(ready_heap), stats["compiled"])
                        last_yield_log = now
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=20.0)
                    except TimeoutError:
                        pass
                    continue

                while ready_heap and len(in_flight) < allowed and not stop_event.is_set():
                    if args.limit > 0 and (stats["compiled"] + len(in_flight)) >= args.limit:
                        break
                    _, mod = heapq.heappop(ready_heap)
                    t = asyncio.create_task(_compile_and_publish(mod, client))
                    in_flight[t] = mod

                if not in_flight:
                    continue

                done_tasks, _ = await asyncio.wait(in_flight.keys(), return_when=asyncio.FIRST_COMPLETED, timeout=15.0)
                for dt in done_tasks:
                    mod = in_flight.pop(dt)
                    try:
                        ok = dt.result()
                    except Exception as exc:
                        LOG.exception("Unexpected error compiling %s: %s", mod, exc)
                        stats["failed"] += 1
                        ok = False

                    if ok:
                        for ch in dependents.get(mod, []):
                            in_degree[ch] -= 1
                            if in_degree[ch] == 0:
                                heapq.heappush(ready_heap, (_prio(ch), ch))
                    else:
                        stats["blocked"] += _mark_blocked_descendants(mod)

            if in_flight:
                LOG.info("Draining %d in-flight prewarm tasks before exit...", len(in_flight))
                await asyncio.gather(*in_flight.keys(), return_exceptions=True)
    finally:
        # Release all hardlinks pinned into work_base so cache LRU eviction actually reclaims disk blocks.
        shutil.rmtree(work_base, ignore_errors=True)

    dt_all = time.monotonic() - t_start
    LOG.info(
        "FINISHED in %.1fs: compiled=%d skipped_already=%d skipped_prior_fail=%d interrupted=%d failed=%d blocked=%d uploaded=%.2f GiB",
        dt_all,
        stats["compiled"],
        stats["skipped_already"],
        stats["skipped_prior_fail"],
        stats["interrupted"],
        stats["failed"],
        stats["blocked"],
        stats["bytes"] / (1024**3),
    )


if __name__ == "__main__":
    asyncio.run(main())
