"""Worker lifecycle helpers: cancellation racing, JWT/version probes, orphan reaping, and OSS traffic counters."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    _fcntl = None

import psutil

import goldbach_ci as _goldbach_ci_pkg

from ..shared.protocol import OssTrafficDeltaItem

LOG = logging.getLogger("goldbach_ci.worker")

_DISK_VERSION_RE = re.compile(r'^\s*__version__\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
_OWNER_META_FILE = ".owner.json"
_ORPHAN_UNOWNED_MAX_AGE_S = 86400.0  # 24h (> max 16h boosted job) for legacy pre-4.2.15 dirs
_ORPHAN_REAP_INTERVAL_S = 1800.0     # Re-sweep every 30 minutes


class _JobCancelledError(Exception):
    """Internal sentinel raised when Master cancels an active job mid-stage."""


async def _await_with_cancel(
    coro: Any,
    *,
    cancel_event: asyncio.Event | None,
    timeout: float | None = None,
) -> Any:
    """Await `coro` while racing against `cancel_event` and optional `timeout`."""
    if cancel_event is not None and cancel_event.is_set():
        if hasattr(coro, "close"):
            coro.close()
        raise _JobCancelledError("cancelled by master")

    work_task = asyncio.create_task(coro)
    cancel_task = asyncio.create_task(cancel_event.wait()) if cancel_event is not None else None
    wait_set: set[asyncio.Task[Any]] = {work_task}
    if cancel_task is not None:
        wait_set.add(cancel_task)

    try:
        done, _pending = await asyncio.wait(wait_set, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
        if work_task in done:
            if cancel_task is not None and not cancel_task.done():
                cancel_task.cancel()
                await asyncio.gather(cancel_task, return_exceptions=True)
            return work_task.result()

        # Either cancelled or timed out: abort in-flight work cleanly.
        work_task.cancel()
        if cancel_task is not None and not cancel_task.done():
            cancel_task.cancel()
        await asyncio.gather(work_task, *([cancel_task] if cancel_task is not None else []), return_exceptions=True)

        if cancel_task is not None and cancel_task in done:
            raise _JobCancelledError("cancelled by master")
        raise TimeoutError()
    except BaseException:
        if not work_task.done():
            work_task.cancel()
        if cancel_task is not None and not cancel_task.done():
            cancel_task.cancel()
        await asyncio.gather(work_task, *([cancel_task] if cancel_task is not None else []), return_exceptions=True)
        raise


def _worker_id_from_jwt(token: str) -> str:
    """Extract the `sub` worker_id claim from a worker JWT without needing the signing secret."""
    parts = (token or "").strip().split(".")
    if len(parts) == 3:
        try:
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            sub = str(payload.get("sub") or "").strip()
            if sub:
                return sub
        except Exception:
            pass
    return f"pid{os.getpid()}"


def _read_disk_package_version(init_path: Path | None = None) -> str:
    """Read `__version__` directly from the installed `goldbach_ci/__init__.py` on disk."""
    target = init_path
    if target is None:
        pkg_file = getattr(_goldbach_ci_pkg, "__file__", None)
        if not pkg_file:
            return ""
        target = Path(pkg_file).resolve()
    try:
        if not target.is_file():
            return ""
        m = _DISK_VERSION_RE.search(target.read_text(encoding="utf-8"))
        return m.group(1).strip() if m else ""
    except OSError:
        return ""


def _detect_leck_version(leck_bin: str) -> str:
    """Probe the installed `leck --version` string (e.g. 'leck 0.5.3' -> '0.5.3')."""
    resolved = shutil.which(leck_bin) or (leck_bin if os.path.isfile(leck_bin) else None)
    if not resolved:
        return ""
    try:
        proc = subprocess.run([resolved, "--version"], capture_output=True, text=True, timeout=5, check=False)
        out = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode != 0 or not out:
            return ""
        first = out.splitlines()[0].strip()
        parts = first.split()
        if len(parts) >= 2 and parts[0].lower() == "leck":
            return parts[1]
        return first
    except Exception:
        return ""


def reap_orphan_work_dirs(
    work_dir: Path,
    *,
    current_worker_id: str,
    active_job_dir: Path | None = None,
    unowned_max_age_s: float = _ORPHAN_UNOWNED_MAX_AGE_S,
    now_ts: float | None = None,
) -> list[str]:
    """Safely remove stale/crashed `job-*` temp directories left behind in a shared `work_dir`.

    Rules:
    - Never touches `active_job_dir` or non-`job-*` entries (e.g. `prewarm-v4`).
    - When `.owner.json` is present on the same hostname:
      - Reaps if `worker_id == current_worker_id` and `pid != os.getpid()` (our own crashed run), OR
      - Reaps if `pid` no longer exists according to `psutil.pid_exists(pid)`.
      - Never touches directories owned by another live PID.
    - When `.owner.json` is absent or from another hostname:
      - Only reaps if directory mtime is older than `unowned_max_age_s` (default 24h).
    """
    if not work_dir.is_dir():
        return []
    lock_fh = None
    if _fcntl is not None:
        try:
            lock_fh = (work_dir / ".reap.lock").open("a+b")
            _fcntl.flock(lock_fh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        except BlockingIOError:
            if lock_fh is not None:
                lock_fh.close()
            return []
        except OSError:
            if lock_fh is not None:
                lock_fh.close()
                lock_fh = None
    try:
        return _reap_orphan_work_dirs_locked(
            work_dir,
            current_worker_id=current_worker_id,
            active_job_dir=active_job_dir,
            unowned_max_age_s=unowned_max_age_s,
            now_ts=now_ts,
        )
    finally:
        if lock_fh is not None:
            try:
                if _fcntl is not None:
                    _fcntl.flock(lock_fh.fileno(), _fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                lock_fh.close()
            except OSError:
                pass


def _reap_orphan_work_dirs_locked(
    work_dir: Path,
    *,
    current_worker_id: str,
    active_job_dir: Path | None = None,
    unowned_max_age_s: float = _ORPHAN_UNOWNED_MAX_AGE_S,
    now_ts: float | None = None,
) -> list[str]:
    now = time.time() if now_ts is None else now_ts
    my_host = socket.gethostname()
    my_pid = os.getpid()
    active_resolved = active_job_dir.resolve() if active_job_dir is not None else None
    removed: list[str] = []

    try:
        entries = list(work_dir.iterdir())
    except OSError:
        return []

    for entry in entries:
        if not entry.is_dir() or not entry.name.startswith("job-"):
            continue
        try:
            if active_resolved is not None and entry.resolve() == active_resolved:
                continue
        except OSError:
            continue

        should_remove = False
        owner_file = entry / _OWNER_META_FILE
        if owner_file.is_file():
            try:
                meta = json.loads(owner_file.read_text(encoding="utf-8"))
                owner_host = str(meta.get("hostname") or "")
                owner_wid = str(meta.get("worker_id") or "")
                owner_pid = meta.get("pid")
                created_at = float(meta.get("created_at") or 0.0)
                if owner_host == my_host:
                    if owner_wid and owner_wid == current_worker_id and owner_pid != my_pid:
                        should_remove = True
                    elif (
                        isinstance(owner_pid, int)
                        and owner_pid > 0
                        and owner_pid != my_pid
                        and not psutil.pid_exists(owner_pid)
                    ):
                        should_remove = True
                elif created_at > 0 and (now - created_at) >= unowned_max_age_s:
                    should_remove = True
            except Exception:
                # Corrupt/partial owner file: fall back to conservative age check
                try:
                    if (now - entry.stat().st_mtime) >= unowned_max_age_s:
                        should_remove = True
                except OSError:
                    pass
        else:
            try:
                if (now - entry.stat().st_mtime) >= unowned_max_age_s:
                    should_remove = True
            except OSError:
                pass

        if should_remove:
            try:
                shutil.rmtree(entry)
                removed.append(entry.name)
            except OSError as exc:
                LOG.warning("Failed to reap orphan work dir %s: %s", entry, exc)

    if removed:
        LOG.info("Reaped %d orphan work dir(s) under %s: %s", len(removed), work_dir, ", ".join(removed[:8]))
    return removed


class _OssTrafficAccumulator:
    """Thread-safe delta accumulator for worker-side object storage traffic and local-cache savings."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, dict[str, int]] = {}

    def _entry(self, category: str) -> dict[str, int]:
        cat = (category or "other").strip()[:32] or "other"
        ent = self._buckets.get(cat)
        if ent is None:
            ent = {
                "get_bytes": 0,
                "get_ops": 0,
                "put_bytes": 0,
                "put_ops": 0,
                "local_saved_bytes": 0,
                "local_saved_ops": 0,
            }
            self._buckets[cat] = ent
        return ent

    def record_get(self, category: str, size_bytes: int) -> None:
        with self._lock:
            e = self._entry(category)
            e["get_bytes"] += max(0, int(size_bytes))
            e["get_ops"] += 1

    def record_put(self, category: str, size_bytes: int) -> None:
        with self._lock:
            e = self._entry(category)
            e["put_bytes"] += max(0, int(size_bytes))
            e["put_ops"] += 1

    def record_local_saved(self, category: str, size_bytes: int, ops: int = 1) -> None:
        with self._lock:
            e = self._entry(category)
            e["local_saved_bytes"] += max(0, int(size_bytes))
            e["local_saved_ops"] += max(0, int(ops))

    def drain(self) -> list[OssTrafficDeltaItem]:
        with self._lock:
            if not self._buckets:
                return []
            items = [
                OssTrafficDeltaItem(
                    category=cat,
                    get_bytes=vals["get_bytes"],
                    get_ops=vals["get_ops"],
                    put_bytes=vals["put_bytes"],
                    put_ops=vals["put_ops"],
                    local_saved_bytes=vals["local_saved_bytes"],
                    local_saved_ops=vals["local_saved_ops"],
                )
                for cat, vals in self._buckets.items()
                if any(vals.values())
            ]
            self._buckets.clear()
            return items

    def restore(self, items: list[OssTrafficDeltaItem]) -> None:
        if not items:
            return
        with self._lock:
            for it in items:
                e = self._entry(it.category)
                e["get_bytes"] += it.get_bytes
                e["get_ops"] += it.get_ops
                e["put_bytes"] += it.put_bytes
                e["put_ops"] += it.put_ops
                e["local_saved_bytes"] += it.local_saved_bytes
                e["local_saved_ops"] += it.local_saved_ops
