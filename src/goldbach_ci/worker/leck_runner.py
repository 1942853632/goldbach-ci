"""Leck CLI verification runner (verify_proof / refute / check_statement / build_base_snapshot)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows dev hosts
    fcntl = None  # type: ignore[assignment]

from ..shared.hashing import OleanPartDigest, olean_part_paths, sha256_file
from ..shared.policy import is_base_import, is_grh_import, parse_imports_path, relpath_from_module
from ..shared.protocol import ModuleHash, ProofManifest, ResourceLimits, Verdict
from .sandbox import SIG_XFSZ, SandboxRunner, format_exec_failure, format_mem_peak

ALLOWED_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})

# Conservative module-parallel OOM backoff ladder for `leck` kernel replay.
# Resident `leck-worker` lanes each hold a Mathlib/GRH basis and replay peak RSS,
# so replay starts at half the compile concurrency and keeps `-t1` per lane.
DEFAULT_LECK_OOM_LADDER: tuple[tuple[int, int], ...] = (
    (4, 1),
    (2, 1),
    (1, 1),
)

_LECK_ALLOC_OOM_RE = re.compile(
    r"std::bad_alloc|out of memory|cannot allocate memory|memory exhausted|killed by signal 9|sigkill",
    re.IGNORECASE,
)

LECK_PROGRESS_PREFIX = "@leck-progress "

_PROGRESS_SUPPORT_CACHE: dict[tuple[str, int], bool] = {}


def supports_leck_progress_jsonl(leck_bin: str) -> bool:
    """Return True if the installed `leck` binary accepts `match --progress jsonl` (cached by path+mtime)."""
    resolved = _resolve_binary_path(leck_bin)
    if resolved is None:
        return False
    sig = _leck_binary_signature(str(resolved))
    cached = _PROGRESS_SUPPORT_CACHE.get(sig)
    if cached is not None:
        return cached
    supported = False
    try:
        proc = subprocess.run(
            [str(resolved), "match", "--help"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        supported = "--progress" in (proc.stdout or "")
    except Exception:
        supported = False
    _PROGRESS_SUPPORT_CACHE[sig] = supported
    return supported


def strip_leck_progress_lines(stderr: str) -> str:
    """Remove structured `@leck-progress ` telemetry lines so error diagnostics stay clean."""
    if not stderr or LECK_PROGRESS_PREFIX not in stderr:
        return stderr
    return "\n".join(line for line in stderr.splitlines() if not line.startswith(LECK_PROGRESS_PREFIX))


class _LeckProgressTracker:
    """Streams per-module Leck replay logs & live stage updates from `@leck-progress ` JSONL stderr lines."""

    def __init__(
        self,
        *,
        eff_j: int,
        eff_t: int,
        expected_replay_total: int,
        log_fn: Callable[[str], None],
        stage_fn: Callable[[str], None] | None,
        sandbox: SandboxRunner,
        submission_modules: set[str] | None = None,
        verified_sub_modules: set[str] | None = None,
    ) -> None:
        self.eff_j = eff_j
        self.eff_t = eff_t
        self.expected_replay_total = max(1, int(expected_replay_total))
        self.log_fn = log_fn
        self.stage_fn = stage_fn
        self.sandbox = sandbox
        self.submission_modules = submission_modules
        self.verified_sub_modules = verified_sub_modules
        self.reused_count = 0
        self.reused_flushed = False
        self.replayed_done = 0
        self.in_flight: dict[str, tuple[float, int]] = {}

    def _flush_reused(self) -> None:
        if self.reused_count > 0 and not self.reused_flushed:
            self.reused_flushed = True
            self.log_fn(
                f"[LECK] Reused {self.reused_count} cached dependency modules ({self.eff_j}j/{self.eff_t}t)"
            )

    def handle_stderr_line(self, line: str) -> None:
        if not line.startswith(LECK_PROGRESS_PREFIX):
            return
        try:
            ev = json.loads(line[len(LECK_PROGRESS_PREFIX) :])
        except (ValueError, TypeError):
            return
        if not isinstance(ev, dict):
            return
        kind = str(ev.get("event") or "")
        if kind == "module_start":
            mod = str(ev.get("module") or "")
            if not mod:
                return
            self._flush_reused()
            self.in_flight[mod] = (time.monotonic(), int(ev.get("olean_bytes") or 0))
            return
        if kind != "module_done":
            return

        mod = str(ev.get("module") or "")
        if not mod:
            return
        self.in_flight.pop(mod, None)
        state = str(ev.get("state") or "")
        if state == "reused":
            self.reused_count += 1
            if (
                self.submission_modules is not None
                and self.verified_sub_modules is not None
                and mod in self.submission_modules
            ):
                self.verified_sub_modules.add(mod)
            return

        self._flush_reused()
        self.replayed_done += 1
        if (
            state == "replayed"
            and self.submission_modules is not None
            and self.verified_sub_modules is not None
            and mod in self.submission_modules
        ):
            self.verified_sub_modules.add(mod)
        disp_total = max(self.expected_replay_total, self.replayed_done)
        dur_ms = int(ev.get("duration_ms") or 0)
        wall_s = dur_ms / 1000.0
        restore_ms = ev.get("restore_ms")
        replay_ms = ev.get("replay_ms")
        save_ms = ev.get("save_ms")
        breakdown = ""
        if restore_ms is not None and replay_ms is not None:
            breakdown = (
                f" (imp={int(restore_ms) / 1000:.2f}s "
                f"kernel={int(replay_ms) / 1000:.2f}s "
                f"save={int(save_ms or 0) / 1000:.2f}s)"
            )
        decls = ev.get("declarations")
        decls_part = f"  decls={int(decls)}" if decls is not None else ""
        olean_bytes = int(ev.get("olean_bytes") or 0)
        olean_part = f"  olean={olean_bytes / (1024 * 1024):.2f}MiB" if olean_bytes > 0 else ""
        rss_bytes = ev.get("worker_rss_bytes")
        rss_part = f"  rss={int(rss_bytes) / (1024**3):.2f}GiB" if rss_bytes else ""
        mem_part = ""
        try:
            u = self.sandbox.get_live_usage_detail()
            if u.mem_mb > 0:
                mem_part = f"  mem={format_mem_peak(u.mem_mb, u.ram_mb, u.swap_mb)}"
        except Exception:
            pass

        if state == "replayed":
            self.log_fn(
                f"[LECK {self.replayed_done}/{disp_total}] OK   {mod}  ({self.eff_j}j/{self.eff_t}t)  "
                f"wall={wall_s:.2f}s{breakdown}{decls_part}{olean_part}{rss_part}{mem_part}"
            )
        else:
            reason = str(ev.get("reason") or "").strip()
            reason_part = f": {reason[:240]}" if reason else ""
            self.log_fn(
                f"[LECK {self.replayed_done}/{disp_total}] FAIL {mod} ({state}, {self.eff_j}j/{self.eff_t}t)  "
                f"wall={wall_s:.2f}s{rss_part}{mem_part}{reason_part}"
            )
        if self.stage_fn is not None:
            short = mod.rsplit(".", 1)[-1]
            self.stage_fn(f"replaying {self.replayed_done}/{disp_total} ({self.eff_j}j/{self.eff_t}t) · {short}")

    def format_in_flight(self) -> str:
        if not self.in_flight:
            return ""
        now = time.monotonic()
        items = sorted(self.in_flight.items(), key=lambda kv: kv[1][0])
        parts: list[str] = []
        for mod, (started, obytes) in items[:8]:
            elapsed_s = max(0.0, now - started)
            size_part = f", {obytes / (1024 * 1024):.1f}MiB" if obytes > 0 else ""
            parts.append(f"{mod} ({elapsed_s:.0f}s{size_part})")
        return ", ".join(parts)


def build_leck_ladder(
    *,
    module_count: int,
    max_cpus: float,
    memory_mb: int,
    raw_ladder: Sequence[tuple[int, int]] | None = None,
    compile_peak_mem_mb: float = 0.0,
    compile_backoff_steps: int = 0,
) -> list[tuple[int, int]]:
    """Build a clamped, deduplicated OOM backoff ladder for `leck` kernel replay.

    - Caps `j` by both `module_count` and `max_cpus` so small proofs never spawn idle workers.
    - If compilation already observed severe memory pressure (peak >= 80% of tier RAM),
      starts directly at `(1, 1)`.
    - If compilation had OOM backoffs or peak >= 55% of tier RAM, drops the top rung
      (e.g. starts at `(2, 1)` instead of `(4, 1)`) to avoid an avoidable first-round OOM.
    - Always ends with `(1, 1)`.
    """
    cpu_cap = max(1, int(max_cpus) or 1)
    mod_cap = max(1, int(module_count))
    job_cap = max(1, min(mod_cap, cpu_cap))
    source = list(raw_ladder) if raw_ladder else list(DEFAULT_LECK_OOM_LADDER)

    out: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for j, t in source:
        rung = (max(1, min(int(j), job_cap)), max(1, min(int(t), cpu_cap)))
        if rung not in seen:
            seen.add(rung)
            out.append(rung)
    if (1, 1) not in seen:
        out.append((1, 1))

    if len(out) > 1 and memory_mb > 0:
        peak_ratio = compile_peak_mem_mb / float(memory_mb)
        if peak_ratio >= 0.80:
            return [(1, 1)]
        if compile_backoff_steps > 0 or peak_ratio >= 0.55:
            out = out[1:]
    return out


def discover_base_olean_dirs(base_dir: Path) -> list[Path]:
    """Return all Lake-built .olean directories under base_dir/lean (root + packages/*)."""
    lean_root = base_dir / "lean"
    dirs: list[Path] = []
    root_lib = lean_root / ".lake" / "build" / "lib" / "lean"
    if root_lib.is_dir():
        dirs.append(root_lib)
    pkgs = lean_root / ".lake" / "packages"
    if pkgs.is_dir():
        for p in sorted(pkgs.glob("*/.lake/build/lib/lean")):
            if p.is_dir():
                dirs.append(p)
    return dirs


def compute_baseline_identity(base_dir: Path, search_paths: list[Path], baseline_mods: list[str] | None = None) -> str:
    """Deterministic SHA-256 identity covering the immutable base foundation."""
    lean_root = base_dir / "lean"
    h = hashlib.sha256()
    id_file = base_dir / "BASELINE_IDENTITY"
    if id_file.is_file():
        h.update(id_file.read_text(encoding="ascii").strip().encode("ascii") + b"\0")
    for name in ("lean-toolchain", "lake-manifest.json", "lakefile.toml", "lakefile.lean"):
        p = lean_root / name
        if p.is_file():
            h.update(name.encode("utf-8") + b"\0" + p.read_bytes())
    for mod in baseline_mods or []:
        h.update(b"mod:" + mod.encode("utf-8") + b"\0")
    for sp in search_paths:
        try:
            rel_sp = sp.relative_to(base_dir).as_posix()
        except ValueError:
            rel_sp = sp.as_posix()
        h.update(rel_sp.encode("utf-8") + b"\0")
    return h.hexdigest()


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_LECK_MODULE_RE = re.compile(rb'"module"\s*:\s*"([^"\\]+)"')


def index_leck_records(
    leck_store_dir: Path,
    target_modules: set[str] | None = None,
    *,
    min_mtime: float | None = None,
) -> dict[str, tuple[Path, dict]]:
    """Index newest valid Leck record per module in a single pass.

    When `target_modules` and `min_mtime` are both given (e.g. freshly replayed modules
    from the current job), inspects only `.leck` files modified since `min_mtime` first;
    only falls back to scanning older entries (newest-first, with early exit) for any
    requested modules not found in the fresh window. Avoids O(N * M) directory scans
    when `cache/leck/records/` holds tens of thousands of historical records.
    """
    records_dir = leck_store_dir / "records"
    objects_dir = leck_store_dir / "objects"
    if not records_dir.is_dir() or not objects_dir.is_dir():
        return {}
    if target_modules is not None and not target_modules:
        return {}

    best: dict[str, tuple[float, Path, dict]] = {}
    older_entries: list[tuple[float, str]] = []

    def _inspect_file(path_str: str, mtime: float, wanted: set[str] | None) -> str | None:
        try:
            raw = Path(path_str).read_bytes()
        except OSError:
            return None
        if wanted is not None:
            m = _LECK_MODULE_RE.search(raw)
            if m is not None:
                cand_mod = m.group(1).decode("utf-8", errors="ignore")
                if cand_mod not in wanted:
                    return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        mod = data.get("module")
        if not isinstance(mod, str) or (wanted is not None and mod not in wanted):
            return None
        obj_sha = str(data.get("object") or "")
        if not _HEX64_RE.fullmatch(obj_sha):
            return None
        if not (objects_dir / obj_sha).is_file():
            return None
        prev = best.get(mod)
        if prev is None or mtime > prev[0]:
            best[mod] = (mtime, Path(path_str), data)
        return mod

    try:
        with os.scandir(records_dir) as it:
            for entry in it:
                if not entry.name.endswith(".leck"):
                    continue
                try:
                    mtime = entry.stat().st_mtime
                except OSError:
                    continue
                if min_mtime is not None and mtime < min_mtime:
                    if target_modules is not None:
                        older_entries.append((mtime, entry.path))
                    continue
                _inspect_file(entry.path, mtime, target_modules)
    except OSError:
        return {}

    if target_modules is not None and older_entries:
        missing = target_modules - set(best)
        if missing:
            older_entries.sort(key=lambda item: item[0], reverse=True)
            for mtime, path_str in older_entries:
                matched = _inspect_file(path_str, mtime, missing)
                if matched is not None:
                    missing.discard(matched)
                    if not missing:
                        break

    return {mod: (rec_path, data) for mod, (_, rec_path, data) in best.items()}


def _load_leck_record_by_key(leck_store_dir: Path, record_key: str) -> tuple[Path, dict] | None:
    """Directly load a single Leck record by its exact 64-hex key (O(1), zero scan)."""
    key = (record_key or "").strip()
    if not _HEX64_RE.fullmatch(key):
        return None
    rec_path = leck_store_dir / "records" / f"{key}.leck"
    if not rec_path.is_file():
        return None
    try:
        data = json.loads(rec_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    obj_sha = str(data.get("object") or "")
    if not _HEX64_RE.fullmatch(obj_sha):
        return None
    return rec_path, data


def export_module_leck_bundle(
    leck_store_dir: Path,
    module: str,
    *,
    record_index: dict[str, tuple[Path, dict]] | None = None,
    record_key: str | None = None,
) -> bytes | None:
    """Pack a verified Leck record + object for `module` into a portable .tar.gz bundle."""
    objects_dir = leck_store_dir / "objects"
    if not objects_dir.is_dir():
        return None
    hit = _load_leck_record_by_key(leck_store_dir, record_key) if record_key else None
    if hit is None:
        if record_index is not None:
            hit = record_index.get(module)
        else:
            hit = index_leck_records(leck_store_dir, {module}).get(module)
    if hit is None:
        return None
    rec_path, data = hit
    obj_sha = str(data.get("object") or "")
    key_hex = str(data.get("key") or rec_path.stem)
    if not _HEX64_RE.fullmatch(obj_sha) or not _HEX64_RE.fullmatch(key_hex):
        return None
    obj_path = objects_dir / obj_sha
    if not obj_path.is_file():
        return None
    rec_bytes = rec_path.read_bytes()
    obj_bytes = obj_path.read_bytes()

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=1) as tf:
        for arcname, raw in ((f"records/{rec_path.name}", rec_bytes), (f"objects/{obj_sha}", obj_bytes)):
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(raw)
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def export_module_leck_bundle_to_file(
    leck_store_dir: Path,
    module: str,
    dst_path: Path,
    *,
    compresslevel: int = 1,
    zstd_level: int = 0,
    out_manifest: list[str] | None = None,
    record_index: dict[str, tuple[Path, dict]] | None = None,
    record_key: str | None = None,
) -> int | None:
    """Stream-package a verified module's Leck record + object directly to disk (O(1) RAM, gzip or zstd)."""
    objects_dir = leck_store_dir / "objects"
    if not objects_dir.is_dir():
        return None
    hit = _load_leck_record_by_key(leck_store_dir, record_key) if record_key else None
    if hit is None:
        if record_index is not None:
            hit = record_index.get(module)
        else:
            hit = index_leck_records(leck_store_dir, {module}).get(module)
    if hit is None:
        return None
    rec_path, data = hit
    obj_sha = str(data["object"])
    obj_path = objects_dir / obj_sha
    if not obj_path.is_file():
        return None
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dst_path.parent, prefix=".leck-pkg-")
    os.close(fd)
    tmp_path = Path(tmp_name)

    def _normalize(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.mtime = 0
        ti.uid = 0
        ti.gid = 0
        ti.uname = ""
        ti.gname = ""
        ti.mode = 0o644
        return ti

    try:
        if zstd_level > 0:
            with tarfile.open(tmp_path, mode="w:zst", level=zstd_level) as tf:
                tf.add(rec_path, arcname=f"records/{rec_path.name}", filter=_normalize)
                tf.add(obj_path, arcname=f"objects/{obj_sha}", filter=_normalize)
        else:
            with tarfile.open(tmp_path, mode="w:gz", compresslevel=compresslevel) as tf:
                tf.add(rec_path, arcname=f"records/{rec_path.name}", filter=_normalize)
                tf.add(obj_path, arcname=f"objects/{obj_sha}", filter=_normalize)
        if os.name == "posix":
            os.chmod(tmp_path, 0o444)
        size = tmp_path.stat().st_size
        os.replace(tmp_path, dst_path)
        if out_manifest is not None:
            out_manifest.clear()
            out_manifest.extend([f"objects/{obj_sha}", f"records/{rec_path.name}"])
        return size
    finally:
        tmp_path.unlink(missing_ok=True)


def _ensure_leck_store_dirs(leck_store_dir: Path) -> tuple[Path, Path]:
    """Create Leck store directories writable by both Worker and goldbach-sandbox UID."""
    records_dir = leck_store_dir / "records"
    objects_dir = leck_store_dir / "objects"
    queries_dir = leck_store_dir / "queries"
    for d in (
        leck_store_dir,
        records_dir,
        objects_dir,
        leck_store_dir / "locks",
        leck_store_dir / "staging",
        queries_dir,
        queries_dir / "records",
        queries_dir / "objects",
        queries_dir / "goals",
        queries_dir / "locks",
        queries_dir / "staging",
    ):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o777)
        except OSError:
            pass
    return records_dir, objects_dir


def _resolve_binary_path(binary: str) -> Path | None:
    resolved = shutil.which(binary) or (binary if os.path.isfile(binary) else None)
    return Path(resolved).resolve() if resolved else None


def _resolve_toolchain_dir(lean_bin: str, base_dir: Path) -> Path:
    """Resolve Lean sysroot (`<dir>/lib/lean/Init.olean`) or project dir with `lean-toolchain`."""
    resolved = _resolve_binary_path(lean_bin)
    if resolved is not None:
        cand = resolved.parent.parent
        if (cand / "lib" / "lean" / "Init.olean").is_file():
            return cand
    lean_proj = base_dir / "lean"
    if (lean_proj / "lean-toolchain").is_file():
        return lean_proj
    return base_dir


def _module_olean_exists(base_dirs: list[Path], mod: str) -> bool:
    rel = Path(*mod.split(".")).with_suffix(".olean")
    return any((d / rel).is_file() for d in base_dirs)


def _dedup_paths(paths: Sequence[Path]) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for p in paths:
        key = str(p)
        if key and key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _chmod_tree_world_readable(root: Path) -> None:
    """Ensure goal-env snapshot directories (0755) and files (0644) are readable by goldbach-sandbox."""
    if not root.exists():
        return
    try:
        if root.is_dir():
            os.chmod(root, 0o755)
            for dirpath, dirnames, filenames in os.walk(root):
                dp = Path(dirpath)
                try:
                    os.chmod(dp, 0o755)
                except OSError:
                    pass
                for d in dirnames:
                    try:
                        os.chmod(dp / d, 0o755)
                    except OSError:
                        pass
                for f in filenames:
                    try:
                        os.chmod(dp / f, 0o644)
                    except OSError:
                        pass
        else:
            os.chmod(root, 0o644)
    except OSError:
        pass


def _leck_binary_signature(leck_bin: str) -> tuple[str, int]:
    resolved = _resolve_binary_path(leck_bin)
    if resolved is None:
        return (leck_bin, 0)
    try:
        return (str(resolved), int(resolved.stat().st_mtime_ns))
    except OSError:
        return (str(resolved), 0)


def _goal_env_marker_path(goal_env_dir: Path, baseline_id: str) -> Path:
    return goal_env_dir / f".warmed-{baseline_id[:32]}.json"


def _read_valid_goal_env_marker(
    goal_env_dir: Path,
    baseline_id: str,
    leck_sig: tuple[str, int],
) -> str | None:
    marker = _goal_env_marker_path(goal_env_dir, baseline_id)
    if not marker.is_file():
        return None
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except Exception:
        return None
    if data.get("baseline_identity") != baseline_id:
        return None
    if data.get("leck_bin") != leck_sig[0] or int(data.get("leck_mtime_ns") or 0) != leck_sig[1]:
        return None
    env_key = str(data.get("env_key") or "").strip()
    if not env_key:
        return None
    snap_dir = goal_env_dir / env_key
    if (snap_dir / "snapshot.bin").is_file() and (snap_dir / "manifest.json").is_file():
        return env_key
    return None


def install_leck_bundle_manifest(leck_store_dir: Path, bundle_bytes: bytes) -> list[str] | None:
    """Install a trusted .leck.tar.gz bundle (records/<k>.leck + objects/<sha>) into local Leck store.

    Returns the list of installed relative paths (e.g. ``["objects/<sha>", "records/<k>.leck"]``)
    on success, or ``None`` if the bundle is malformed or fails integrity verification.
    """
    records_dir, objects_dir = _ensure_leck_store_dirs(leck_store_dir)
    extracted_objects: dict[str, bytes] = {}
    extracted_records: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.issym() or member.islnk():
                    return None
                parts = member.name.replace("\\", "/").lstrip("./").split("/")
                if len(parts) != 2:
                    return None
                kind_dir, fname = parts
                f = tf.extractfile(member)
                if f is None:
                    return None
                raw = f.read()
                if kind_dir == "objects" and _HEX64_RE.fullmatch(fname):
                    if hashlib.sha256(raw).hexdigest() != fname:
                        return None
                    extracted_objects[fname] = raw
                elif kind_dir == "records" and fname.endswith(".leck") and _HEX64_RE.fullmatch(fname[:-5]):
                    extracted_records[fname] = raw
                else:
                    return None
    except (tarfile.TarError, OSError):
        return None

    if not extracted_objects or not extracted_records:
        return None

    installed_relpaths: list[str] = []
    # Publish objects first, then records (Leck atomic visibility invariant)
    for kind_dir, dst_dir, items in (
        ("objects", objects_dir, extracted_objects),
        ("records", records_dir, extracted_records),
    ):
        for fname, raw in items.items():
            installed_relpaths.append(f"{kind_dir}/{fname}")
            target = dst_dir / fname
            if target.is_file():
                if os.name == "posix":
                    try:
                        st = target.stat()
                        if (st.st_mode & 0o444) != 0o444:
                            os.chmod(target, 0o644)
                    except OSError:
                        pass
                try:
                    os.utime(target, None)
                except OSError:
                    pass
                continue
            fd, tmp_name = tempfile.mkstemp(dir=dst_dir, prefix=".install-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(raw)
                try:
                    os.chmod(tmp_name, 0o644)
                except OSError:
                    pass
                os.replace(tmp_name, target)
            finally:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
    return installed_relpaths


def install_leck_bundle_manifest_from_file(leck_store_dir: Path, bundle_path: Path) -> list[str] | None:
    """Stream-install a trusted `.leck.tar.gz` file into local Leck store with O(1) RAM.

    Verifies every `objects/<sha>` digest on the fly in 1 MiB chunks before publishing
    objects first and records second (preserving Leck's atomic visibility invariant).
    """
    records_dir, objects_dir = _ensure_leck_store_dirs(leck_store_dir)
    staged_objects: list[tuple[Path, Path]] = []
    staged_records: list[tuple[Path, Path]] = []
    seen_objects: list[str] = []
    seen_records: list[str] = []

    def _repair_existing_target(target: Path) -> None:
        if os.name == "posix":
            try:
                st = target.stat()
                if (st.st_mode & 0o444) != 0o444:
                    os.chmod(target, 0o644)
            except OSError:
                pass
        try:
            os.utime(target, None)
        except OSError:
            pass

    def _cleanup_staged() -> None:
        for tmp_p, _ in (*staged_objects, *staged_records):
            try:
                tmp_p.unlink(missing_ok=True)
            except OSError:
                pass

    try:
        with tarfile.open(bundle_path, mode="r:*") as tf:
            for member in tf:
                if not member.isfile() or member.issym() or member.islnk():
                    _cleanup_staged()
                    return None
                parts = member.name.replace("\\", "/").lstrip("./").split("/")
                if len(parts) != 2:
                    _cleanup_staged()
                    return None
                kind_dir, fname = parts
                if kind_dir == "objects" and _HEX64_RE.fullmatch(fname):
                    dst_dir = objects_dir
                    is_obj = True
                elif kind_dir == "records" and fname.endswith(".leck") and _HEX64_RE.fullmatch(fname[:-5]):
                    dst_dir = records_dir
                    is_obj = False
                else:
                    _cleanup_staged()
                    return None

                f = tf.extractfile(member)
                if f is None:
                    _cleanup_staged()
                    return None

                target = dst_dir / fname
                rel = f"{kind_dir}/{fname}"
                if is_obj:
                    seen_objects.append(rel)
                else:
                    seen_records.append(rel)

                if target.is_file():
                    if is_obj:
                        h = hashlib.sha256()
                        while True:
                            chunk = f.read(1024 * 1024)
                            if not chunk:
                                break
                            h.update(chunk)
                        if h.hexdigest() != fname:
                            _cleanup_staged()
                            return None
                    _repair_existing_target(target)
                    continue

                fd, tmp_name = tempfile.mkstemp(dir=dst_dir, prefix=".install-")
                tmp_path = Path(tmp_name)
                try:
                    h = hashlib.sha256() if is_obj else None
                    with os.fdopen(fd, "wb") as out_fh:
                        while True:
                            chunk = f.read(1024 * 1024)
                            if not chunk:
                                break
                            if h is not None:
                                h.update(chunk)
                            out_fh.write(chunk)
                    if h is not None and h.hexdigest() != fname:
                        tmp_path.unlink(missing_ok=True)
                        _cleanup_staged()
                        return None
                    try:
                        os.chmod(tmp_path, 0o644)
                    except OSError:
                        pass
                except BaseException:
                    tmp_path.unlink(missing_ok=True)
                    raise
                if is_obj:
                    staged_objects.append((tmp_path, target))
                else:
                    staged_records.append((tmp_path, target))
    except (tarfile.TarError, OSError):
        _cleanup_staged()
        return None

    if not seen_objects or not seen_records:
        _cleanup_staged()
        return None

    try:
        # Publish objects first, then records (Leck atomic visibility invariant)
        for tmp_p, target in staged_objects:
            os.replace(tmp_p, target)
        for tmp_p, target in staged_records:
            os.replace(tmp_p, target)
    except BaseException:
        _cleanup_staged()
        raise

    return [*seen_objects, *seen_records]


def install_leck_bundle(leck_store_dir: Path, bundle_bytes: bytes) -> bool:
    """Install a trusted .leck.tar.gz bundle (records/<k>.leck + objects/<sha>) into local Leck store."""
    return install_leck_bundle_manifest(leck_store_dir, bundle_bytes) is not None


@dataclass
class LeckOutcome:
    verdict: Verdict
    error_code: str | None = None
    diagnostic: str = ""
    manifest: ProofManifest | None = None
    replay_ms: int = 0
    peak_mem_mb: float = 0.0
    peak_ram_mb: float = 0.0
    peak_swap_mb: float = 0.0
    backoff_steps: int = 0
    final_profile: tuple[int, int] = (1, 1)
    goal_id: str | None = None
    replayed_modules: set[str] | None = None
    module_leck_keys: dict[str, str] = field(default_factory=dict)


class LeckRunner:
    """Invokes `leck match` (v1 per-job CLI + read-only base snapshot) inside SandboxRunner.

    Supports module-parallel replay with adaptive OOM backoff (`4j1t -> 2j1t -> 1j1t`).
    On OOM, every module already replayed in earlier rungs remains persisted in
    `leck_store_dir` and is reused in ~0ms on retry.
    """

    def __init__(
        self,
        *,
        sandbox: SandboxRunner,
        lean_bin: str,
        leck_bin: str,
        leck_worker_bin: str,
        oom_ladder: Sequence[tuple[int, int]] | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.lean_bin = lean_bin
        self.leck_bin = leck_bin
        self.leck_worker_bin = leck_worker_bin
        self.oom_ladder: tuple[tuple[int, int], ...] = (
            tuple((int(j), int(t)) for j, t in oom_ladder) if oom_ladder else DEFAULT_LECK_OOM_LADDER
        )

    async def audit_precompiled(
        self,
        *,
        modules: list[str],
        imports_by_module: dict[str, list[str]],
        out_root: Path,
        work_dir: Path,
        base_dir: Path,
        limits: ResourceLimits,
        log_fn: Callable[[str], None],
        cancel_event: asyncio.Event | None = None,
        timeout_s: float | None = None,
        deadline_fn: Callable[[], float] | None = None,
    ) -> LeckOutcome:
        """Audit uploaded data without importing it, then install IR-free artifacts."""
        started = time.monotonic()
        helper = Path(__file__).with_name("PrecompiledAudit.lean")
        if not helper.is_file():
            return LeckOutcome(Verdict.ERROR, "precompiled_auditor_missing", "trusted artifact auditor is unavailable")
        clean_root = work_dir / "audited-artifacts"
        clean_root.mkdir(exist_ok=True)
        clean_root.chmod(0o777)
        jobs = []
        for module in modules:
            relative = Path(relpath_from_module(module).removeprefix("lean/")).with_suffix(".olean")
            jobs.append({
                "module": module,
                "source": str(out_root / relative),
                "destination": str(clean_root / relative),
                "imports": imports_by_module[module],
            })
        request_file = work_dir / "precompiled-audit.json"
        request_file.write_text(json.dumps({"jobs": jobs}), encoding="utf-8")
        env = dict(os.environ)
        # The auditor elaborates only this shipped helper using the pinned toolchain.
        # Submitted artifacts are opened as data from their exact controller-owned paths.
        env.pop("LEAN_PATH", None)
        env.pop("LEAN_SRC_PATH", None)
        env["TMPDIR"] = str(work_dir)
        budget = float(limits.compile_timeout_s) if timeout_s is None else max(0.0, timeout_s)
        if deadline_fn is not None:
            budget = min(budget, deadline_fn() - time.monotonic())
        if budget <= 0:
            return LeckOutcome(Verdict.ERROR, "precompiled_audit_timeout", "artifact audit deadline expired")
        kwargs = {"deadline_fn": deadline_fn} if deadline_fn is not None else {}
        log_fn(f"[PRECOMPILED] Auditing {len(jobs)} modules and removing compiler metadata")
        result = await self.sandbox.run(
            [self.lean_bin, "--run", str(helper), str(request_file)],
            cwd=work_dir,
            env=env,
            limits=limits,
            timeout_s=budget,
            readonly_paths=[helper.parent, base_dir],
            readwrite_paths=[work_dir],
            cancel_event=cancel_event,
            **kwargs,
        )
        stats = {
            "replay_ms": int((time.monotonic() - started) * 1000),
            "peak_mem_mb": result.peak_mem_mb,
            "peak_ram_mb": result.peak_ram_mb,
            "peak_swap_mb": result.peak_swap_mb,
        }
        if result.cancelled:
            return LeckOutcome(Verdict.ERROR, "cancelled", "cancelled by master", **stats)
        if result.timed_out:
            return LeckOutcome(Verdict.ERROR, "precompiled_audit_timeout", "artifact audit timed out", **stats)
        if result.oom_killed:
            return LeckOutcome(Verdict.ERROR, "precompiled_audit_oom", "artifact audit exceeded its memory limit", **stats)
        records = []
        try:
            records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
            if any(not isinstance(record, dict) for record in records):
                raise ValueError("invalid audit record")
        except (ValueError, TypeError):
            return LeckOutcome(
                Verdict.ERROR, "precompiled_cache_unusable",
                (result.stderr or result.stdout or "invalid artifact audit output")[:4000], **stats,
            )
        for record in records:
            if record.get("ok") is not True:
                error_code = str(record.get("error_code") or "precompiled_policy_violation")
                return LeckOutcome(
                    Verdict.REJECTED if error_code == "precompiled_policy_violation" else Verdict.ERROR,
                    error_code,
                    f"{record.get('module', '')}: {record.get('diagnostic', 'artifact audit failed')}", **stats,
                )
        if result.returncode != 0 or [record.get("module") for record in records] != modules:
            return LeckOutcome(
                Verdict.ERROR, "precompiled_cache_unusable",
                (result.stderr or result.stdout or "artifact audit returned incomplete results")[:4000], **stats,
            )
        try:
            for job in jobs:
                clean = Path(job["destination"])
                original = Path(job["source"])
                expected_parts = olean_part_paths(original)
                clean_parts = olean_part_paths(clean)
                if len(clean_parts) != len(expected_parts) or not all(path.is_file() for path in clean_parts):
                    raise OSError(f"audited artifact parts missing for {job['module']}")
                for source, destination in zip(clean_parts, expected_parts, strict=True):
                    os.replace(source, destination)
        except OSError as error:
            return LeckOutcome(Verdict.ERROR, "precompiled_cache_unusable", str(error), **stats)
        return LeckOutcome(Verdict.ACCEPTED, **stats)

    async def verify_submission(
        self,
        *,
        kind: str,
        module: str,
        entry_file: Path,
        statement_text: str,
        statement_imports: list[str] | None = None,
        goal_env_dir: Path | None = None,
        work_dir: Path,
        out_root: Path,
        base_dir: Path,
        leck_store_dir: Path,
        files_sha256: dict[str, str],
        limits: ResourceLimits,
        log_fn: Callable[[str], None],
        compiled_modules: list[str] | None = None,
        uses_grh: bool = False,
        cancel_event: asyncio.Event | None = None,
        timeout_s: float | None = None,
        deadline_fn: Callable[[], float] | None = None,
        compile_peak_mem_mb: float = 0.0,
        compile_backoff_steps: int = 0,
        submission_module_count: int | None = None,
        submission_modules: set[str] | None = None,
        stage_fn: Callable[[str], None] | None = None,
        precomputed_olean_digests: Mapping[str, OleanPartDigest] | None = None,
        cache_key_by_module: Mapping[str, str] | None = None,
        on_olean_hashed: Callable[[str, str, int], object] | None = None,
        precompiled: bool = False,
    ) -> LeckOutcome:
        t0 = time.monotonic()
        effective_timeout = float(limits.replay_timeout_s) if timeout_s is None else max(1.0, float(timeout_s))
        static_deadline = t0 + effective_timeout

        def current_deadline() -> float:
            return deadline_fn() if deadline_fn is not None else static_deadline
        expect_file = work_dir / "expected_statement.txt"
        effective_stmt = f"¬ ({statement_text})" if kind == "refute" else statement_text
        expect_file.write_text(effective_stmt, encoding="utf-8")
        goal_imports = [imp.strip() for imp in (statement_imports or []) if imp.strip()]

        base_dirs = discover_base_olean_dirs(base_dir)
        lean_path_parts = [str(out_root), *(str(d) for d in base_dirs)]

        base_env = dict(os.environ)
        lean_path_obj = Path(self.lean_bin)
        ro_paths = [base_dir]
        if lean_path_obj.parent != Path(".") and str(lean_path_obj.parent):
            lean_bin_dir = str(lean_path_obj.parent)
            cur_path = base_env.get("PATH", "")
            parts_p = [p for p in cur_path.split(os.pathsep) if p]
            if lean_bin_dir not in parts_p:
                base_env["PATH"] = os.pathsep.join([lean_bin_dir, *parts_p])
            ro_paths.append(lean_path_obj.parent)
        base_env["LEAN_PATH"] = os.pathsep.join(lean_path_parts)
        base_env["LECK_WORKER"] = self.leck_worker_bin
        base_env["RUST_MIN_STACK"] = str(128 * 1024 * 1024)
        base_env["TMPDIR"] = str(work_dir)

        # Build controller-owned prepared manifest so Leck never invokes `lake`.
        # Offload all `.olean` SHA-256 hashing & manifest serialization to worker threads
        # so multi-GiB proof bundles (e.g. 800-900 MiB Cut .oleans) never block the
        # asyncio event loop and starve worker heartbeats / lease renewals.
        mod_names = list(dict.fromkeys([*(compiled_modules or []), module]))
        pre_map = precomputed_olean_digests or {}
        ckey_map = cache_key_by_module or {}

        def _prepare_manifest_sync() -> tuple[list[str], bool, int, int, int, float]:
            t_prep = time.monotonic()
            hash_items: list[tuple[str, Path, list[Path]]] = []
            for mod_name in mod_names:
                rel = relpath_from_module(mod_name).removeprefix("lean/")
                olean = (out_root / rel).with_suffix(".olean")
                if not olean.is_file():
                    if precompiled:
                        raise FileNotFoundError(f"prepared artifact missing for module {mod_name}")
                    continue
                hash_items.append((mod_name, olean, olean_part_paths(olean)))

            def _hash_one(item: tuple[str, Path, list[Path]]) -> tuple[dict[str, object], int, int]:
                mod_name, olean, parts = item
                shas: list[str] = []
                reused_cnt = 0
                hashed_cnt = 0
                for idx, p in enumerate(parts):
                    pre = pre_map.get(str(p))
                    if pre is not None and pre.matches_path(p):
                        shas.append(pre.sha256)
                        reused_cnt += 1
                    else:
                        digest = sha256_file(p)
                        shas.append(digest)
                        hashed_cnt += 1
                        if idx == 0 and on_olean_hashed is not None:
                            ckey = ckey_map.get(mod_name)
                            if ckey:
                                try:
                                    on_olean_hashed(ckey, digest, p.stat().st_size)
                                except OSError:
                                    pass
                return (
                    {
                        "name": mod_name,
                        "path": str(olean),
                        "sha256": shas,
                    },
                    reused_cnt,
                    hashed_cnt,
                )

            if len(hash_items) > 1:
                with ThreadPoolExecutor(max_workers=min(4, len(hash_items))) as pool:
                    results = list(pool.map(_hash_one, hash_items))
            else:
                results = [_hash_one(it) for it in hash_items]
            prepared_modules = [r[0] for r in results]
            parts_reused = sum(r[1] for r in results)
            parts_hashed = sum(r[2] for r in results)

            eff_uses_grh = uses_grh
            if not eff_uses_grh and goal_imports:
                eff_uses_grh = any(is_grh_import(imp) for imp in goal_imports)
            if not eff_uses_grh and entry_file.is_file():
                try:
                    eff_uses_grh = any(
                        is_grh_import(imp) for imp in parse_imports_path(entry_file)
                    )
                except OSError:
                    pass

            # Always use the unified full base foundation (all available immutable base
            # modules: Mathlib, ResearchSupport.Defs, Main, Statements) regardless of
            # `uses_grh` or worker tier. This guarantees `grh` and `standard` workers
            # compute identical Leck Merkle keys and share 100% of cached `leck_record`s;
            # `uses_grh` remains strictly for policy/routing, never for splitting cache keys.
            b_mods: list[str] = []
            if any((d / "Mathlib.olean").is_file() for d in base_dirs):
                b_mods.append("Mathlib")
            if any((d / "ResearchSupport" / "Defs.olean").is_file() for d in base_dirs):
                b_mods.append("ResearchSupport.Defs")
            if any((d / "Main.olean").is_file() for d in base_dirs):
                b_mods.append("Main")
            if any((d / "Statements.olean").is_file() for d in base_dirs):
                b_mods.append("Statements")

            prepared_manifest: dict = {
                "targets": [module],
                "modules": prepared_modules,
            }
            if b_mods and base_dirs:
                prepared_manifest["baseline"] = {
                    "modules": b_mods,
                    "identity": compute_baseline_identity(base_dir, base_dirs, b_mods),
                    "search_path": [str(d) for d in base_dirs],
                }

            prepared_file_local = work_dir / "prepared.json"
            prepared_file_local.write_text(json.dumps(prepared_manifest, indent=2), encoding="utf-8")
            _ensure_leck_store_dirs(leck_store_dir)
            return b_mods, eff_uses_grh, len(prepared_modules), parts_reused, parts_hashed, time.monotonic() - t_prep

        if stage_fn is not None and len(mod_names) > 1:
            stage_fn(f"hashing {len(mod_names)} modules for leck")
        try:
            baseline_mods, uses_grh, prepared_mod_count, parts_reused, parts_hashed, prep_wall_s = await asyncio.to_thread(
                _prepare_manifest_sync
            )
        except OSError as error:
            if not precompiled:
                raise
            return LeckOutcome(
                Verdict.ERROR, "precompiled_artifact_missing", str(error),
                replay_ms=int((time.monotonic() - t0) * 1000),
            )
        if prepared_mod_count > 1 or prep_wall_s >= 1.0:
            baseline_tag = "unified" if "Main" in baseline_mods else "standard"
            log_fn(
                f"[LECK] Prepared {prepared_mod_count} modules for replay "
                f"(baseline={baseline_tag} reused={parts_reused} hashed={parts_hashed} wall={prep_wall_s:.2f}s)"
            )
        prepared_file = work_dir / "prepared.json"

        max_peak_mem_mb = 0.0
        max_peak_ram_mb = 0.0
        max_peak_swap_mb = 0.0
        frozen_goal_id: str | None = None
        needs_goal_id = any((not is_base_import(imp)) or (imp not in baseline_mods) for imp in goal_imports)
        if needs_goal_id:
            goal_budget = max(1.0, min(current_deadline() - time.monotonic(), float(max(limits.statement_timeout_s, 300))))
            log_fn(f"[LECK] Freezing expected goal with verified statement_imports={goal_imports}")
            goal_out = await self.check_statement(
                statement_text=effective_stmt,
                statement_imports=goal_imports,
                work_dir=work_dir,
                base_dir=base_dir,
                limits=limits,
                log_fn=log_fn,
                out_root=out_root,
                leck_store_dir=leck_store_dir,
                goal_env_dir=goal_env_dir,
                uses_grh=uses_grh,
                cancel_event=cancel_event,
                timeout_s=goal_budget,
                stage_fn=stage_fn,
            )
            max_peak_mem_mb = max(max_peak_mem_mb, goal_out.peak_mem_mb)
            max_peak_ram_mb = max(max_peak_ram_mb, goal_out.peak_ram_mb)
            max_peak_swap_mb = max(max_peak_swap_mb, goal_out.peak_swap_mb)
            if goal_out.verdict != Verdict.ACCEPTED or not goal_out.goal_id:
                err_code = "goal_error" if goal_out.error_code == "statement_type_error" else (goal_out.error_code or "goal_error")
                diag = goal_out.diagnostic or "failed to freeze expected goal with statement_imports"
                return LeckOutcome(
                    goal_out.verdict if goal_out.verdict != Verdict.ACCEPTED else Verdict.ERROR,
                    err_code,
                    diag,
                    replay_ms=int((time.monotonic() - t0) * 1000),
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                )
            frozen_goal_id = goal_out.goal_id

        effective_mod_count = (
            submission_module_count
            if submission_module_count is not None
            else (len(submission_modules) if submission_modules is not None else max(1, prepared_mod_count))
        )
        ladder = build_leck_ladder(
            module_count=effective_mod_count,
            max_cpus=limits.cpus,
            memory_mb=limits.memory_mb,
            raw_ladder=self.oom_ladder,
            compile_peak_mem_mb=compile_peak_mem_mb,
            compile_backoff_steps=compile_backoff_steps,
        )

        backoff_steps = 0
        use_progress = supports_leck_progress_jsonl(self.leck_bin)
        verified_sub_modules: set[str] | None = set() if (use_progress and submission_modules is not None) else None

        for rung_idx, (eff_j, eff_t) in enumerate(ladder):
            remaining_s = current_deadline() - time.monotonic()
            if remaining_s <= 0:
                replay_ms = int((time.monotonic() - t0) * 1000)
                cur_budget = max(effective_timeout, current_deadline() - t0)
                log_fn(f"[LECK] TIMEOUT before {eff_j}j/{eff_t}t attempt (budget={cur_budget:.0f}s)")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "replay_timeout",
                    f"leck kernel replay timed out (budget={cur_budget:.0f}s)",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            env = dict(base_env)
            env["LEAN_NUM_THREADS"] = str(eff_t)

            stage_label = (
                f"leck kernel replay ({eff_j}j/{eff_t}t)"
                if backoff_steps == 0
                else f"leck kernel replay ({eff_j}j/{eff_t}t, backoff #{backoff_steps})"
            )
            if stage_fn is not None:
                stage_fn(stage_label)

            goal_args = ["--goal-id", frozen_goal_id] if frozen_goal_id else ["--expect", str(expect_file)]
            cmd = [
                self.leck_bin,
                "match",
                "--prepared",
                str(prepared_file),
                "--theorem",
                module,
                *goal_args,
                "--artifact-dir",
                str(leck_store_dir),
                "--fresh",
                f"-j{eff_j}",
                f"-t{eff_t}",
                "--json",
            ]
            if use_progress:
                cmd.extend(["--progress", "jsonl"])

            tracker = _LeckProgressTracker(
                eff_j=eff_j,
                eff_t=eff_t,
                expected_replay_total=effective_mod_count,
                log_fn=log_fn,
                stage_fn=stage_fn,
                sandbox=self.sandbox,
                submission_modules=submission_modules,
                verified_sub_modules=verified_sub_modules,
            )

            goal_log = f"--goal-id {frozen_goal_id[:16]}" if frozen_goal_id else "--expect expected_statement.txt"
            log_fn(
                f"[LECK] Running: leck match --prepared prepared.json --theorem {module} {goal_log} "
                f"--fresh -j{eff_j} -t{eff_t} (rung {rung_idx + 1}/{len(ladder)})"
            )
            run_kwargs: dict[str, object] = {
                "cwd": work_dir,
                "env": env,
                "limits": limits,
                "timeout_s": remaining_s,
                "readonly_paths": ro_paths,
                "readwrite_paths": [work_dir, leck_store_dir],
                "cancel_event": cancel_event,
            }
            if use_progress:
                run_kwargs["on_stderr_line"] = tracker.handle_stderr_line
            if deadline_fn is not None:
                run_kwargs["deadline_fn"] = current_deadline
            res = await self.sandbox.run(cmd, **run_kwargs)
            max_peak_mem_mb = max(max_peak_mem_mb, res.peak_mem_mb)
            max_peak_ram_mb = max(max_peak_ram_mb, res.peak_ram_mb)
            max_peak_swap_mb = max(max_peak_swap_mb, res.peak_swap_mb)
            replay_ms = int((time.monotonic() - t0) * 1000)

            if res.cancelled:
                return LeckOutcome(
                    Verdict.ERROR,
                    "cancelled",
                    "cancelled by master",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )
            if res.timed_out:
                cur_budget = max(effective_timeout, current_deadline() - t0)
                inflight = tracker.format_in_flight()
                inflight_part = (
                    f" ({tracker.replayed_done}/{max(effective_mod_count, tracker.replayed_done)} done; in-flight: {inflight})"
                    if inflight
                    else ""
                )
                log_fn(f"[LECK] TIMEOUT at {eff_j}j/{eff_t}t wall={res.wall_s:.2f}s (budget={cur_budget:.0f}s){inflight_part}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "replay_timeout",
                    f"leck kernel replay timed out (budget={cur_budget:.0f}s){inflight_part}",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            report = _parse_json_tail(res.stdout)
            clean_stderr = strip_leck_progress_lines(res.stderr or "")
            alloc_oom = (
                not res.oom_killed
                and res.returncode != 0
                and bool(_LECK_ALLOC_OOM_RE.search(clean_stderr + "\n" + (res.stdout or "")))
            )
            if res.oom_killed or alloc_oom:
                peak_str = format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)
                inflight = tracker.format_in_flight()
                inflight_part = f" [in-flight: {inflight}]" if inflight else ""
                if rung_idx + 1 < len(ladder):
                    next_j, next_t = ladder[rung_idx + 1]
                    backoff_steps += 1
                    log_fn(
                        f"[LECK] OOM at {eff_j}j/{eff_t}t wall={res.wall_s:.2f}s peak={peak_str}{inflight_part}; "
                        f"stepping down to {next_j}j/{next_t}t (verified modules reused from artifact store)"
                    )
                    continue
                log_fn(f"[LECK] OOM at {eff_j}j/{eff_t}t (final rung) wall={res.wall_s:.2f}s peak={peak_str}{inflight_part}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "oom_killed",
                    f"leck kernel replay exceeded memory limit{inflight_part}",
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            if report is None:
                raw_out = (clean_stderr or res.stdout or "").strip()
                sig_note = (
                    format_exec_failure(res, "leck")
                    if (
                        res.killed_signal is not None
                        or (res.systemd_result and res.systemd_result not in ("success", "exit-code"))
                    )
                    else ""
                )
                if sig_note and raw_out:
                    diag = f"{sig_note}\n{raw_out}"[-2000:]
                else:
                    diag = (sig_note or raw_out or f"leck exited {res.returncode}")[-2000:]
                sig_tag = f" sig={res.killed_signal_name}" if res.killed_signal_name else ""
                log_fn(f"[LECK] FAIL ({eff_j}j/{eff_t}t) rc={res.returncode}{sig_tag}: {diag}")
                verdict = Verdict.REJECTED if (res.returncode == 1 or res.killed_signal == SIG_XFSZ) else Verdict.ERROR
                err_code = "fsize_limit_exceeded" if res.killed_signal == SIG_XFSZ else "leck_failed"
                return LeckOutcome(
                    verdict,
                    err_code,
                    diag,
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            matched = bool(report.get("matches_goal")) and report.get("module_outcome") == "verified"
            axioms = sorted(str(a) for a in (report.get("axioms") or []))
            forbidden_axioms = [a for a in axioms if a not in ALLOWED_AXIOMS]

            if not matched:
                code = str(report.get("code") or "goal_mismatch")
                mod_diag = _format_failed_module_reasons(report.get("modules") or ())
                diag = str(
                    report.get("reason")
                    or report.get("message")
                    or mod_diag
                    or f"leck refused submission ({code})"
                )
                log_fn(f"[LECK] REJECTED ({code}, {eff_j}j/{eff_t}t) wall={res.wall_s:.2f}s: {diag}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    code,
                    diag,
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            if forbidden_axioms:
                diag = f"forbidden axioms used: {', '.join(forbidden_axioms)}"
                log_fn(f"[LECK] REJECTED (axiom_forbidden): {diag}")
                return LeckOutcome(
                    Verdict.REJECTED,
                    "axiom_forbidden",
                    diag,
                    replay_ms=replay_ms,
                    peak_mem_mb=max_peak_mem_mb,
                    peak_ram_mb=max_peak_ram_mb,
                    peak_swap_mb=max_peak_swap_mb,
                    backoff_steps=backoff_steps,
                    final_profile=(eff_j, eff_t),
                    replayed_modules=set(verified_sub_modules) if verified_sub_modules is not None else None,
                )

            rests_on = [
                ModuleHash(module=str(m["module"]), sha256=str(m.get("sha256") or ""))
                for m in (report.get("rests_on") or [])
                if isinstance(m, dict) and m.get("module")
            ]
            module_leck_keys: dict[str, str] = {}
            for m in report.get("modules") or ():
                if not isinstance(m, dict):
                    continue
                mname = str(m.get("name") or m.get("module") or "").strip()
                mkey = str(m.get("key") or "").strip()
                if mname and _HEX64_RE.fullmatch(mkey):
                    module_leck_keys[mname] = mkey
            entry_sha = await asyncio.to_thread(sha256_file, entry_file)
            manifest = ProofManifest(
                module=module,
                theorem=module,
                axioms=axioms,
                rests_on=rests_on,
                defs=[],
                entry_sha256=entry_sha,
                files_sha256=files_sha256,
            )
            log_fn(
                f"[LECK] ACCEPTED {module} ({eff_j}j/{eff_t}t, backoffs={backoff_steps}) wall={res.wall_s:.2f}s "
                f"peak={format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)} axioms={axioms}"
            )
            return LeckOutcome(
                Verdict.ACCEPTED,
                manifest=manifest,
                replay_ms=replay_ms,
                peak_mem_mb=max_peak_mem_mb,
                peak_ram_mb=max_peak_ram_mb,
                peak_swap_mb=max_peak_swap_mb,
                backoff_steps=backoff_steps,
                final_profile=(eff_j, eff_t),
                replayed_modules=set(submission_modules) if submission_modules is not None else None,
                module_leck_keys=module_leck_keys,
            )

        # Unreachable because ladder is always non-empty
        return LeckOutcome(Verdict.ERROR, "leck_failed", "empty leck ladder", replay_ms=int((time.monotonic() - t0) * 1000))

    async def warm_goal_env(
        self,
        *,
        base_dir: Path,
        leck_store_dir: Path,
        goal_env_dir: Path,
        log_fn: Callable[[str], None] | None = None,
        timeout_s: float = 300.0,
    ) -> tuple[bool, str]:
        """Pre-warm the shared read-only Mathlib `goal-env` snapshot on the host (idempotent & locked)."""
        base_dirs = discover_base_olean_dirs(base_dir)
        if not base_dirs or not _module_olean_exists(base_dirs, "Mathlib"):
            return False, "Mathlib.olean not found in base_dir"

        goal_env_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(goal_env_dir, 0o755)
        except OSError:
            pass
        _ensure_leck_store_dirs(leck_store_dir)

        tc_dir = _resolve_toolchain_dir(self.lean_bin, base_dir)
        baseline_mods = ["Mathlib"]
        baseline_id = compute_baseline_identity(base_dir, base_dirs, baseline_mods)
        leck_sig = _leck_binary_signature(self.leck_bin)

        # Fast-path: if another co-located worker already warmed this exact baseline + leck binary,
        # skip spawning `leck goal warm` entirely (0ms, zero thundering herd across co-located workers).
        existing_key = _read_valid_goal_env_marker(goal_env_dir, baseline_id, leck_sig)
        if existing_key is not None:
            msg = f"env_key={existing_key[:16]} reused=True (fast-path)"
            if log_fn:
                log_fn(f"[GOAL-ENV] ready: {msg}")
            return True, msg

        lock_file = None
        lock_path = goal_env_dir / ".warm.lock"
        if fcntl is not None:
            try:
                lock_file = open(lock_path, "a+", encoding="utf-8")
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if lock_file is not None:
                    lock_file.close()
                msg = "delegated to concurrent co-located warm"
                if log_fn:
                    log_fn(f"[GOAL-ENV] another co-located worker is already warming goal-env; {msg}")
                return True, msg
            except OSError:
                if lock_file is not None:
                    lock_file.close()
                    lock_file = None

        try:
            # Double-check marker after acquiring host lock
            existing_key = _read_valid_goal_env_marker(goal_env_dir, baseline_id, leck_sig)
            if existing_key is not None:
                msg = f"env_key={existing_key[:16]} reused=True (fast-path)"
                if log_fn:
                    log_fn(f"[GOAL-ENV] ready: {msg}")
                return True, msg

            # Isolate `leck goal warm` artifact store in a disposable temp dir so running as root
            # never leaves root-owned 0755/0600 files inside the shared `cache/leck` store.
            with tempfile.TemporaryDirectory(prefix="leck-goal-warm-") as warm_artifact_dir:
                cmd: list[str] = [
                    self.leck_bin,
                    "goal",
                    "warm",
                    "--toolchain-dir",
                    str(tc_dir),
                    "--worker",
                    self.leck_worker_bin,
                    "--artifact-dir",
                    warm_artifact_dir,
                    "--goal-env-dir",
                    str(goal_env_dir),
                    "--baseline-module",
                    "Mathlib",
                    "--baseline-identity",
                    baseline_id,
                    "--json",
                ]
                for d in base_dirs:
                    cmd.extend(["--base-search-path", str(d)])

                env = dict(os.environ)
                env.pop("LEAN_PATH", None)
                env["LECK_WORKER"] = self.leck_worker_bin
                env["RUST_MIN_STACK"] = str(128 * 1024 * 1024)
                lean_path_obj = _resolve_binary_path(self.lean_bin)
                if lean_path_obj is not None:
                    lean_bin_dir = str(lean_path_obj.parent)
                    parts_p = [p for p in env.get("PATH", "").split(os.pathsep) if p]
                    if lean_bin_dir not in parts_p:
                        env["PATH"] = os.pathsep.join([lean_bin_dir, *parts_p])

                t0 = time.monotonic()
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                        env=env,
                    )
                    stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=max(10.0, timeout_s))
                except TimeoutError:
                    try:
                        proc.kill()  # type: ignore[possibly-undefined]
                        await proc.wait()  # type: ignore[possibly-undefined]
                    except Exception:
                        pass
                    msg = f"leck goal warm timed out after {timeout_s:.0f}s"
                    if log_fn:
                        log_fn(f"[GOAL-ENV] {msg}")
                    return False, msg
                except OSError as exc:
                    msg = f"leck goal warm spawn failed: {exc}"
                    if log_fn:
                        log_fn(f"[GOAL-ENV] {msg}")
                    return False, msg

            stdout = stdout_b.decode("utf-8", errors="replace")
            stderr = stderr_b.decode("utf-8", errors="replace")
            wall_s = time.monotonic() - t0
            report = _parse_json_tail(stdout)
            if proc.returncode != 0 or report is None:
                diag = (stderr or stdout or f"rc={proc.returncode}").strip()[-1000:]
                if log_fn:
                    log_fn(f"[GOAL-ENV] warm failed (rc={proc.returncode}, wall={wall_s:.2f}s): {diag}")
                return False, diag

            env_key = str(report.get("env_key") or "")
            reused = bool(report.get("reused"))
            snap_bytes = int(report.get("snapshot_bytes") or 0)
            if env_key:
                _chmod_tree_world_readable(goal_env_dir / env_key)
                marker_path = _goal_env_marker_path(goal_env_dir, baseline_id)
                tmp_marker = goal_env_dir / f".warmed-{baseline_id[:16]}-{os.getpid()}.tmp"
                try:
                    tmp_marker.write_text(
                        json.dumps(
                            {
                                "baseline_identity": baseline_id,
                                "env_key": env_key,
                                "leck_bin": leck_sig[0],
                                "leck_mtime_ns": leck_sig[1],
                            }
                        ),
                        encoding="utf-8",
                    )
                    os.chmod(tmp_marker, 0o644)
                    os.replace(tmp_marker, marker_path)
                except OSError:
                    try:
                        tmp_marker.unlink(missing_ok=True)
                    except OSError:
                        pass
            msg = (
                f"env_key={env_key[:16]} reused={reused} "
                f"snapshot={snap_bytes / (1024 * 1024):.1f}MiB wall={wall_s:.2f}s"
            )
            if log_fn:
                log_fn(f"[GOAL-ENV] ready: {msg}")
            return True, msg
        finally:
            if lock_file is not None:
                try:
                    if fcntl is not None:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    lock_file.close()
                except OSError:
                    pass

    async def check_statement(
        self,
        *,
        statement_text: str,
        statement_imports: list[str],
        work_dir: Path,
        base_dir: Path,
        limits: ResourceLimits,
        log_fn: Callable[[str], None],
        out_root: Path | None = None,
        leck_store_dir: Path | None = None,
        goal_env_dir: Path | None = None,
        uses_grh: bool = False,
        cancel_event: asyncio.Event | None = None,
        timeout_s: float | None = None,
        stage_fn: Callable[[str], None] | None = None,
    ) -> LeckOutcome:
        """Check and freeze one Lean proposition via `leck goal` inside SandboxRunner."""
        t0 = time.monotonic()
        effective_timeout = (
            float(limits.statement_timeout_s) if timeout_s is None else max(1.0, float(timeout_s))
        )
        base_dirs = discover_base_olean_dirs(base_dir)
        imports = list(statement_imports)
        if not imports and _module_olean_exists(base_dirs, "Mathlib"):
            imports = ["Mathlib"]

        body = (statement_text or "").strip()
        if imports:
            stmt_src = "\n".join(f"import {imp}" for imp in imports) + "\n\n" + body + "\n"
        else:
            stmt_src = body + "\n"
        stmt_file = work_dir / "statement.lean"
        stmt_file.write_text(stmt_src, encoding="utf-8")

        store_dir = leck_store_dir or (work_dir / "leck-store")
        _ensure_leck_store_dirs(store_dir)
        tc_dir = _resolve_toolchain_dir(self.lean_bin, base_dir)

        has_community_oleans = bool(out_root is not None and out_root.is_dir() and any(out_root.rglob("*.olean")))
        is_pure_mathlib = imports == ["Mathlib"] and not has_community_oleans

        cmd: list[str] = [
            self.leck_bin,
            "goal",
            str(stmt_file),
            "--toolchain-dir",
            str(tc_dir),
            "--worker",
            self.leck_worker_bin,
            "--artifact-dir",
            str(store_dir),
            "--json",
        ]
        if goal_env_dir is not None:
            cmd.extend(["--goal-env-dir", str(goal_env_dir)])
        if has_community_oleans and out_root is not None:
            cmd.extend(["--search-path", str(out_root)])
        if base_dirs:
            for d in base_dirs:
                cmd.extend(["--base-search-path", str(d)])
            if is_pure_mathlib:
                baseline_mods = ["Mathlib"]
            else:
                baseline_mods = []
                if _module_olean_exists(base_dirs, "Mathlib"):
                    baseline_mods.append("Mathlib")
                if _module_olean_exists(base_dirs, "ResearchSupport.Defs"):
                    baseline_mods.append("ResearchSupport.Defs")
                if _module_olean_exists(base_dirs, "Main"):
                    baseline_mods.append("Main")
                if _module_olean_exists(base_dirs, "Statements"):
                    baseline_mods.append("Statements")
                for imp in imports:
                    if is_base_import(imp) and imp not in baseline_mods and _module_olean_exists(base_dirs, imp):
                        baseline_mods.append(imp)
            if baseline_mods:
                for bm in baseline_mods:
                    cmd.extend(["--baseline-module", bm])
                cmd.extend(["--baseline-identity", compute_baseline_identity(base_dir, base_dirs, baseline_mods)])

        env = dict(os.environ)
        env.pop("LEAN_PATH", None)
        env["LECK_WORKER"] = self.leck_worker_bin
        env["RUST_MIN_STACK"] = str(128 * 1024 * 1024)
        env["TMPDIR"] = str(work_dir)

        ro_paths: list[Path] = [base_dir]
        if tc_dir.exists():
            ro_paths.append(tc_dir)
        for bin_str in (self.lean_bin, self.leck_bin, self.leck_worker_bin):
            resolved_bin = _resolve_binary_path(bin_str)
            if resolved_bin is not None:
                ro_paths.append(resolved_bin.parent)
                if bin_str == self.lean_bin:
                    lean_bin_dir = str(resolved_bin.parent)
                    parts_p = [p for p in env.get("PATH", "").split(os.pathsep) if p]
                    if lean_bin_dir not in parts_p:
                        env["PATH"] = os.pathsep.join([lean_bin_dir, *parts_p])
        if goal_env_dir is not None and goal_env_dir.exists():
            ro_paths.append(goal_env_dir)
        if out_root is not None and out_root.exists():
            ro_paths.append(out_root)
        ro_paths = _dedup_paths(ro_paths)

        log_fn(
            f"[STMT] Running: leck goal statement.lean (imports={imports or ['Init']}, "
            f"community_oleans={has_community_oleans}, timeout={effective_timeout:.0f}s)"
        )
        res = await self.sandbox.run(
            cmd,
            cwd=work_dir,
            env=env,
            limits=limits,
            timeout_s=effective_timeout,
            readonly_paths=ro_paths,
            readwrite_paths=[work_dir, store_dir],
            cancel_event=cancel_event,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        if res.cancelled:
            log_fn(f"[STMT] CANCELLED wall={res.wall_s:.2f}s")
            return LeckOutcome(
                Verdict.ERROR,
                "cancelled",
                "cancelled by master",
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        if res.timed_out:
            log_fn(f"[STMT] TIMEOUT wall={res.wall_s:.2f}s (budget={effective_timeout:.0f}s)")
            return LeckOutcome(
                Verdict.ERROR,
                "statement_timeout",
                f"leck goal timed out (budget={effective_timeout:.0f}s)",
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        alloc_oom = (
            not res.oom_killed
            and res.returncode != 0
            and bool(_LECK_ALLOC_OOM_RE.search((res.stderr or "") + "\n" + (res.stdout or "")))
        )
        if res.oom_killed or alloc_oom:
            peak_str = format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)
            log_fn(f"[STMT] OOM wall={res.wall_s:.2f}s peak={peak_str}")
            return LeckOutcome(
                Verdict.ERROR,
                "statement_oom",
                "leck goal exceeded memory limit",
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        report = _parse_json_tail(res.stdout)
        if report is None:
            raw_out = (res.stderr or res.stdout or "").strip()
            sig_note = (
                format_exec_failure(res, "leck goal")
                if (
                    res.killed_signal is not None
                    or (res.systemd_result and res.systemd_result not in ("success", "exit-code"))
                )
                else ""
            )
            if sig_note and raw_out:
                diag = f"{sig_note}\n{raw_out}"[-2000:]
            else:
                diag = (sig_note or raw_out or f"leck goal exited {res.returncode}")[-2000:]
            sig_tag = f" sig={res.killed_signal_name}" if res.killed_signal_name else ""
            err_code = "fsize_limit_exceeded" if res.killed_signal == SIG_XFSZ else "leck_failed"
            log_fn(f"[STMT] ERROR ({err_code}) rc={res.returncode}{sig_tag} wall={res.wall_s:.2f}s: {diag}")
            return LeckOutcome(
                Verdict.ERROR,
                err_code,
                diag,
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        outcome = str(report.get("outcome") or "")
        code = str(report.get("code") or "")
        snap_hit = bool(report.get("env_snapshot_hit"))
        cache_hit = bool(report.get("goal_cache_hit"))
        fb_reason = report.get("env_snapshot_fallback_reason")
        if stage_fn is not None and is_pure_mathlib and not snap_hit and not cache_hit and fb_reason:
            stage_fn("Leck 正在核验题面 · 完整导入")

        if outcome == "verified" and res.returncode == 0:
            goal_id = str(report.get("goal_id") or "")
            obj_sha = str(report.get("object") or "")
            peak_str = format_mem_peak(res.peak_mem_mb, res.peak_ram_mb, res.peak_swap_mb)
            fb_part = f" fallback={fb_reason}" if fb_reason else ""
            log_fn(
                f"[STMT] ACCEPTED wall={res.wall_s:.2f}s peak={peak_str} "
                f"goal_id={goal_id[:16]} object={obj_sha[:16]} "
                f"cache_hit={cache_hit} snap_hit={snap_hit}{fb_part}"
            )
            return LeckOutcome(
                Verdict.ACCEPTED,
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
                goal_id=goal_id or None,
            )

        if outcome == "rejected":
            diag = str(
                report.get("reason") or report.get("message") or res.stderr or "statement failed elaboration"
            ).strip()[-2000:]
            log_fn(f"[STMT] REJECTED (statement_type_error) wall={res.wall_s:.2f}s: {diag}")
            return LeckOutcome(
                Verdict.REJECTED,
                "statement_type_error",
                diag,
                replay_ms=elapsed_ms,
                peak_mem_mb=res.peak_mem_mb,
            )

        err_map = {
            "resource_exhausted": "statement_resource_exhausted",
            "import_error": "statement_import_error",
            "setup_error": "statement_setup_error",
            "worker_error": "statement_worker_error",
        }
        err_code = err_map.get(code, f"statement_{code}" if code else "leck_failed")
        diag = str(
            report.get("reason") or report.get("message") or res.stderr or f"leck goal incomplete ({code or res.returncode})"
        ).strip()[-2000:]
        log_fn(f"[STMT] ERROR ({err_code}) wall={res.wall_s:.2f}s: {diag}")
        return LeckOutcome(
            Verdict.ERROR,
            err_code,
            diag,
            replay_ms=elapsed_ms,
            peak_mem_mb=res.peak_mem_mb,
        )


def _format_failed_module_reasons(modules: Sequence[object], *, max_items: int = 12) -> str:
    """Summarize failing Leck `ModuleReport` entries with root causes first.

    Supports both Leck's current `ModuleReport` schema (`name` / `state` / `reason`, where
    passing states are `reused` or `replayed`) and legacy mock entries (`module` / `outcome`).
    """
    primary: list[str] = []
    secondary: list[str] = []
    for entry in modules:
        if not isinstance(entry, dict):
            continue
        state = str(entry.get("state") or "").strip().lower()
        outcome = str(entry.get("outcome") or "").strip().lower()
        if state in {"reused", "replayed", "verified"} or outcome == "verified":
            continue
        raw_reason = entry.get("reason") or entry.get("code")
        if not state and not outcome and not raw_reason:
            continue
        mod_name = str(entry.get("name") or entry.get("module") or "<unknown>").strip()
        reason = str(raw_reason or state or outcome or "verification failed").strip()
        formatted = f"{mod_name}: {reason}"
        if reason.startswith("blocked by ") or reason == "a required dependency failed":
            secondary.append(formatted)
        else:
            primary.append(formatted)
    ordered = [*primary, *secondary]
    if not ordered:
        return ""
    if max_items > 0 and len(ordered) > max_items:
        shown = "; ".join(ordered[:max_items])
        return f"{shown} (+{len(ordered) - max_items} more)"
    return "; ".join(ordered)


def _parse_json_tail(stdout: str) -> dict | None:
    text = (stdout or "").strip()
    if not text:
        return None
    for candidate in [text, *reversed(text.splitlines())]:
        s = candidate.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None
