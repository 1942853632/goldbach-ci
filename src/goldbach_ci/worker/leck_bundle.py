"""Leck store layout, baseline identity, record indexing, and atomic bundle packaging/install."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
from collections.abc import Sequence
from pathlib import Path

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_LECK_MODULE_RE = re.compile(rb'"module"\s*:\s*"([^"\\]+)"')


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


def _repair_existing_target_perms(target: Path) -> None:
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


def install_leck_bundle_manifest(leck_store_dir: Path, bundle_bytes: bytes) -> list[str] | None:
    """Install a trusted .leck.tar.gz/.tar.zst bundle (records/<k>.leck + objects/<sha>) into local Leck store.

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
                _repair_existing_target_perms(target)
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
    """Stream-install a trusted `.leck.tar.gz`/`.tar.zst` file into local Leck store with O(1) RAM.

    Verifies every `objects/<sha>` digest on the fly in 1 MiB chunks before publishing
    objects first and records second (preserving Leck's atomic visibility invariant).
    """
    records_dir, objects_dir = _ensure_leck_store_dirs(leck_store_dir)
    staged_objects: list[tuple[Path, Path]] = []
    staged_records: list[tuple[Path, Path]] = []
    seen_objects: list[str] = []
    seen_records: list[str] = []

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
                    _repair_existing_target_perms(target)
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
    """Install a trusted .leck.tar.gz/.tar.zst bundle (records/<k>.leck + objects/<sha>) into local Leck store."""
    return install_leck_bundle_manifest(leck_store_dir, bundle_bytes) is not None
