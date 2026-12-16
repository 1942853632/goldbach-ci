"""Shared host-local content-addressed cache (.olean / .leck) with atomic writes and size-aware LRU pruning."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Sequence
from contextlib import contextmanager
from pathlib import Path

from ..shared.hashing import (
    OLEAN_SPLIT_COMPRESSION,
    OleanPartDigest,
    compress_file_zstd,
    olean_part_paths,
    pack_olean_bundle,
    sha256_and_md5_b64_file,
    sha256_file,
)
from ..shared.protocol import ArtifactKind

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    _fcntl = None

_MIB = 1024 * 1024
_GIB = 1024**3


def _pid_alive(pid: int) -> bool:
    """Return True if local process `pid` still exists (used to protect active long-running workers)."""
    if pid <= 0:
        return False
    if os.name == "posix":
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
    try:
        import psutil

        return bool(psutil.pid_exists(pid))
    except Exception:
        return True


class SharedLocalCache:
    """Content-addressed cache directory safely shared by all Workers on the same host."""

    def __init__(
        self,
        root_dir: Path,
        *,
        max_gb: float = 100.0,
        low_watermark_ratio: float = 0.85,
        min_free_gb: float = 0.0,
        protect_age_s: float = 300.0,
        ephemeral_max_age_s: float = 24 * 3600.0,
        ephemeral_sweep_interval_s: float = 300.0,
        pending_upload_orphan_ttl_s: float = 12 * 3600.0,
        pending_upload_max_ttl_s: float = 24 * 3600.0,
        unreferenced_leck_grace_s: float = 12 * 3600.0,
    ) -> None:
        self.root = root_dir.resolve()
        self.olean_dir = self.root / "olean"
        self.olean_hashes_dir = self.root / "olean_hashes"
        self.leck_dir = self.root / "leck"
        self.leck_records_dir = self.leck_dir / "records"
        self.leck_objects_dir = self.leck_dir / "objects"
        self.leck_installed_dir = self.leck_dir / "installed"
        self.leck_queries_dir = self.leck_dir / "queries"
        self.leck_staging_dir = self.leck_dir / "staging"
        self.leck_locks_dir = self.leck_dir / "locks"
        self.pending_upload_dir = self.root / ".pending_upload"
        self.active_leck_dir = self.root / ".active_leck"
        self.max_bytes = int(max(0.5, max_gb) * _GIB)
        self.low_watermark_ratio = min(0.98, max(0.5, float(low_watermark_ratio)))
        self.min_free_bytes = int(max(0.0, min_free_gb) * _GIB)
        self.protect_age_s = max(0.0, float(protect_age_s))
        self.ephemeral_max_age_s = max(60.0, float(ephemeral_max_age_s))
        self.ephemeral_sweep_interval_s = max(0.0, float(ephemeral_sweep_interval_s))
        self.pending_upload_orphan_ttl_s = max(60.0, float(pending_upload_orphan_ttl_s))
        self.pending_upload_max_ttl_s = max(self.pending_upload_orphan_ttl_s, float(pending_upload_max_ttl_s))
        self.unreferenced_leck_grace_s = max(60.0, float(unreferenced_leck_grace_s))
        self._inproc_prune_lock = threading.Lock()
        for d in (
            self.olean_dir,
            self.olean_hashes_dir,
            self.leck_records_dir,
            self.leck_objects_dir,
            self.leck_installed_dir,
            self.pending_upload_dir,
            self.active_leck_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def path_for(self, kind: ArtifactKind, cache_key: str) -> Path:
        if kind == ArtifactKind.OLEAN:
            return self.olean_dir / f"{cache_key}.olean"
        if kind == ArtifactKind.LECK_RECORD:
            # Place portable .leck.tar.gz side-by-side with {cache_key}.olean (same layout as OSS)
            return self.olean_dir / f"{cache_key}.leck.tar.gz"
        if kind == ArtifactKind.LECK_OBJECT:
            return self.leck_objects_dir / cache_key
        return self.root / f"{cache_key}.bin"

    def get(self, kind: ArtifactKind, cache_key: str, *, expected_sha256: str | None = None) -> Path | None:
        if kind == ArtifactKind.OLEAN:
            with self._prune_lock(blocking=True):
                p = self.path_for(kind, cache_key)
                if not self._olean_complete(p):
                    return None
                if expected_sha256 and sha256_file(p) != expected_sha256:
                    self._remove_olean(p)
                    self.olean_hash_path(cache_key).unlink(missing_ok=True)
                    return None
                for part in olean_part_paths(p):
                    try:
                        os.utime(part, None)
                    except OSError:
                        pass
                return p
        p = self.path_for(kind, cache_key)
        if not p.is_file() or p.is_symlink():
            return None
        if expected_sha256 and sha256_file(p) != expected_sha256:
            p.unlink(missing_ok=True)
            return None
        try:
            os.utime(p, None)
        except OSError:
            pass
        return p

    def put_from_file(self, kind: ArtifactKind, cache_key: str, src: Path) -> Path:
        dst = self.path_for(kind, cache_key)
        if kind == ArtifactKind.OLEAN:
            with self._prune_lock(blocking=True):
                parts = olean_part_paths(src)
                if self._olean_complete(dst):
                    if len(parts) == 3 and len(olean_part_paths(dst)) == 1:
                        if sha256_file(src) != sha256_file(dst):
                            raise OSError("split upgrade primary differs from existing cache entry")
                    else:
                        return dst
                self.olean_hash_path(cache_key).unlink(missing_ok=True)
                self._publish_olean_locked(src, dst)
                return dst
        return self._put_single_from_file(src, dst)

    def _put_single_from_file(self, src: Path, dst: Path) -> Path:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.is_file():
            return dst
        if os.name == "posix" and src.is_file() and not src.is_symlink():
            # Zero-copy kernel-atomic first-writer-wins hardlink on the same filesystem:
            # take root ownership and lock 0o444 first so sandboxed processes can never
            # mutate the shared inode, and `os.link(src, dst)` never replaces an existing
            # immutable cache entry published concurrently by a co-located worker.
            try:
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    os.chown(src, 0, 0)
            except OSError:
                pass
            try:
                os.chmod(src, 0o444)
            except OSError:
                pass
            try:
                os.link(src, dst)
                return dst
            except FileExistsError:
                return dst
            except OSError:
                pass
        fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=".cache-")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            shutil.copyfile(src, tmp_path)
            if os.name == "posix":
                os.chmod(tmp_path, 0o444)
                try:
                    os.link(tmp_path, dst)
                except FileExistsError:
                    pass
            elif not dst.is_file():
                os.replace(tmp_path, dst)
        finally:
            tmp_path.unlink(missing_ok=True)
        return dst

    def put_bytes(self, kind: ArtifactKind, cache_key: str, data: bytes) -> Path:
        if kind == ArtifactKind.OLEAN:
            with tempfile.TemporaryDirectory(dir=self.root, prefix=".olean-bytes-") as temp:
                src = Path(temp) / "module.olean"
                src.write_bytes(data)
                return self.put_from_file(kind, cache_key, src)
        dst = self.path_for(kind, cache_key)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.is_file():
            return dst
        fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=".cache-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            if os.name == "posix":
                os.chmod(tmp_name, 0o444)
                try:
                    os.link(tmp_name, dst)
                except FileExistsError:
                    pass
            elif not dst.is_file():
                os.replace(tmp_name, dst)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return dst

    def link_or_copy(self, src: Path, dst: Path) -> None:
        if src.suffix == ".olean" or dst.suffix == ".olean":
            with self._prune_lock(blocking=True):
                self._publish_olean_locked(src, dst)
            return
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        try:
            os.link(src, dst)
        except OSError:
            shutil.copyfile(src, dst)

    @staticmethod
    def _olean_complete(path: Path) -> bool:
        try:
            olean_part_paths(path)
        except OSError:
            return False
        return True

    @staticmethod
    def _remove_olean(path: Path) -> None:
        # Withdraw the primary before removing anything that an importer needs.
        for suffix in ("", ".server", ".private", ".split"):
            Path(str(path) + suffix).unlink(missing_ok=True)

    def _publish_olean_locked(self, src: Path, dst: Path) -> None:
        parts = olean_part_paths(src)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".olean-publish-") as temp:
            staged = Path(temp) / "module.olean"
            suffixes = ("", ".server", ".private")[:len(parts)]
            for part, suffix in zip(parts, suffixes, strict=True):
                staged_part = Path(str(staged) + suffix)
                try:
                    os.link(part, staged_part)
                except OSError:
                    shutil.copyfile(part, staged_part)
                if os.name == "posix":
                    try:
                        if hasattr(os, "geteuid") and os.geteuid() == 0:
                            os.chown(staged_part, 0, 0)
                    except OSError:
                        pass
                    if staged_part.stat().st_mode & 0o222:
                        os.chmod(staged_part, 0o444)
            self._remove_olean(dst)
            try:
                if len(parts) == 3:
                    # A persistent marker prevents two missing companions from looking like a legacy hit.
                    Path(str(dst) + ".split").write_bytes(b"1\n")
                    for suffix in suffixes[1:]:
                        os.replace(Path(str(staged) + suffix), Path(str(dst) + suffix))
                os.replace(staged, dst)
            except BaseException:
                self._remove_olean(dst)
                raise

    def stage_olean_for_upload(
        self,
        cached_path: Path,
        cache_key: str,
        upload_dir: Path,
        *,
        level: int = 0,
    ) -> tuple[Path, int, str, str | None, str]:
        """Snapshot one complete cache entry and return wire path, size, digests and format."""
        with self._prune_lock(blocking=True):
            parts = olean_part_paths(cached_path)
            if len(parts) == 3:
                dst = upload_dir / f"{cache_key}.olean.split"
                size, sha, md5 = pack_olean_bundle(cached_path, dst)
                return dst, size, sha, md5, OLEAN_SPLIT_COMPRESSION
            if level > 0:
                dst = upload_dir / f"{cache_key}.olean.zst"
                size, sha, md5 = compress_file_zstd(cached_path, dst, level=level)
                return dst, size, sha, md5, f"zstd:{level}"
            # A private hardlink also survives eviction of the shared cache during a PUT retry.
            dst = upload_dir / f"{cache_key}.olean"
            self._publish_olean_locked(cached_path, dst)
            sha, md5 = sha256_and_md5_b64_file(dst)
            return dst, dst.stat().st_size, sha, md5, ""

    def leck_installed_marker_path(self, cache_key: str) -> Path:
        return self.leck_installed_dir / f"{cache_key}.json"

    def olean_hash_path(self, cache_key: str) -> Path:
        return self.olean_hashes_dir / f"{cache_key}.json"

    def put_olean_sha256(
        self,
        cache_key: str,
        sha256: str,
        size_bytes: int,
        *,
        md5_b64: str | None = None,
        digest: OleanPartDigest | None = None,
    ) -> Path:
        """Persist primary-only metadata for the current immutable cache generation.

        A stat-bound digest can avoid rehashing. Older callers are recalibrated under
        the cache lock so eviction and recreation cannot attach an obsolete digest.
        """
        with self._prune_lock(blocking=True):
            dst = self.olean_hash_path(cache_key)
            primary = self.path_for(ArtifactKind.OLEAN, cache_key)
            if not self._olean_complete(primary):
                dst.unlink(missing_ok=True)
                return dst
            can_reuse = (
                digest is not None
                and digest.sha256 == sha256
                and digest.size == size_bytes
                and (md5_b64 is None or digest.md5_b64 == md5_b64)
                and digest.matches_path(primary)
            )
            if not can_reuse:
                if md5_b64 is None:
                    sha256 = sha256_file(primary)
                else:
                    sha256, md5_b64 = sha256_and_md5_b64_file(primary)
            size_bytes = primary.stat().st_size
            self.olean_hashes_dir.mkdir(parents=True, exist_ok=True)
            doc: dict[str, object] = {"sha256": sha256, "size": size_bytes}
            if md5_b64:
                doc["md5_b64"] = md5_b64
            payload = json.dumps(doc, separators=(",", ":")).encode("utf-8")
            fd, tmp_name = tempfile.mkstemp(dir=self.olean_hashes_dir, prefix=".ohash-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(payload)
                if os.name == "posix":
                    os.chmod(tmp_name, 0o644)
                os.replace(tmp_name, dst)
            finally:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
            return dst

    def get_olean_sha256(
        self,
        cache_key: str,
        *,
        expected_size: int | None = None,
        expected_path: Path | None = None,
    ) -> str | None:
        """Return primary SHA-256 for a complete cache entry with matching size metadata."""
        with self._prune_lock(blocking=True):
            p = self.olean_hash_path(cache_key)
            primary = self.path_for(ArtifactKind.OLEAN, cache_key)
            if not self._olean_complete(primary):
                p.unlink(missing_ok=True)
                return None
            if not p.is_file() or p.is_symlink():
                return None
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                p.unlink(missing_ok=True)
                return None
            if not isinstance(data, dict):
                p.unlink(missing_ok=True)
                return None
            sha = data.get("sha256")
            size = data.get("size")
            if (
                not isinstance(sha, str)
                or len(sha) != 64
                or any(c not in "0123456789abcdef" for c in sha)
                or not isinstance(size, int)
                or size < 0
                or size != primary.stat().st_size
            ):
                p.unlink(missing_ok=True)
                return None
            if expected_size is not None and size != expected_size:
                p.unlink(missing_ok=True)
                return None
            if expected_path is not None:
                try:
                    if not os.path.samestat(primary.stat(), expected_path.stat()):
                        return None
                except OSError:
                    return None
            return sha

    def pending_upload_path(self, cache_key: str, kind: ArtifactKind) -> Path:
        return self.pending_upload_dir / f"{cache_key}.{kind.value}.json"

    def pin_pending_upload(
        self,
        cache_key: str,
        kind: ArtifactKind,
        *,
        leck_files: Sequence[str] | None = None,
    ) -> Path:
        """Pin a newly produced local cache artifact until Master confirms it is uploaded to OSS.

        `prune_lru()` unconditionally skips pinned `.olean` / `.leck` files even under disk pressure
        so no co-located worker can evict an artifact before it reaches durable remote storage.
        """
        self.pending_upload_dir.mkdir(parents=True, exist_ok=True)
        dst = self.pending_upload_path(cache_key, kind)
        payload = json.dumps(
            {
                "cache_key": cache_key,
                "kind": kind.value,
                "pid": os.getpid(),
                "created_at": time.time(),
                "leck_files": sorted(set(leck_files or ())),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=self.pending_upload_dir, prefix=".pin-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            if os.name == "posix":
                os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, dst)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return dst

    def unpin_pending_upload(self, cache_key: str, kind: ArtifactKind) -> None:
        """Release the local upload-protection pin once the artifact is confirmed on OSS."""
        try:
            self.pending_upload_path(cache_key, kind).unlink(missing_ok=True)
        except OSError:
            pass

    def _collect_pinned_upload_paths(self, now: float) -> tuple[set[str], set[str]]:
        """Return `(pinned_olean_dir_filenames, pinned_leck_relpaths)` protected from LRU eviction."""
        pinned_olean_names: set[str] = set()
        pinned_leck_rels: set[str] = set()
        if not self.pending_upload_dir.is_dir():
            return pinned_olean_names, pinned_leck_rels
        for marker in self.pending_upload_dir.iterdir():
            if not marker.is_file() or marker.name.startswith(".") or not marker.name.endswith(".json"):
                continue
            try:
                data = json.loads(marker.read_text(encoding="utf-8"))
            except Exception:
                marker.unlink(missing_ok=True)
                continue
            if not isinstance(data, dict):
                marker.unlink(missing_ok=True)
                continue
            ckey = str(data.get("cache_key") or "").strip()
            kind_str = str(data.get("kind") or "").strip()
            pid = int(data.get("pid") or 0)
            created_at = float(data.get("created_at") or 0.0)
            age_s = max(0.0, now - created_at) if created_at > 0 else self.pending_upload_orphan_ttl_s
            # Unconditionally reap pins exceeding the hard max TTL (even if the long-lived
            # worker process is still alive) as well as dead-worker orphan markers past orphan TTL.
            if age_s >= self.pending_upload_max_ttl_s or (
                age_s >= self.pending_upload_orphan_ttl_s and not _pid_alive(pid)
            ):
                marker.unlink(missing_ok=True)
                continue
            if not ckey:
                continue
            if kind_str == ArtifactKind.OLEAN.value:
                pinned_olean_names.add(f"{ckey}.olean")
            elif kind_str == ArtifactKind.LECK_RECORD.value:
                pinned_olean_names.add(f"{ckey}.leck.tar.gz")
                raw_files = data.get("leck_files")
                if isinstance(raw_files, list) and raw_files:
                    for rel in raw_files:
                        if isinstance(rel, str) and "/" in rel and ".." not in rel.split("/"):
                            pinned_leck_rels.add(rel)
                else:
                    inst = self.leck_installed_marker_path(ckey)
                    if inst.is_file():
                        try:
                            idata = json.loads(inst.read_text(encoding="utf-8"))
                            for rel in idata.get("files") or ():
                                if isinstance(rel, str) and "/" in rel and ".." not in rel.split("/"):
                                    pinned_leck_rels.add(rel)
                        except Exception:
                            pass
            elif kind_str == ArtifactKind.LECK_OBJECT.value:
                pinned_leck_rels.add(f"objects/{ckey}")
        return pinned_olean_names, pinned_leck_rels

    def active_leck_pin_path(self, job_id: str) -> Path:
        safe = "".join(c if (c.isalnum() or c in "-_") else "_" for c in job_id)[:96] or "job"
        return self.active_leck_dir / f"{safe}.json"

    def pin_active_job_leck(self, job_id: str, cache_keys: Sequence[str]) -> Path | None:
        """Pin external dependency Leck files needed by an in-flight job until `leck match` finishes."""
        leck_rels: set[str] = set()
        for ckey in dict.fromkeys(cache_keys):
            inst = self.leck_installed_marker_path(ckey)
            if not inst.is_file() or inst.is_symlink():
                continue
            try:
                idata = json.loads(inst.read_text(encoding="utf-8"))
                for rel in idata.get("files") or ():
                    if isinstance(rel, str) and "/" in rel and ".." not in rel.split("/"):
                        leck_rels.add(rel)
            except Exception:
                continue
        if not leck_rels:
            return None
        self.active_leck_dir.mkdir(parents=True, exist_ok=True)
        dst = self.active_leck_pin_path(job_id)
        payload = json.dumps(
            {
                "job_id": job_id,
                "pid": os.getpid(),
                "created_at": time.time(),
                "leck_files": sorted(leck_rels),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=self.active_leck_dir, prefix=".active-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            if os.name == "posix":
                os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, dst)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return dst

    def unpin_active_job_leck(self, job_id: str) -> None:
        """Release active-job Leck pin marker once the job exits."""
        try:
            self.active_leck_pin_path(job_id).unlink(missing_ok=True)
        except OSError:
            pass

    def _collect_active_job_leck_paths(self, now: float) -> set[str]:
        """Return `leck/{records,objects}` relpaths pinned by currently active local jobs."""
        pinned: set[str] = set()
        if not self.active_leck_dir.is_dir():
            return pinned
        for marker in self.active_leck_dir.iterdir():
            if not marker.is_file() or marker.name.startswith(".") or not marker.name.endswith(".json"):
                continue
            try:
                data = json.loads(marker.read_text(encoding="utf-8"))
            except Exception:
                marker.unlink(missing_ok=True)
                continue
            if not isinstance(data, dict):
                marker.unlink(missing_ok=True)
                continue
            pid = int(data.get("pid") or 0)
            created_at = float(data.get("created_at") or 0.0)
            age_s = max(0.0, now - created_at) if created_at > 0 else self.pending_upload_max_ttl_s
            if age_s >= self.pending_upload_max_ttl_s or not _pid_alive(pid):
                marker.unlink(missing_ok=True)
                continue
            for rel in data.get("leck_files") or ():
                if isinstance(rel, str) and "/" in rel and ".." not in rel.split("/"):
                    pinned.add(rel)
        return pinned

    def mark_leck_bundle_installed(
        self, cache_key: str, rel_files: Sequence[str], *, bundle_bytes: int | None = None
    ) -> Path:
        """Persist a lightweight manifest marker recording which leck files a bundle installed."""
        self.leck_installed_dir.mkdir(parents=True, exist_ok=True)
        dst = self.leck_installed_marker_path(cache_key)
        doc: dict[str, object] = {"files": sorted(set(rel_files))}
        if bundle_bytes is not None and int(bundle_bytes) > 0:
            doc["bundle_bytes"] = int(bundle_bytes)
        payload = json.dumps(doc, separators=(",", ":")).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=self.leck_installed_dir, prefix=".installed-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            if os.name == "posix":
                os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, dst)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return dst

    def check_leck_bundle_installed(self, cache_key: str) -> tuple[bool, int]:
        """Fast O(1) stat check returning `(installed, bundle_bytes)` for an unpacked `.leck.tar.gz`.

        Also refreshes mtime on referenced `leck/records` and `leck/objects` files so `prune_lru()`
        keeps actively-used dependencies hot. Self-heals by returning ``(False, 0)`` (and dropping
        the stale marker) if any referenced file was evicted or corrupted.
        """
        marker = self.leck_installed_marker_path(cache_key)
        if not marker.is_file() or marker.is_symlink():
            return False, 0
        try:
            data = json.loads(marker.read_text(encoding="utf-8"))
        except Exception:
            marker.unlink(missing_ok=True)
            return False, 0
        files = data.get("files") if isinstance(data, dict) else None
        if not isinstance(files, list) or not files:
            marker.unlink(missing_ok=True)
            return False, 0
        leck_root = self.root / "leck"
        resolved_targets: list[Path] = []
        for rel in files:
            if not isinstance(rel, str) or "/" not in rel or ".." in rel.split("/"):
                marker.unlink(missing_ok=True)
                return False, 0
            target = leck_root / rel
            if not target.is_file() or target.is_symlink():
                marker.unlink(missing_ok=True)
                return False, 0
            resolved_targets.append(target)
        for target in resolved_targets:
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
        try:
            os.utime(marker, None)
        except OSError:
            pass
        raw_bytes = data.get("bundle_bytes") if isinstance(data, dict) else 0
        try:
            bundle_bytes = max(0, int(raw_bytes or 0))
        except (TypeError, ValueError):
            bundle_bytes = 0
        return True, bundle_bytes

    def is_leck_bundle_installed(self, cache_key: str) -> bool:
        """Fast O(1) stat check confirming every record/object from a cached `.leck.tar.gz` is present."""
        return self.check_leck_bundle_installed(cache_key)[0]

    @contextmanager
    def _prune_lock(self, *, blocking: bool = False):
        """Acquire the cross-process cache maintenance lock (`.prune.lock`)."""
        if not self._inproc_prune_lock.acquire(blocking=blocking):
            yield False
            return
        fh = None
        try:
            if _fcntl is not None:
                lock_path = self.root / ".prune.lock"
                fh = lock_path.open("a+b")
                flags = _fcntl.LOCK_EX if blocking else (_fcntl.LOCK_EX | _fcntl.LOCK_NB)
                try:
                    _fcntl.flock(fh.fileno(), flags)
                except BlockingIOError:
                    yield False
                    return
            yield True
        finally:
            if fh is not None:
                try:
                    if _fcntl is not None:
                        _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    fh.close()
                except OSError:
                    pass
            self._inproc_prune_lock.release()

    @contextmanager
    def _try_prune_lock(self):
        """Acquire a non-blocking cross-process prune lock so concurrent workers don't stampede."""
        with self._prune_lock(blocking=False) as acquired:
            yield acquired

    def _collect_installed_leck_index(self) -> tuple[dict[str, set[Path]], int]:
        """Scan `leck/installed/*.json`, remove broken markers, and map relpath -> marker paths."""
        rel_to_markers: dict[str, set[Path]] = {}
        removed = 0
        if not self.leck_installed_dir.is_dir():
            return rel_to_markers, 0
        for marker in self.leck_installed_dir.iterdir():
            if not marker.is_file() or marker.name.startswith(".") or not marker.name.endswith(".json"):
                continue
            try:
                data = json.loads(marker.read_text(encoding="utf-8"))
            except Exception:
                marker.unlink(missing_ok=True)
                removed += 1
                continue
            files = data.get("files") if isinstance(data, dict) else None
            if not isinstance(files, list) or not files:
                marker.unlink(missing_ok=True)
                removed += 1
                continue
            valid = True
            valid_rels: list[str] = []
            for rel in files:
                if not isinstance(rel, str) or "/" not in rel or ".." in rel.split("/"):
                    valid = False
                    break
                if not (self.leck_dir / rel).is_file():
                    valid = False
                    break
                valid_rels.append(rel)
            if not valid:
                marker.unlink(missing_ok=True)
                removed += 1
                continue
            for rel in valid_rels:
                rel_to_markers.setdefault(rel, set()).add(marker)
        return rel_to_markers, removed

    def _prune_ephemeral_locked(self, now: float, *, pinned_olean_names: set[str] | None = None) -> int:
        """Clean interrupted olean staging, stale Leck files and redundant installed bundles."""
        removed = 0
        q_cutoff = now - self.ephemeral_max_age_s
        l_cutoff = now - (self.ephemeral_max_age_s * 2.0)

        # Olean publication holds this same lock throughout staging, so these are abandoned.
        for entry in self.olean_dir.glob(".olean-publish-*"):
            try:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass

        # 1. Stale files under leck/queries/** (preserve top-level subdirs records/objects/goals)
        if self.leck_queries_dir.is_dir():
            for root_str, _dirs, filenames in os.walk(self.leck_queries_dir):
                root_p = Path(root_str)
                for fname in filenames:
                    p = root_p / fname
                    try:
                        if p.stat().st_mtime < q_cutoff:
                            p.unlink(missing_ok=True)
                            removed += 1
                    except OSError:
                        pass

        # 2. Stale entries in leck/staging
        if self.leck_staging_dir.is_dir():
            for entry in self.leck_staging_dir.iterdir():
                try:
                    if entry.stat().st_mtime < q_cutoff:
                        if entry.is_dir() and not entry.is_symlink():
                            shutil.rmtree(entry, ignore_errors=True)
                        else:
                            entry.unlink(missing_ok=True)
                        removed += 1
                except OSError:
                    pass

        # 3. Stale lock files in leck/locks
        if self.leck_locks_dir.is_dir():
            for entry in self.leck_locks_dir.iterdir():
                if not entry.is_file():
                    continue
                try:
                    if entry.stat().st_mtime < l_cutoff:
                        entry.unlink(missing_ok=True)
                        removed += 1
                except OSError:
                    pass

        # 4. Redundant *.leck.tar.gz in olean_dir that are already unpacked+installed locally (>10m old)
        tar_cutoff = now - max(600.0, self.protect_age_s)
        if self.olean_dir.is_dir() and self.leck_installed_dir.is_dir():
            for p in self.olean_dir.iterdir():
                if not p.name.endswith(".leck.tar.gz") or p.name.startswith(".") or not p.is_file():
                    continue
                if pinned_olean_names and p.name in pinned_olean_names:
                    continue
                ckey = p.name[: -len(".leck.tar.gz")]
                if not self.leck_installed_marker_path(ckey).is_file():
                    continue
                try:
                    if p.stat().st_mtime < tar_cutoff:
                        p.unlink(missing_ok=True)
                        removed += 1
                except OSError:
                    pass

        return removed

    def _should_run_ephemeral_sweep(self, now: float) -> bool:
        if self.ephemeral_sweep_interval_s <= 0:
            return True
        stamp = self.root / ".prune_ephemeral.stamp"
        try:
            return (now - stamp.stat().st_mtime) >= self.ephemeral_sweep_interval_s
        except OSError:
            return True

    def _touch_ephemeral_stamp(self) -> None:
        stamp = self.root / ".prune_ephemeral.stamp"
        try:
            stamp.touch(exist_ok=True)
            os.utime(stamp, None)
        except OSError:
            pass

    def prune_lru(self, *, force_ephemeral: bool = False) -> int:
        """Size-aware, hysteresis-governed, lock-protected cache eviction + ephemeral Leck hygiene.

        - Uses a non-blocking cross-process lock (`.prune.lock`) so concurrent workers don't stampede.
        - Cleans stale `leck/queries`, `leck/staging`, `leck/locks`, and redundant `.leck.tar.gz`.
        - Evicts down to `low_watermark_ratio * max_bytes` (default 85%) once `max_bytes` is exceeded,
          or further if host free disk space falls below `min_free_bytes`.
        - Ranks candidates by `age_s * max(1.0, size_mib) * tier_mult` so giant one-shot Cut leaves
          and unreferenced failed-job Leck blobs are evicted before small, frequently reused lemmas.
        """
        with self._try_prune_lock() as acquired:
            if not acquired:
                return 0
            now = time.time()
            evicted = 0
            pinned_olean_names, pinned_leck_rels = self._collect_pinned_upload_paths(now)
            pinned_leck_rels |= self._collect_active_job_leck_paths(now)

            ran_ephemeral = False
            if force_ephemeral or self._should_run_ephemeral_sweep(now):
                evicted += self._prune_ephemeral_locked(now, pinned_olean_names=pinned_olean_names)
                self._touch_ephemeral_stamp()
                ran_ephemeral = True

            # Scan persistent cache directories
            entries: list[tuple[int, int, Path, str | None]] = []
            total = 0
            scan_dirs = (
                (self.olean_dir, None),
                (self.leck_records_dir, "records"),
                (self.leck_objects_dir, "objects"),
            )
            for d, leck_sub in scan_dirs:
                if not d.is_dir():
                    continue
                for p in d.iterdir():
                    if not p.is_file() or p.name.startswith("."):
                        continue
                    if d == self.olean_dir and p.name.endswith((".olean.server", ".olean.private", ".olean.split")):
                        primary = p.with_suffix("")
                        if not primary.exists():
                            self._remove_olean(primary)
                        continue
                    try:
                        st = p.stat()
                        size = st.st_size
                        if d == self.olean_dir and p.name.endswith(".olean"):
                            size += sum(
                                part.stat().st_size
                                for suffix in (".server", ".private", ".split")
                                if (part := Path(str(p) + suffix)).is_file()
                            )
                    except FileNotFoundError:
                        continue
                    leck_rel = f"{leck_sub}/{p.name}" if leck_sub is not None else None
                    entries.append((st.st_mtime_ns, size, p, leck_rel))
                    total += size

            # Determine if eviction is needed (cache cap OR whole-disk free floor)
            disk_deficit = 0
            if self.min_free_bytes > 0:
                try:
                    free_bytes = shutil.disk_usage(self.root).free
                    if free_bytes < self.min_free_bytes:
                        headroom = min(20 * _GIB, max(1 * _GIB, int(self.max_bytes * (1.0 - self.low_watermark_ratio))))
                        disk_deficit = (self.min_free_bytes - free_bytes) + headroom
                except OSError:
                    pass

            over_cap = total > self.max_bytes
            if not over_cap and disk_deficit <= 0:
                return evicted

            # If we hit pressure and skipped the throttled ephemeral sweep, run it now first!
            if not ran_ephemeral:
                evicted += self._prune_ephemeral_locked(now, pinned_olean_names=pinned_olean_names)
                self._touch_ephemeral_stamp()

            target_bytes = int(self.max_bytes * self.low_watermark_ratio) if over_cap else total
            if disk_deficit > 0:
                target_bytes = min(target_bytes, max(0, total - disk_deficit))
            if total <= target_bytes:
                return evicted

            rel_to_markers, broken_removed = self._collect_installed_leck_index()
            evicted += broken_removed

            # Score each candidate: higher score = evict FIRST.
            # - Redundant `.leck.tar.gz` (already unpacked): 100x (evict first).
            # - Truly stale unreferenced Leck blobs (>= unreferenced_leck_grace_s, default 12h): 10x.
            # - Fresh unreferenced Leck blobs (< unreferenced_leck_grace_s): protected from normal LRU
            #   because a multi-hour in-flight `leck match` writes verified dependency modules to
            #   `leck/{records,objects}` long before step 6 writes `leck/installed/*.json`!
            # - Valid installed Leck blobs (`leck/records`, `leck/objects`): 0.25x (4x higher retention
            #   priority than raw `.olean` so previously verified modules keep their Leck replay cache!).
            # - Normal `.olean`: 1.0x (weighted by age_s * size_mib).
            protected_candidates: list[tuple[float, int, Path, str | None]] = []
            protected_inflight_leck: list[tuple[float, int, Path, str | None]] = []
            eligible_candidates: list[tuple[float, int, Path, str | None]] = []
            unreferenced_grace_s = max(self.unreferenced_leck_grace_s, self.protect_age_s * 2.0)

            for mtime_ns, size, p, leck_rel in entries:
                # Never evict artifacts waiting to be confirmed uploaded to OSS or pinned by active jobs!
                if leck_rel is None and p.name in pinned_olean_names:
                    continue
                if leck_rel is not None and leck_rel in pinned_leck_rels:
                    continue
                age_s = max(1.0, now - (mtime_ns / 1e9))
                size_mib = max(1.0, size / _MIB)
                in_flight_unreferenced_leck = (
                    leck_rel is not None and leck_rel not in rel_to_markers and age_s < unreferenced_grace_s
                )
                if p.name.endswith(".leck.tar.gz"):
                    tier_mult = 100.0
                elif leck_rel is not None and leck_rel not in rel_to_markers and age_s >= unreferenced_grace_s:
                    tier_mult = 10.0
                elif leck_rel is not None:
                    # Prefer keeping verified Leck kernel records/objects over raw .olean files
                    tier_mult = 0.25
                else:
                    tier_mult = 1.0
                score = age_s * size_mib * tier_mult
                item = (score, size, p, leck_rel)
                if in_flight_unreferenced_leck:
                    protected_inflight_leck.append(item)
                elif age_s < self.protect_age_s:
                    protected_candidates.append(item)
                else:
                    eligible_candidates.append(item)

            eligible_candidates.sort(key=lambda x: x[0], reverse=True)

            def _evict_from(candidates: list[tuple[float, int, Path, str | None]]) -> None:
                nonlocal total, evicted
                for _, size, p, leck_rel in candidates:
                    if total <= target_bytes:
                        break
                    try:
                        if leck_rel is None and p.name.endswith(".olean"):
                            self._remove_olean(p)
                        else:
                            p.unlink()
                        total -= size
                        evicted += 1
                    except FileNotFoundError:
                        total -= size
                        continue
                    except OSError:
                        continue
                    if leck_rel is not None:
                        for marker in rel_to_markers.pop(leck_rel, ()):
                            try:
                                marker.unlink(missing_ok=True)
                            except OSError:
                                pass
                    elif p.name.endswith(".olean"):
                        ckey = p.name[: -len(".olean")]
                        try:
                            self.olean_hash_path(ckey).unlink(missing_ok=True)
                        except OSError:
                            pass

            _evict_from(eligible_candidates)

            # Emergency pass: touch hot (< protect_age_s) files first, keeping in-flight unreferenced
            # Leck blobs from active `leck match` runs as the absolute last resort.
            if disk_deficit > 0 and total > target_bytes and protected_candidates:
                protected_candidates.sort(key=lambda x: x[0], reverse=True)
                _evict_from(protected_candidates)
            if disk_deficit > 0 and total > target_bytes and protected_inflight_leck:
                protected_inflight_leck.sort(key=lambda x: x[0], reverse=True)
                _evict_from(protected_inflight_leck)

            return evicted

    def get_eviction_cursor(self) -> int:
        """Read the shared cross-worker cache eviction cursor from disk."""
        p = self.root / ".eviction_cursor"
        try:
            raw = p.read_text(encoding="ascii").strip()
            return max(0, int(raw)) if raw else 0
        except (OSError, ValueError):
            return 0

    def set_eviction_cursor(self, cursor: int) -> None:
        """Monotonically persist the shared eviction cursor on disk."""
        cur = max(int(cursor), self.get_eviction_cursor())
        dst = self.root / ".eviction_cursor"
        try:
            fd, tmp_name = tempfile.mkstemp(dir=self.root, prefix=".evict-cur-")
            try:
                with os.fdopen(fd, "w", encoding="ascii") as fh:
                    fh.write(f"{cur}\n")
                if os.name == "posix":
                    os.chmod(tmp_name, 0o644)
                os.replace(tmp_name, dst)
            finally:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
        except OSError:
            pass

    def evict_keys(self, cache_keys: Sequence[str]) -> int:
        """Immediately remove specific revoked cache keys (`.olean`, `.leck.tar.gz`, and unshared Leck files).

        Used when Master marks a submission `conflict` so dead artifacts never linger in local cache.
        Refchecks remaining `leck/installed/*.json` markers before deleting any `leck/objects/*` or
        `leck/records/*` file so shared Leck blobs needed by another valid module are never touched.
        """
        unique_keys = [k.strip() for k in dict.fromkeys(cache_keys) if k and k.strip()]
        if not unique_keys:
            return 0

        with self._prune_lock(blocking=True):
            return self._evict_keys_locked(unique_keys)

    def _evict_keys_locked(self, unique_keys: list[str]) -> int:
        removed = 0
        candidate_leck_rels: set[str] = set()
        for ckey in unique_keys:
            for kind in (ArtifactKind.OLEAN, ArtifactKind.LECK_RECORD):
                self.unpin_pending_upload(ckey, kind)
                p = self.path_for(kind, ckey)
                try:
                    if kind == ArtifactKind.OLEAN:
                        removed += sum(
                            Path(str(p) + suffix).exists() for suffix in ("", ".server", ".private", ".split")
                        )
                        self._remove_olean(p)
                    else:
                        p.unlink()
                        removed += 1
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            try:
                self.olean_hash_path(ckey).unlink(missing_ok=True)
            except OSError:
                pass

            marker = self.leck_installed_marker_path(ckey)
            if marker.is_file() and not marker.is_symlink():
                try:
                    data = json.loads(marker.read_text(encoding="utf-8"))
                    files = data.get("files") if isinstance(data, dict) else None
                    if isinstance(files, list):
                        for rel in files:
                            if isinstance(rel, str) and "/" in rel and ".." not in rel.split("/"):
                                candidate_leck_rels.add(rel)
                except Exception:
                    pass
                try:
                    marker.unlink()
                    removed += 1
                except OSError:
                    pass

        if candidate_leck_rels:
            still_referenced: set[str] = set()
            if self.leck_installed_dir.is_dir():
                for other_marker in self.leck_installed_dir.iterdir():
                    if not other_marker.is_file() or other_marker.name.startswith(".") or not other_marker.name.endswith(".json"):
                        continue
                    try:
                        data = json.loads(other_marker.read_text(encoding="utf-8"))
                        files = data.get("files") if isinstance(data, dict) else None
                        if isinstance(files, list):
                            for rel in files:
                                if isinstance(rel, str):
                                    still_referenced.add(rel)
                    except Exception:
                        continue
            for rel in candidate_leck_rels - still_referenced:
                target = self.leck_dir / rel
                try:
                    target.unlink()
                    removed += 1
                except FileNotFoundError:
                    pass
                except OSError:
                    pass

        return removed
