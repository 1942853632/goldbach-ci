"""Cryptographic digests, cache keys, HMAC callbacks, and signed local URLs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import tempfile
import time
from compression import zstd as _zstd
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlencode

CACHE_KEY_VERSION = "goldbach-ci-v2-cache-v1"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
OLEAN_SPLIT_COMPRESSION = "olean-split-v1"
OLEAN_SPLIT_MAGIC = b"GBCI-OLEAN-SPLIT\x00\x01"
OLEAN_SPLIT_NAMES = (b"module.olean", b"module.olean.server", b"module.olean.private")
OLEAN_MAX_BYTES = 16 * 1024**3
OLEAN_SPLIT_MAX_WIRE_BYTES = OLEAN_MAX_BYTES + len(OLEAN_SPLIT_MAGIC) + sum(
    len(name) + 1 + 8 for name in OLEAN_SPLIT_NAMES
)


@dataclass(frozen=True)
class OleanPartDigest:
    """Stat-bound cryptographic digest of an `.olean` (or `.server`/`.private`) file.

    Reused across compile -> `leck match` prepared.json -> OSS upload only when the target
    path still has the exact same `(st_dev, st_ino, st_size, st_mtime_ns)` tuple, avoiding
    redundant multi-GiB cold disk reads while remaining tamper- and mutation-safe.
    """

    dev: int
    ino: int
    size: int
    mtime_ns: int
    sha256: str
    md5_b64: str | None = None

    @classmethod
    def from_path(
        cls,
        path: Path,
        sha256: str,
        *,
        md5_b64: str | None = None,
    ) -> OleanPartDigest | None:
        try:
            st = path.stat()
        except OSError:
            return None
        return cls(
            dev=st.st_dev,
            ino=st.st_ino,
            size=st.st_size,
            mtime_ns=st.st_mtime_ns,
            sha256=sha256,
            md5_b64=md5_b64,
        )

    def matches_path(self, path: Path) -> bool:
        try:
            st = path.stat()
        except OSError:
            return False
        return (
            st.st_dev == self.dev
            and st.st_ino == self.ino
            and st.st_size == self.size
            and st.st_mtime_ns == self.mtime_ns
        )


def olean_part_paths(olean_path: Path) -> list[Path]:
    """Return `[olean]` plus `[server, private]` when Lean emitted split `.olean` parts."""
    parts = [olean_path]
    priv = Path(str(olean_path) + ".private")
    srv = Path(str(olean_path) + ".server")
    present = [p.exists() or p.is_symlink() for p in (srv, priv)]
    if any(present) and not all(present):
        raise OSError(f"incomplete split olean: {olean_path}")
    if all(present):
        parts.extend([srv, priv])
    if any(p.is_symlink() or not p.is_file() for p in parts):
        raise OSError(f"olean parts must be regular files: {olean_path}")
    if Path(str(olean_path) + ".split").exists() and len(parts) != 3:
        raise OSError(f"split olean companions missing: {olean_path}")
    return parts


def pack_olean_bundle(olean_path: Path, dst: Path) -> tuple[int, str, str]:
    """Write a bounded v1 bundle with three literal names and big-endian uint64 lengths."""
    parts = olean_part_paths(olean_path)
    if len(parts) != 3:
        raise ValueError("split olean bundle requires all three parts")
    sizes = [p.stat().st_size for p in parts]
    if sum(sizes) > OLEAN_MAX_BYTES:
        raise ValueError("split olean exceeds expanded size limit")
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=".olean-bundle-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(OLEAN_SPLIT_MAGIC)
            for name, part, size in zip(OLEAN_SPLIT_NAMES, parts, sizes, strict=True):
                out.write(name + b"\x00" + struct.pack(">Q", size))
                with part.open("rb") as src:
                    remaining = size
                    while remaining:
                        chunk = src.read(min(remaining, 1024 * 1024))
                        if not chunk:
                            raise OSError("olean part truncated during packaging")
                        out.write(chunk)
                        remaining -= len(chunk)
                    if src.read(1):
                        raise OSError("olean part grew during packaging")
        sha, md5 = sha256_and_md5_b64_file(Path(tmp_name))
        size = Path(tmp_name).stat().st_size
        os.replace(tmp_name, dst)
        return size, sha, md5
    finally:
        Path(tmp_name).unlink(missing_ok=True)


def unpack_olean_bundle(src: Path, dst: Path) -> tuple[int, str]:
    """Validate the entire fixed-name bundle before publishing companions and then the primary.

    Callers use a private staging destination. No archive-supplied path is opened.
    """
    if src.stat().st_size > OLEAN_SPLIT_MAX_WIRE_BYTES:
        raise ValueError("split olean wire size limit exceeded")
    dst.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".olean-unpack-") as temp:
        staged = Path(temp) / "module.olean"
        paths = [staged, Path(str(staged) + ".server"), Path(str(staged) + ".private")]
        total = 0
        with src.open("rb") as wire:
            if wire.read(len(OLEAN_SPLIT_MAGIC)) != OLEAN_SPLIT_MAGIC:
                raise ValueError("invalid split olean magic")
            for name, path in zip(OLEAN_SPLIT_NAMES, paths, strict=True):
                if wire.read(len(name) + 1) != name + b"\x00":
                    raise ValueError("invalid split olean member name or order")
                size_bytes = wire.read(8)
                if len(size_bytes) != 8:
                    raise ValueError("truncated split olean member length")
                size = struct.unpack(">Q", size_bytes)[0]
                total += size
                if total > OLEAN_MAX_BYTES:
                    raise ValueError("split olean expanded size limit exceeded")
                with path.open("wb") as out:
                    remaining = size
                    while remaining:
                        data = wire.read(min(remaining, 1024 * 1024))
                        if not data:
                            raise ValueError("truncated split olean member")
                        out.write(data)
                        remaining -= len(data)
            if wire.read(1):
                raise ValueError("trailing split olean data")
        primary_size = staged.stat().st_size
        primary_sha = sha256_file(staged)
        dst.unlink(missing_ok=True)
        try:
            Path(str(dst) + ".split").write_bytes(b"1\n")
            for part, suffix in zip(paths[1:], (".server", ".private"), strict=True):
                os.replace(part, Path(str(dst) + suffix))
            os.replace(staged, dst)
        except BaseException:
            for suffix in ("", ".server", ".private", ".split"):
                Path(str(dst) + suffix).unlink(missing_ok=True)
            raise
        return primary_size, primary_sha


def decode_olean_file(src: Path, dst: Path, *, compression: str = "", expect_zstd: bool = False) -> tuple[int, str]:
    """Decode a wire object into a private staging path, bounded to 16 GiB of raw data."""
    if compression == OLEAN_SPLIT_COMPRESSION:
        return unpack_olean_bundle(src, dst)
    if compression and not compression.startswith("zstd"):
        raise ValueError(f"unsupported olean compression: {compression}")
    with src.open("rb") as wire:
        prefix = wire.read(len(OLEAN_SPLIT_MAGIC))
    if prefix == OLEAN_SPLIT_MAGIC:
        raise ValueError("split olean container requires matching compression metadata")
    is_zstd = expect_zstd or compression.startswith("zstd") or prefix.startswith(ZSTD_MAGIC)
    dst.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".olean-decode-") as temp:
        staged = Path(temp) / "module.olean"
        reader = _zstd.open(src, "rb") if is_zstd else src.open("rb")
        with reader as inp, staged.open("wb") as out:
            for chunk in iter(lambda: inp.read(1024 * 1024), b""):
                total += len(chunk)
                if total > OLEAN_MAX_BYTES:
                    raise ValueError("olean expanded size limit exceeded")
                out.write(chunk)
                digest.update(chunk)
        dst.unlink(missing_ok=True)
        for suffix in (".server", ".private", ".split"):
            Path(str(dst) + suffix).unlink(missing_ok=True)
        os.replace(staged, dst)
    return total, digest.hexdigest()


def hash_olean_parts(
    olean_path: Path,
    *,
    lock_readonly_posix: bool = False,
    include_md5: bool = True,
) -> dict[str, OleanPartDigest]:
    """Hash `.olean` (plus optional `.server`/`.private`) while hot in OS page cache.

    When `lock_readonly_posix=True`, sets `0o444` on POSIX before statting so later
    sandboxed `lean` processes cannot mutate already-compiled outputs in place.
    """
    digests: dict[str, OleanPartDigest] = {}
    parts = olean_part_paths(olean_path)
    for idx, part in enumerate(parts):
        if lock_readonly_posix and os.name == "posix":
            try:
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    os.chown(part, 0, 0)
            except OSError:
                pass
            try:
                os.chmod(part, 0o444)
            except OSError:
                pass
        if idx == 0 and include_md5:
            sha_hex, md5_b64 = sha256_and_md5_b64_file(part)
        else:
            sha_hex, md5_b64 = sha256_file(part), None
        d = OleanPartDigest.from_path(part, sha_hex, md5_b64=md5_b64)
        if d is not None:
            digests[str(part)] = d
    return digests


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def md5_b64_file(path: Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return base64.b64encode(h.digest()).decode("ascii")


def sha256_and_md5_b64_file(path: Path) -> tuple[str, str]:
    """Compute SHA-256 hex and base64 MD5 in a single 1 MiB streaming pass."""
    h_sha = hashlib.sha256()
    h_md5 = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h_sha.update(chunk)
            h_md5.update(chunk)
    return h_sha.hexdigest(), base64.b64encode(h_md5.digest()).decode("ascii")


def compress_file_zstd(src_path: Path, dst_path: Path, *, level: int = 4) -> tuple[int, str, str]:
    """Stream-compress `src_path` to `dst_path` with Zstd in O(1) RAM.

    Returns `(compressed_size_bytes, compressed_sha256_hex, compressed_md5_b64)` computed
    in the same pass so no second disk read is needed before OSS PUT.
    """
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    comp = _zstd.ZstdCompressor(level=level)
    h_sha = hashlib.sha256()
    h_md5 = hashlib.md5()
    total_out = 0
    with src_path.open("rb") as fin, dst_path.open("wb") as fout:
        for chunk in iter(lambda: fin.read(1024 * 1024), b""):
            out = comp.compress(chunk)
            if out:
                fout.write(out)
                h_sha.update(out)
                h_md5.update(out)
                total_out += len(out)
        tail = comp.flush()
        if tail:
            fout.write(tail)
            h_sha.update(tail)
            h_md5.update(tail)
            total_out += len(tail)
    return total_out, h_sha.hexdigest(), base64.b64encode(h_md5.digest()).decode("ascii")


def decompress_zstd_bytes_if_needed(data: bytes, *, expect_zstd: bool = False) -> bytes:
    """Decompress `data` when `expect_zstd` is set or it starts with the 4-byte Zstd magic."""
    if expect_zstd or data.startswith(ZSTD_MAGIC):
        return _zstd.decompress(data)
    return data


def compute_cache_key(
    *,
    base_snapshot_id: str,
    lean_version_id: str,
    module: str,
    source_sha256: str,
    direct_import_keys: list[str],
) -> str:
    """Content-addressed cache key for an accepted .olean / .leck artifact."""
    h = hashlib.sha256()
    h.update(CACHE_KEY_VERSION.encode("ascii") + b"\0")
    h.update(base_snapshot_id.encode("ascii") + b"\0")
    h.update(lean_version_id.encode("ascii") + b"\0")
    h.update(module.encode("ascii") + b"\0")
    h.update(source_sha256.encode("ascii") + b"\0")
    for dep_key in sorted(direct_import_keys):
        h.update(dep_key.encode("ascii") + b"\0")
    return h.hexdigest()


def sign_webhook_body(secret: str, timestamp: int, raw_body: bytes) -> str:
    msg = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_body(
    secret: str,
    timestamp_header: str,
    signature_header: str,
    raw_body: bytes,
    *,
    max_skew_seconds: int = 300,
) -> bool:
    try:
        ts = int(timestamp_header)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - ts) > max_skew_seconds:
        return False
    expected = sign_webhook_body(secret, ts, raw_body)
    return hmac.compare_digest(expected, signature_header or "")


def sign_local_storage_url(
    base_url: str,
    secret: str,
    *,
    method: str,
    storage_key: str,
    expires_at_ts: int,
    size_bytes: int | None = None,
) -> str:
    clean_key = storage_key.lstrip("/")
    canonical = f"{method.upper()}\n{clean_key}\n{expires_at_ts}\n{size_bytes if size_bytes is not None else ''}"
    sig = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    params: dict[str, str | int] = {"exp": expires_at_ts, "sig": sig}
    if size_bytes is not None:
        params["size"] = size_bytes
    quoted = quote(clean_key, safe="/")
    return f"{base_url.rstrip('/')}/api/storage/v1/obj/{quoted}?{urlencode(params)}"


def verify_local_storage_sig(
    secret: str,
    *,
    method: str,
    storage_key: str,
    exp: int,
    sig: str,
    size_bytes: int | None = None,
) -> bool:
    if exp < int(time.time()):
        return False
    clean_key = storage_key.lstrip("/")
    canonical = f"{method.upper()}\n{clean_key}\n{exp}\n{size_bytes if size_bytes is not None else ''}"
    expected = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig or "")
