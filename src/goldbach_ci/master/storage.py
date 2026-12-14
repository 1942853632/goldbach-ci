"""Object storage abstraction: LocalStorage (zero-OSS smoke) and OssStorage (Alibaba Cloud OSS)."""

from __future__ import annotations

import base64
import email.utils
import hashlib
import hmac
import os
import tempfile
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

import httpx2

from ..shared.config import MasterConfig
from ..shared.hashing import sha256_file, sign_local_storage_url, verify_local_storage_sig
from ..shared.protocol import ArtifactKind, PresignedGrant

TransferHook = Callable[[str, str, int], None]


def classify_storage_key(key: str) -> str:
    """Classify a storage object key into a stable telemetry category."""
    low = key.replace("\\", "/").lstrip("/").lower()
    if low.endswith(".leck.tar.gz") or "/leck" in low:
        return "leck_record"
    if low.endswith(".olean") or "/olean" in low:
        return "olean"
    if "bundles/" in low or low.startswith("bundles/") or low.endswith(".bundle.tar.gz"):
        return "bundle"
    if "snapshots/" in low or low.startswith("snapshots/") or "base_snapshot" in low:
        return "snapshot"
    if "artifacts/" in low or low.startswith("artifacts/"):
        return "olean"
    return "other"


class StorageError(RuntimeError):
    pass


class StorageBackend(ABC):
    on_transfer: TransferHook | None = None

    def _emit_transfer(self, op: str, key: str, size_bytes: int = 0) -> None:
        hook = self.on_transfer
        if hook is None:
            return
        try:
            hook(op, classify_storage_key(key), max(0, int(size_bytes)))
        except Exception:
            pass
    @abstractmethod
    async def put_bytes(self, key: str, data: bytes) -> None: ...

    @abstractmethod
    async def get_bytes(self, key: str) -> bytes: ...

    @abstractmethod
    async def head(self, key: str) -> tuple[bool, int]: ...

    @abstractmethod
    async def delete(self, key: str) -> None: ...

    @abstractmethod
    def presign_get(
        self,
        key: str,
        *,
        cache_key: str = "",
        kind: ArtifactKind = ArtifactKind.OLEAN,
        size_bytes: int | None = None,
        sha256: str | None = None,
        compression: str = "",
        ttl_s: int = 300,
    ) -> PresignedGrant: ...

    @abstractmethod
    def presign_put(
        self,
        key: str,
        *,
        cache_key: str,
        kind: ArtifactKind,
        size_bytes: int,
        sha256: str,
        md5_b64: str | None = None,
        compression: str = "",
        ttl_s: int = 300,
    ) -> PresignedGrant: ...

    @abstractmethod
    async def health_check(self) -> tuple[bool, str]: ...


class LocalStorage(StorageBackend):
    """Built-in local disk object store served via HMAC-signed URLs on Master."""

    def __init__(self, root_dir: Path, public_url: str, signing_secret: str) -> None:
        self.root = root_dir.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.public_url = public_url.rstrip("/")
        self.signing_secret = signing_secret

    def resolve_path(self, key: str) -> Path:
        clean = key.replace("\\", "/").lstrip("/")
        if not clean or ".." in clean.split("/") or "\x00" in clean:
            raise StorageError(f"unsafe storage key: {key!r}")
        target = (self.root / clean).resolve()
        if not target.is_relative_to(self.root):
            raise StorageError(f"storage key escapes root: {key!r}")
        return target

    async def put_bytes(self, key: str, data: bytes, *, emit_telemetry: bool = True) -> None:
        target = self.resolve_path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".put-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_name, target)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        if emit_telemetry:
            self._emit_transfer("put", key, len(data))

    async def get_bytes(self, key: str, *, emit_telemetry: bool = True) -> bytes:
        target = self.resolve_path(key)
        if not target.is_file():
            raise FileNotFoundError(key)
        raw = target.read_bytes()
        if emit_telemetry:
            self._emit_transfer("get", key, len(raw))
        return raw

    async def head(self, key: str) -> tuple[bool, int]:
        target = self.resolve_path(key)
        self._emit_transfer("head", key, 0)
        if not target.is_file():
            return False, 0
        return True, target.stat().st_size

    async def delete(self, key: str) -> None:
        target = self.resolve_path(key)
        target.unlink(missing_ok=True)
        self._emit_transfer("delete", key, 0)

    def presign_get(
        self,
        key: str,
        *,
        cache_key: str = "",
        kind: ArtifactKind = ArtifactKind.OLEAN,
        size_bytes: int | None = None,
        sha256: str | None = None,
        compression: str = "",
        ttl_s: int = 300,
    ) -> PresignedGrant:
        exp = int(time.time()) + ttl_s
        url = sign_local_storage_url(
            self.public_url,
            self.signing_secret,
            method="GET",
            storage_key=key,
            expires_at_ts=exp,
        )
        return PresignedGrant(
            cache_key=cache_key or key,
            kind=kind,
            method="GET",
            url=url,
            size_bytes=size_bytes,
            sha256=sha256,
            compression=compression,
            expires_at=datetime.fromtimestamp(exp, tz=UTC),
        )

    def presign_put(
        self,
        key: str,
        *,
        cache_key: str,
        kind: ArtifactKind,
        size_bytes: int,
        sha256: str,
        md5_b64: str | None = None,
        compression: str = "",
        ttl_s: int = 300,
    ) -> PresignedGrant:
        exp = int(time.time()) + ttl_s
        url = sign_local_storage_url(
            self.public_url,
            self.signing_secret,
            method="PUT",
            storage_key=key,
            expires_at_ts=exp,
            size_bytes=size_bytes,
        )
        return PresignedGrant(
            cache_key=cache_key,
            kind=kind,
            method="PUT",
            url=url,
            size_bytes=size_bytes,
            sha256=sha256,
            compression=compression,
            expires_at=datetime.fromtimestamp(exp, tz=UTC),
        )

    def verify_request(self, method: str, key: str, exp: int, sig: str, size: int | None = None) -> bool:
        return verify_local_storage_sig(
            self.signing_secret,
            method=method,
            storage_key=key,
            exp=exp,
            sig=sig,
            size_bytes=size,
        )

    def verify_stored_sha256(self, key: str, expected_sha256: str) -> bool:
        target = self.resolve_path(key)
        return target.is_file() and sha256_file(target) == expected_sha256

    async def health_check(self) -> tuple[bool, str]:
        try:
            probe = self.root / ".health-probe"
            probe.write_bytes(b"ok")
            probe.unlink(missing_ok=True)
            return True, f"local storage writable ({self.root})"
        except OSError as exc:
            return False, f"local storage error: {exc}"


class OssStorage(StorageBackend):
    """Lightweight stdlib+httpx2 Alibaba Cloud OSS client (supports both public & internal endpoints)."""

    def __init__(
        self,
        *,
        bucket: str,
        endpoint: str,
        prefix: str,
        access_key_id: str,
        access_key_secret: str,
    ) -> None:
        self.bucket = bucket.strip()
        self.endpoint = endpoint.strip().rstrip("/")
        parsed = urlsplit(self.endpoint)
        self.scheme = parsed.scheme or "https"
        self.host = f"{self.bucket}.{parsed.netloc or parsed.path}"
        self.prefix = prefix.strip("/")
        self.ak = access_key_id.strip()
        self.sk = access_key_secret.strip()

    def _full_key(self, key: str) -> str:
        clean = key.lstrip("/")
        if self.prefix and not clean.startswith(self.prefix + "/"):
            return f"{self.prefix}/{clean}"
        return clean

    def _sign_header(
        self, method: str, full_key: str, *, content_md5: str = "", content_type: str = ""
    ) -> dict[str, str]:
        date = email.utils.formatdate(usegmt=True)
        canonical_resource = f"/{self.bucket}/{full_key}"
        sts = f"{method}\n{content_md5}\n{content_type}\n{date}\n{canonical_resource}"
        sig = base64.b64encode(hmac.new(self.sk.encode("utf-8"), sts.encode("utf-8"), hashlib.sha1).digest()).decode(
            "ascii"
        )
        headers = {"Date": date, "Authorization": f"OSS {self.ak}:{sig}"}
        if content_md5:
            headers["Content-MD5"] = content_md5
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def _presign_url(
        self, method: str, full_key: str, exp: int, *, content_md5: str = "", content_type: str = ""
    ) -> str:
        canonical_resource = f"/{self.bucket}/{full_key}"
        sts = f"{method}\n{content_md5}\n{content_type}\n{exp}\n{canonical_resource}"
        sig = base64.b64encode(hmac.new(self.sk.encode("utf-8"), sts.encode("utf-8"), hashlib.sha1).digest()).decode(
            "ascii"
        )
        qs = urlencode({"OSSAccessKeyId": self.ak, "Expires": str(exp), "Signature": sig})
        quoted = quote(full_key, safe="/")
        return f"{self.scheme}://{self.host}/{quoted}?{qs}"

    async def put_bytes(self, key: str, data: bytes) -> None:
        fk = self._full_key(key)
        md5_b64 = base64.b64encode(hashlib.md5(data).digest()).decode("ascii")
        headers = self._sign_header("PUT", fk, content_md5=md5_b64, content_type="application/octet-stream")
        url = f"{self.scheme}://{self.host}/{quote(fk, safe='/')}"
        async with httpx2.AsyncClient(timeout=30.0) as client:
            resp = await client.put(url, content=data, headers=headers)
            if resp.status_code not in (200, 201):
                raise StorageError(f"OSS PUT {fk} failed: {resp.status_code} {resp.text[:200]}")
        self._emit_transfer("put", key, len(data))

    async def get_bytes(self, key: str) -> bytes:
        fk = self._full_key(key)
        headers = self._sign_header("GET", fk)
        url = f"{self.scheme}://{self.host}/{quote(fk, safe='/')}"
        async with httpx2.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=headers)
            if resp.status_code == 404:
                raise FileNotFoundError(key)
            if resp.status_code != 200:
                raise StorageError(f"OSS GET {fk} failed: {resp.status_code}")
            self._emit_transfer("get", key, len(resp.content))
            return resp.content

    async def head(self, key: str) -> tuple[bool, int]:
        fk = self._full_key(key)
        headers = self._sign_header("HEAD", fk)
        url = f"{self.scheme}://{self.host}/{quote(fk, safe='/')}"
        async with httpx2.AsyncClient(timeout=10.0) as client:
            resp = await client.head(url, headers=headers)
            if resp.status_code == 404:
                self._emit_transfer("head", key, 0)
                return False, 0
            if resp.status_code != 200:
                raise StorageError(f"OSS HEAD {fk} failed: {resp.status_code}")
            self._emit_transfer("head", key, 0)
            return True, int(resp.headers.get("Content-Length", "0"))

    async def delete(self, key: str) -> None:
        fk = self._full_key(key)
        headers = self._sign_header("DELETE", fk)
        url = f"{self.scheme}://{self.host}/{quote(fk, safe='/')}"
        async with httpx2.AsyncClient(timeout=15.0) as client:
            await client.delete(url, headers=headers)
        self._emit_transfer("delete", key, 0)

    def presign_get(
        self,
        key: str,
        *,
        cache_key: str = "",
        kind: ArtifactKind = ArtifactKind.OLEAN,
        size_bytes: int | None = None,
        sha256: str | None = None,
        compression: str = "",
        ttl_s: int = 300,
    ) -> PresignedGrant:
        fk = self._full_key(key)
        exp = int(time.time()) + ttl_s
        url = self._presign_url("GET", fk, exp)
        return PresignedGrant(
            cache_key=cache_key or key,
            kind=kind,
            method="GET",
            url=url,
            size_bytes=size_bytes,
            sha256=sha256,
            compression=compression,
            expires_at=datetime.fromtimestamp(exp, tz=UTC),
        )

    def presign_put(
        self,
        key: str,
        *,
        cache_key: str,
        kind: ArtifactKind,
        size_bytes: int,
        sha256: str,
        md5_b64: str | None = None,
        compression: str = "",
        ttl_s: int = 300,
    ) -> PresignedGrant:
        fk = self._full_key(key)
        exp = int(time.time()) + ttl_s
        headers: dict[str, str] = {"Content-Type": "application/octet-stream"}
        if md5_b64:
            headers["Content-MD5"] = md5_b64
        url = self._presign_url(
            "PUT",
            fk,
            exp,
            content_md5=md5_b64 or "",
            content_type="application/octet-stream",
        )
        return PresignedGrant(
            cache_key=cache_key,
            kind=kind,
            method="PUT",
            url=url,
            headers=headers,
            size_bytes=size_bytes,
            sha256=sha256,
            compression=compression,
            expires_at=datetime.fromtimestamp(exp, tz=UTC),
        )

    async def health_check(self) -> tuple[bool, str]:
        headers = self._sign_header("HEAD", "")
        url = f"{self.scheme}://{self.host}/"
        try:
            async with httpx2.AsyncClient(timeout=8.0) as client:
                resp = await client.head(url, headers=headers)
            if resp.status_code == 200:
                return True, f"OSS bucket reachable ({self.host})"
            return False, f"OSS HeadBucket returned HTTP {resp.status_code} ({self.host})"
        except Exception as exc:
            return False, f"OSS connectivity error ({self.host}): {exc}"


def build_storage(cfg: MasterConfig) -> StorageBackend:
    if cfg.storage.backend == "oss":
        return OssStorage(
            bucket=cfg.storage.oss_bucket,
            endpoint=cfg.storage.oss_endpoint,
            prefix=cfg.storage.oss_prefix,
            access_key_id=cfg.storage.oss_access_key_id,
            access_key_secret=cfg.storage.oss_access_key_secret,
        )
    return LocalStorage(
        root_dir=Path(cfg.storage.local_dir),
        public_url=cfg.public_url,
        signing_secret=cfg.jwt_secret or "dev-local-storage-secret",
    )
