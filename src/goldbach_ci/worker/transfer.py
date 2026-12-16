"""Worker HTTP / OSS artifact transfer helpers (streaming GET/PUT, internal endpoint rewrite, upload batching)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import logging
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx2

from ..shared.hashing import (
    OLEAN_SPLIT_MAX_WIRE_BYTES,
    decode_olean_file,
    sha256_bytes,
    sha256_file,
)
from ..shared.protocol import ArtifactKind, CacheUploadedRequest, UploadedItem

LOG = logging.getLogger("goldbach_ci.worker")
_HTTP2_AVAILABLE = importlib.util.find_spec("h2") is not None


class WorkerTransferMixin:
    """Mixin supplying OSS/Master streaming transfer and cache-grant upload methods for `WorkerAgent`."""

    cfg: Any
    master_url: str
    cache: Any
    _client: httpx2.AsyncClient
    _oss_traffic: Any

    def _auth_headers(self) -> dict[str, str]: ...

    def _olean_split_max_wire_bytes(self) -> int:
        return OLEAN_SPLIT_MAX_WIRE_BYTES

    def _sha256_file_fn(self) -> Callable[[Path], str]:
        return sha256_file

    def _master_relative_storage_path(self, url: str) -> str | None:
        if url.startswith(self.master_url):
            return url[len(self.master_url) :]
        parsed = urlsplit(url)
        if parsed.path.startswith("/api/storage/v1/obj/"):
            return f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
        return None

    def _make_external_http_client(self, *, timeout_s: float = 300.0) -> httpx2.AsyncClient:
        conc = max(1, int(self.cfg.cache_fetch_concurrency))
        limits = httpx2.Limits(max_connections=max(12, conc * 2), max_keepalive_connections=max(8, conc))
        return httpx2.AsyncClient(
            timeout=httpx2.Timeout(timeout_s, connect=30.0),
            limits=limits,
            http2=_HTTP2_AVAILABLE,
        )

    def _rewrite_oss_url(self, url: str) -> str:
        """Rewrite public Alibaba Cloud OSS URLs to their free same-region `-internal` endpoint when configured."""
        if not self.cfg.oss_use_internal or not url:
            return url
        parts = urlsplit(url)
        host = parts.hostname or ""
        if host.endswith(".aliyuncs.com") and ".oss-" in host and not host.endswith("-internal.aliyuncs.com"):
            new_host = host[: -len(".aliyuncs.com")] + "-internal.aliyuncs.com"
            netloc = f"{new_host}:{parts.port}" if parts.port else new_host
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
        return url

    async def _download_bytes(
        self, url: str, *, client: httpx2.AsyncClient | None = None, category: str | None = None
    ) -> bytes:
        rel = self._master_relative_storage_path(url)
        if rel is not None:
            resp = await self._client.get(rel)
        else:
            target_url = self._rewrite_oss_url(url)
            if client is not None:
                resp = await client.get(target_url)
            else:
                async with self._make_external_http_client(timeout_s=120.0) as ext:
                    resp = await ext.get(target_url)
        resp.raise_for_status()
        if category and not (rel is not None and "__repo_source__" in rel):
            self._oss_traffic.record_get(category, len(resp.content))
        return resp.content

    async def _download_to_file(
        self,
        url: str,
        dst_path: Path,
        *,
        client: httpx2.AsyncClient | None = None,
        category: str | None = None,
        max_bytes: int | None = None,
    ) -> tuple[int, str]:
        """Stream an HTTP GET directly to `dst_path` with on-the-fly SHA-256 (O(1) RAM)."""
        # Preserve compatibility with tests that monkeypatch `_download_bytes` directly
        if getattr(self._download_bytes, "__func__", None) is not WorkerTransferMixin._download_bytes:
            raw = await self._download_bytes(url, client=client, category=category)
            if max_bytes is not None and len(raw) > max_bytes:
                raise ValueError("cache wire size limit exceeded")
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            await asyncio.to_thread(dst_path.write_bytes, raw)
            return len(raw), await asyncio.to_thread(sha256_bytes, raw)

        rel = self._master_relative_storage_path(url)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        total_bytes = 0

        async def _stream_with(http_client: httpx2.AsyncClient, target: str) -> None:
            nonlocal total_bytes
            with dst_path.open("wb") as fh:
                async with http_client.stream("GET", target) as resp:
                    resp.raise_for_status()
                    async for chunk in resp.aiter_bytes(chunk_size=1024 * 1024):
                        if not chunk:
                            continue
                        total_bytes += len(chunk)
                        if max_bytes is not None and total_bytes > max_bytes:
                            raise ValueError("cache wire size limit exceeded")
                        h.update(chunk)
                        await asyncio.to_thread(fh.write, chunk)

        if rel is not None:
            await _stream_with(self._client, rel)
        else:
            target_url = self._rewrite_oss_url(url)
            if client is not None:
                await _stream_with(client, target_url)
            else:
                async with self._make_external_http_client(timeout_s=300.0) as ext:
                    await _stream_with(ext, target_url)

        if category and not (rel is not None and "__repo_source__" in rel):
            self._oss_traffic.record_get(category, total_bytes)
        return total_bytes, h.hexdigest()

    def _stage_olean_for_upload(
        self,
        cached_path: Path,
        cache_key: str,
        raw_size: int,
        raw_sha: str,
        raw_md5_b64: str | None,
        upload_dir: Path,
    ) -> tuple[Path, int, str, str | None, str]:
        """Stage a complete immutable cache entry and describe its wire representation."""
        return self.cache.stage_olean_for_upload(
            cached_path, cache_key, upload_dir, level=self.cfg.olean_zstd_level
        )

    async def _download_olean_to_file(
        self,
        url: str,
        dst_path: Path,
        *,
        expect_zstd: bool = False,
        compression: str = "",
        client: httpx2.AsyncClient | None = None,
        category: str | None = None,
    ) -> tuple[int, str, int, str]:
        """Stream and decode a bounded wire object, returning wire and primary-only digests."""
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dst_path.parent, prefix=".olean-wire-") as temp:
            wire_path = Path(temp) / "payload"
            wire_size, wire_sha = await self._download_to_file(
                url,
                wire_path,
                client=client,
                category=category,
                max_bytes=self._olean_split_max_wire_bytes(),
            )
            raw_size, raw_sha = await asyncio.to_thread(
                decode_olean_file,
                wire_path,
                dst_path,
                compression=compression,
                expect_zstd=expect_zstd or urlsplit(url).path.endswith(".zst"),
            )
        return wire_size, wire_sha, raw_size, raw_sha

    async def _upload_cache_grants(
        self,
        job_id: str,
        lease_token: str,
        grants: list[Any],
        artifact_paths: dict[tuple[str, ArtifactKind], Path],
        artifact_modules: dict[tuple[str, ArtifactKind], str] | None = None,
        artifact_digests: dict[tuple[str, ArtifactKind], tuple[str, int]] | None = None,
        artifact_compressions: dict[tuple[str, ArtifactKind], str] | None = None,
    ) -> None:
        uploaded: list[UploadedItem] = []
        mod_map = artifact_modules or {}
        digest_map = artifact_digests or {}
        comp_map = artifact_compressions or {}

        async def _stream_file(p: Path):
            def _read_next(fh: Any) -> bytes:
                return fh.read(1024 * 1024)

            with p.open("rb") as fh:
                while True:
                    chunk = await asyncio.to_thread(_read_next, fh)
                    if not chunk:
                        break
                    yield chunk

        upload_conc = min(4, max(1, int(self.cfg.cache_fetch_concurrency)))
        sem = asyncio.Semaphore(upload_conc)

        async def _upload_one(ext: httpx2.AsyncClient, g: Any) -> UploadedItem | None:
            path = artifact_paths.get((g.cache_key, g.kind))
            if path is None or not path.is_file():
                LOG.warning(
                    "Local artifact missing before OSS PUT for %s (%s) on job %s",
                    g.cache_key,
                    g.kind,
                    job_id,
                )
                return None
            async with sem:
                size_bytes = path.stat().st_size
                known = digest_map.get((g.cache_key, g.kind))
                if known is not None and known[0] and known[1] == size_bytes:
                    sha_hex = known[0]
                else:
                    sha_hex = await asyncio.to_thread(self._sha256_file_fn(), path)
                headers = {**g.headers, "Content-Length": str(size_bytes)}
                rel = self._master_relative_storage_path(g.url)
                last_err: str = ""
                for attempt, delay_s in enumerate((0.0, 1.0, 3.0), start=1):
                    if delay_s > 0:
                        await asyncio.sleep(delay_s)
                    try:
                        if rel is not None:
                            resp = await self._client.put(rel, content=_stream_file(path), headers=headers)
                        else:
                            put_url = self._rewrite_oss_url(g.url)
                            resp = await ext.put(put_url, content=_stream_file(path), headers=headers)
                        if resp.status_code in (200, 201):
                            self._oss_traffic.record_put(g.kind.value, size_bytes)
                            return UploadedItem(
                                cache_key=g.cache_key,
                                kind=g.kind,
                                module=mod_map.get((g.cache_key, g.kind), ""),
                                size_bytes=size_bytes,
                                sha256=sha_hex,
                                compression=comp_map.get(
                                    (g.cache_key, g.kind),
                                    str(getattr(g, "compression", "") or ""),
                                ),
                            )
                        last_err = f"HTTP {resp.status_code}"
                        if resp.status_code < 500 and resp.status_code != 429:
                            break
                    except Exception as exc:
                        last_err = str(exc)
                LOG.warning(
                    "Cache PUT failed after %d attempts for %s (%s) on job %s (%s); keeping local upload pin",
                    attempt,
                    g.cache_key,
                    g.kind,
                    job_id,
                    last_err,
                )
                return None

        async with self._make_external_http_client(timeout_s=600.0) as ext:
            results = await asyncio.gather(*(_upload_one(ext, g) for g in grants))
            for item in results:
                if item is not None:
                    uploaded.append(item)

        if uploaded:
            chunk_size = 64
            for i in range(0, len(uploaded), chunk_size):
                batch = uploaded[i : i + chunk_size]
                try:
                    resp = await self._client.post(
                        f"/api/worker/v1/jobs/{job_id}/cache-uploaded",
                        json=CacheUploadedRequest(lease_token=lease_token, uploaded=batch).model_dump(mode="json"),
                        headers=self._auth_headers(),
                        timeout=180.0,
                    )
                    resp.raise_for_status()
                    failed_keys = set(resp.json().get("failed", []))
                    for item in batch:
                        if item.cache_key not in failed_keys:
                            self.cache.unpin_pending_upload(item.cache_key, item.kind)
                except Exception as exc:
                    LOG.warning(
                        "cache-uploaded batch %d..%d failed for job %s (%s); keeping local upload pins",
                        i,
                        i + len(batch),
                        job_id,
                        exc,
                    )
