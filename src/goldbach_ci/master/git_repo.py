"""Bare Git proof repository manager: community import graph, on-demand source serving, and Merge Train."""

from __future__ import annotations

import asyncio
import base64
import filecmp
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx2

from ..shared.config import GitHubSyncConfig
from ..shared.hashing import sha256_bytes, sha256_file
from ..shared.policy import extract_and_validate_tar_gz, module_from_relpath, parse_imports_fast, relpath_from_module
from ..shared.protocol import BundleProfile

LOG = logging.getLogger("goldbach_ci.git_repo")
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")
PIN_REF_PREFIX = "refs/goldbach-ci/pins/"
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_PR_MERGE_RETRYABLE_STATUSES = frozenset({405, 429, 500, 502, 503, 504})
_PR_MERGE_RETRY_DELAYS_S: tuple[float, ...] = (1.0, 2.0, 4.0)


def _b64url(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


class GitHubAppAuth:
    """Repository-scoped GitHub App RS256 JWT -> short-lived installation token authenticator."""

    def __init__(self, *, app_id: int, installation_id: int, private_key_path: Path, repo: str) -> None:
        self.app_id = app_id
        self.installation_id = installation_id
        self.private_key_path = private_key_path
        self.repo = repo
        self._lock = threading.RLock()
        self._token: str | None = None
        self._expires_at: float = 0.0

    def make_app_jwt(self) -> str:
        now = int(time.time())
        header = _b64url(b'{"alg":"RS256","typ":"JWT"}')
        claims = _b64url(json.dumps({"iat": now - 60, "exp": now + 480, "iss": str(self.app_id)}).encode("ascii"))
        signing_input = header + b"." + claims
        signature = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", str(self.private_key_path)],
            input=signing_input,
            timeout=10,
        )
        return (signing_input + b"." + _b64url(signature)).decode("ascii")

    def _repo_short_name(self) -> str:
        return self.repo.split("/", 1)[-1]

    def get_installation_token(self) -> str:
        with self._lock:
            if self._token and time.time() + 60 < self._expires_at:
                return self._token
            app_jwt = self.make_app_jwt()
            headers = {
                "Authorization": f"Bearer {app_jwt}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "goldbach-ci-v4",
            }
            url = f"https://api.github.com/app/installations/{self.installation_id}/access_tokens"
            payload_full = {
                "repositories": [self._repo_short_name()],
                "permissions": {"contents": "write", "pull_requests": "write"},
            }
            with httpx2.Client(timeout=15.0) as client:
                resp = client.post(url, headers=headers, json=payload_full)
                if resp.status_code == 422:
                    payload_min = {
                        "repositories": [self._repo_short_name()],
                        "permissions": {"contents": "write", "pull_requests": "read"},
                    }
                    resp = client.post(url, headers=headers, json=payload_min)
                resp.raise_for_status()
                data = resp.json()
            self._token = str(data["token"])
            self._expires_at = datetime.fromisoformat(str(data["expires_at"]).replace("Z", "+00:00")).timestamp()
            return self._token

    def invalidate(self) -> None:
        with self._lock:
            self._token = None
            self._expires_at = 0.0

    async def probe_write_access(self, branch: str) -> tuple[bool, str]:
        try:
            app_jwt = await asyncio.to_thread(self.make_app_jwt)
            headers = {
                "Authorization": f"Bearer {app_jwt}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "goldbach-ci-v4",
            }
            async with httpx2.AsyncClient(timeout=15.0) as client:
                inst_resp = await client.get(
                    f"https://api.github.com/app/installations/{self.installation_id}",
                    headers=headers,
                )
            if inst_resp.status_code != 200:
                return False, f"GitHub App installation {self.installation_id} returned HTTP {inst_resp.status_code}"
            perms = inst_resp.json().get("permissions") or {}
            if perms.get("contents") != "write":
                return False, f"GitHub App lacks contents:write on {self.repo} (got {perms})"
            await asyncio.to_thread(self.get_installation_token)
            pr_perm = perms.get("pull_requests", "none")
            return (
                True,
                f"GitHub App #{self.app_id} verified on {self.repo} "
                f"(target={branch}, contents=write, pull_requests={pr_perm})",
            )
        except Exception as exc:
            return False, f"GitHub App probe failed for {self.repo}: {exc}"


@dataclass
class MainGraphSnapshot:
    main_sha: str | None
    community_graph: dict[str, list[str]]
    module_sha256: dict[str, str]


class ProofRepoManager:
    """Maintains a local bare git mirror of the proof repository on Master (zero Lean)."""

    def __init__(self, cfg: GitHubSyncConfig) -> None:
        self.cfg = cfg
        self.git_dir = Path(cfg.local_git_dir)
        self._lock = threading.RLock()
        self._git_lock = threading.RLock()
        self._snapshot = MainGraphSnapshot(main_sha=None, community_graph={}, module_sha256={})
        self._static_blobs: dict[str, bytes] | None = None
        self._static_history: dict[str, dict[str, bytes]] = {}
        self._pinned_shas: set[str] = set()
        self._uid_cache: dict[str, int] = {}
        self._app_auth: GitHubAppAuth | None = (
            GitHubAppAuth(
                app_id=cfg.app_id,
                installation_id=cfg.installation_id,
                private_key_path=Path(cfg.private_key_path),
                repo=cfg.repo,
            )
            if (cfg.app_id > 0 and cfg.installation_id > 0 and cfg.private_key_path and cfg.repo)
            else None
        )

    def _get_auth_token(self) -> str | None:
        if self._app_auth is None:
            return None
        return self._app_auth.get_installation_token()

    @property
    def snapshot(self) -> MainGraphSnapshot:
        with self._lock:
            return self._snapshot

    def set_static_snapshot(self, main_sha: str, sources: dict[str, bytes]) -> None:
        """Seed in-memory graph directly (handy for unit tests / offline dev without a remote)."""
        graph: dict[str, list[str]] = {}
        hashes: dict[str, str] = {}
        for mod, raw in sources.items():
            hashes[mod] = sha256_bytes(raw)
            graph[mod] = parse_imports_fast(raw.decode("utf-8", errors="replace"))
        with self._lock:
            self._snapshot = MainGraphSnapshot(main_sha=main_sha, community_graph=graph, module_sha256=hashes)
            self._static_blobs = dict(sources)
            self._static_history[main_sha] = dict(sources)

    def drop_static_revision(self, main_sha: str) -> None:
        """Remove a previously seeded in-memory revision (used in tests for missing pinned commits)."""
        with self._lock:
            self._static_history.pop(main_sha, None)

    def pin_commit(self, sha: str | None) -> bool:
        """Retain a local bare-git ref for `sha` so subsequent shallow fetches never GC/lose it."""
        if not sha or not _HEX_SHA_RE.fullmatch(sha):
            return False
        with self._lock:
            if self._static_blobs is not None:
                return sha in self._static_history
            if sha in self._pinned_shas:
                return True
        if not self.cfg.enabled or not (self.git_dir / "HEAD").is_file():
            return False
        with self._git_lock:
            with self._lock:
                if sha in self._pinned_shas:
                    return True
            try:
                self._run_git(["update-ref", f"{PIN_REF_PREFIX}{sha}", sha], timeout=30)
                with self._lock:
                    self._pinned_shas.add(sha)
                return True
            except RuntimeError as exc:
                LOG.warning("Failed to pin commit %s in %s: %s", sha[:12], self.git_dir, exc)
                return False

    def prune_pins(self, active_shas: set[str]) -> int:
        """Delete local commit pin refs that are no longer referenced by any queued/running job."""
        with self._lock:
            if self._static_blobs is not None:
                return 0
        if not self.cfg.enabled or not (self.git_dir / "HEAD").is_file():
            return 0
        pruned = 0
        with self._git_lock:
            try:
                raw = self._run_git(
                    ["for-each-ref", "--format=%(refname)", PIN_REF_PREFIX],
                    timeout=30,
                )
            except RuntimeError as exc:
                LOG.warning("Failed to list commit pins in %s: %s", self.git_dir, exc)
                return 0
            for line in raw.decode("utf-8", errors="replace").splitlines():
                ref = line.strip()
                if not ref.startswith(PIN_REF_PREFIX):
                    continue
                sha = ref[len(PIN_REF_PREFIX) :]
                if sha in active_shas:
                    continue
                try:
                    self._run_git(["update-ref", "-d", ref], timeout=30)
                    with self._lock:
                        self._pinned_shas.discard(sha)
                    pruned += 1
                except RuntimeError as exc:
                    LOG.warning("Failed to prune commit pin %s: %s", ref, exc)
        return pruned

    def _auth_remote_url(self) -> str:
        return self.cfg.remote_url

    def _run_git(
        self, args: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 120
    ) -> bytes:
        full_env = dict(os.environ)
        full_env["GIT_TERMINAL_PROMPT"] = "0"
        tok = self._get_auth_token() if self.cfg.remote_url.startswith("https://") else None
        if tok:
            basic = base64.b64encode(f"x-access-token:{tok}".encode()).decode("ascii")
            full_env["GIT_CONFIG_COUNT"] = "1"
            full_env["GIT_CONFIG_KEY_0"] = "http.extraheader"
            full_env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
        if env:
            full_env.update(env)
        cmd = ["git"]
        if cwd is None:
            cmd += ["--git-dir", str(self.git_dir)]
        proc = subprocess.run(
            cmd + args,
            cwd=str(cwd) if cwd else None,
            env=full_env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            # Never leak credentials in error logs
            if tok:
                err = err.replace(tok, "***")
            raise RuntimeError(f"git {' '.join(args[:3])} failed (rc={proc.returncode}): {err}")
        return proc.stdout

    async def _run_git_async(
        self, args: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 120
    ) -> bytes:
        return await asyncio.to_thread(self._run_git, args, cwd=cwd, env=env, timeout=timeout)

    def ensure_initialized(self) -> None:
        if not self.cfg.enabled or not self.cfg.remote_url:
            return
        with self._git_lock:
            if not (self.git_dir / "HEAD").is_file():
                self.git_dir.parent.mkdir(parents=True, exist_ok=True)
                self._run_git(["init", "--bare", str(self.git_dir)], cwd=self.git_dir.parent)
            # Clear stale shallow.lock left behind by an interrupted git fetch
            stale_lock = self.git_dir / "shallow.lock"
            if stale_lock.is_file():
                try:
                    if time.time() - stale_lock.stat().st_mtime > 30:
                        stale_lock.unlink(missing_ok=True)
                except OSError:
                    pass

    def sync_and_scan(self) -> tuple[str | None, bool, bool]:
        """Fetch target branch and rebuild community module graph.

        Returns (new_main_sha, sha_changed, base_layer_changed).
        """
        if not self.cfg.enabled or not self.cfg.remote_url:
            return self.snapshot.main_sha, False, False

        self.ensure_initialized()
        branch = self.cfg.target_branch
        remote = self._auth_remote_url()
        with self._git_lock:
            prev_snap = self.snapshot
            prev_sha = prev_snap.main_sha
            self._run_git(
                ["fetch", "--depth=1", remote, f"+refs/heads/{branch}:refs/heads/{branch}"],
                timeout=300,
            )
            new_sha = self._run_git(["rev-parse", f"refs/heads/{branch}^{{commit}}"]).decode().strip()
            if new_sha == prev_sha and prev_snap.community_graph:
                return new_sha, False, False

            base_changed = False
            if prev_sha is not None:
                try:
                    changed = (
                        self._run_git(["diff", "--name-only", prev_sha, new_sha])
                        .decode("utf-8", errors="replace")
                        .splitlines()
                    )
                    for path in changed:
                        if any(path == p or path.startswith(p) for p in self.cfg.base_trigger_paths):
                            base_changed = True
                            break
                except RuntimeError:
                    base_changed = False

            graph, hashes = self._scan_tree(new_sha)
            new_snap = MainGraphSnapshot(main_sha=new_sha, community_graph=graph, module_sha256=hashes)
            with self._lock:
                self._snapshot = new_snap
            LOG.info(
                "Synced proof-repo %s@%s (%d community modules, base_changed=%s)",
                branch,
                new_sha[:12],
                len(graph),
                base_changed,
            )
            return new_sha, True, base_changed

    def _scan_tree(self, rev: str) -> tuple[dict[str, list[str]], dict[str, str]]:
        graph: dict[str, list[str]] = {}
        hashes: dict[str, str] = {}
        try:
            raw = self._run_git(["ls-tree", "-r", "-z", rev, "--", "lean/Conjectures"])
        except RuntimeError:
            return graph, hashes
        entries: list[tuple[str, bytes]] = []
        for entry in raw.split(b"\0"):
            if not entry:
                continue
            header, name_b = entry.split(b"\t", 1)
            if header.startswith(b"100") and name_b.endswith(b".lean"):
                rel = os.fsdecode(name_b)
                blob_id = header.split()[2]
                entries.append((rel, blob_id))

        if not entries:
            return graph, hashes

        proc = subprocess.Popen(
            ["git", "--git-dir", str(self.git_dir), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            for rel, blob_id in entries:
                proc.stdin.write(blob_id + b"\n")
                proc.stdin.flush()
                meta_line = proc.stdout.readline().split()
                if len(meta_line) < 3 or meta_line[1] != b"blob":
                    continue
                size = int(meta_line[2])
                data = proc.stdout.read(size)
                proc.stdout.read(1)  # trailing LF
                mod = module_from_relpath(rel)
                hashes[mod] = sha256_bytes(data)
                graph[mod] = parse_imports_fast(data.decode("utf-8", errors="replace"))
        finally:
            proc.stdin.close()
            proc.wait(timeout=15)
        return graph, hashes

    def read_all_local_sources(self) -> dict[str, bytes]:
        """Batch-read all `lean/Conjectures/**/*.lean` blobs from local bare git without network fetch."""
        sources: dict[str, bytes] = {}
        if not (self.git_dir / "HEAD").is_file():
            return sources
        branch = self.cfg.target_branch
        try:
            rev = self._run_git(["rev-parse", f"refs/heads/{branch}^{{commit}}"]).decode().strip()
            raw = self._run_git(["ls-tree", "-r", "-z", rev, "--", "lean/Conjectures"])
        except RuntimeError:
            return sources
        entries: list[tuple[str, bytes]] = []
        for entry in raw.split(b"\0"):
            if not entry:
                continue
            header, name_b = entry.split(b"\t", 1)
            if header.startswith(b"100") and name_b.endswith(b".lean"):
                entries.append((os.fsdecode(name_b), header.split()[2]))
        if not entries:
            return sources
        proc = subprocess.Popen(
            ["git", "--git-dir", str(self.git_dir), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            for rel, blob_id in entries:
                proc.stdin.write(blob_id + b"\n")
                proc.stdin.flush()
                meta_line = proc.stdout.readline().split()
                if len(meta_line) < 3 or meta_line[1] != b"blob":
                    continue
                data = proc.stdout.read(int(meta_line[2]))
                proc.stdout.read(1)
                sources[module_from_relpath(rel)] = data
        finally:
            proc.stdin.close()
            proc.wait(timeout=15)
        return sources

    def read_module_source(self, module: str, *, commit_sha: str | None = None) -> tuple[str, bytes, str] | None:
        """Read authoritative .lean bytes from static blobs or bare git. Returns (relpath, bytes, sha256).

        When `commit_sha` is specified, reads strictly from that revision and NEVER falls back to a
        newer `main` snapshot if the pinned commit or file is missing.
        """
        rel = relpath_from_module(module)
        if commit_sha is not None:
            if not _HEX_SHA_RE.fullmatch(commit_sha):
                return None
            with self._lock:
                if commit_sha in self._static_history:
                    raw = self._static_history[commit_sha].get(module)
                    if raw is None:
                        return None
                    return rel, raw, sha256_bytes(raw)
                has_static = self._static_blobs is not None
            if has_static or not (self.git_dir / "HEAD").is_file():
                return None
            try:
                raw = self._run_git(["cat-file", "blob", f"{commit_sha}:{rel}"])
            except RuntimeError:
                return None
            return rel, raw, sha256_bytes(raw)

        with self._lock:
            if self._static_blobs is not None and module in self._static_blobs:
                raw = self._static_blobs[module]
                return rel, raw, sha256_bytes(raw)
            sha = self._snapshot.main_sha
        if not sha or not (self.git_dir / "HEAD").is_file():
            return None
        try:
            raw = self._run_git(["cat-file", "blob", f"{sha}:{rel}"])
        except RuntimeError:
            return None
        return rel, raw, sha256_bytes(raw)

    def read_modules_sources(
        self,
        modules: Sequence[str],
        *,
        commit_sha: str | None = None,
    ) -> dict[str, tuple[str, bytes, str]]:
        """Batch read authoritative .lean bytes for multiple modules via a single `git cat-file --batch`."""
        unique = [m for m in dict.fromkeys(modules) if m]
        if not unique:
            return {}
        out: dict[str, tuple[str, bytes, str]] = {}
        if commit_sha is not None:
            if not _HEX_SHA_RE.fullmatch(commit_sha):
                return {}
            with self._lock:
                if commit_sha in self._static_history:
                    hist = self._static_history[commit_sha]
                    for mod in unique:
                        raw = hist.get(mod)
                        if raw is not None:
                            out[mod] = (relpath_from_module(mod), raw, sha256_bytes(raw))
                    return out
                has_static = self._static_blobs is not None
            if has_static or not (self.git_dir / "HEAD").is_file():
                return {}
            rev = commit_sha
        else:
            with self._lock:
                if self._static_blobs is not None:
                    for mod in unique:
                        raw = self._static_blobs.get(mod)
                        if raw is not None:
                            out[mod] = (relpath_from_module(mod), raw, sha256_bytes(raw))
                    return out
                sha = self._snapshot.main_sha
            if not sha or not (self.git_dir / "HEAD").is_file():
                return {}
            rev = sha

        proc = subprocess.Popen(
            ["git", "--git-dir", str(self.git_dir), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            for mod in unique:
                rel = relpath_from_module(mod)
                proc.stdin.write(f"{rev}:{rel}\n".encode())
                proc.stdin.flush()
                meta_line = proc.stdout.readline().split()
                if len(meta_line) < 3 or meta_line[1] != b"blob":
                    continue
                size = int(meta_line[2])
                raw = proc.stdout.read(size)
                proc.stdout.read(1)  # trailing LF
                if len(raw) == size:
                    out[mod] = (rel, raw, sha256_bytes(raw))
        except OSError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=15)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        return out

    async def resolve_github_uid(self, username: str) -> int | None:
        clean = username.strip()
        if not clean:
            return None
        if clean in self._uid_cache:
            return self._uid_cache[clean]
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "goldbach-ci-v4"}
        tok = await asyncio.to_thread(self._get_auth_token)
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        try:
            async with httpx2.AsyncClient(timeout=8.0) as client:
                resp = await client.get(f"https://api.github.com/users/{clean}", headers=headers)
            if resp.status_code == 200:
                uid = int(resp.json()["id"])
                self._uid_cache[clean] = uid
                return uid
        except Exception as exc:
            LOG.warning("Failed to lookup GitHub UID for %s: %s", clean, exc)
        return None

    async def merge_batch(
        self,
        pending_jobs: list[tuple[dict[str, Any], bytes]],
    ) -> list[dict[str, Any]]:
        """Commit each accepted proof independently into a batch branch, open PR & merge.

        Conflicting items are isolated per-job so one bad conflict never blocks the batch.
        Returns list of outcome dicts: {job_id, status: archived|conflict, commit_sha, pr_url, pr_number, error}.
        """
        if not pending_jobs:
            return []
        if not self.cfg.enabled or not self.cfg.remote_url:
            return []

        results: list[dict[str, Any]] = []
        branch = self.cfg.target_branch
        remote = self._auth_remote_url()
        batch_branch = f"ci-v4/merge-train-{int(time.time())}"

        with tempfile.TemporaryDirectory(prefix="gb-train-") as tmp:
            work = Path(tmp) / "repo"
            local_ready = (self.git_dir / "HEAD").is_file() and (
                (self.git_dir / "refs" / "heads" / branch).is_file() or (self.git_dir / "packed-refs").is_file()
            )
            if local_ready:
                await self._run_git_async(
                    ["clone", "--no-hardlinks", "--branch", branch, str(self.git_dir), str(work)],
                    cwd=Path(tmp),
                    timeout=60,
                )
                await self._run_git_async(["remote", "set-url", "origin", remote], cwd=work, timeout=15)
            else:
                await self._run_git_async(
                    ["clone", "--depth=1", "--branch", branch, remote, str(work)], cwd=Path(tmp), timeout=180
                )
            await self._run_git_async(["checkout", "-b", batch_branch], cwd=work)

            committed: list[tuple[dict[str, Any], str]] = []
            for job, bundle_bytes in pending_jobs:
                job_id = job["job_id"]
                files, violations = extract_and_validate_tar_gz(
                    bundle_bytes,
                    bundle_profile=BundleProfile(job.get("bundle_profile", BundleProfile.STANDARD)),
                    precompiled=bool(job.get("precompiled", 0)),
                    source_root=Path(tempfile.mkdtemp(prefix="sources-", dir=tmp)),
                )
                if violations or not files:
                    results.append(
                        {
                            "job_id": job_id,
                            "status": "conflict",
                            "error": f"bundle unpack failed during archive: {violations[0].message if violations else 'empty'}",
                        }
                    )
                    continue

                # Check for existing conflicting target files (replacing a `sorry` stub is allowed)
                conflicts: list[str] = []
                for rel in files:
                    target = work / rel
                    if target.exists():
                        source = files[rel]
                        identical = (
                            filecmp.cmp(target, source, shallow=False)
                            if isinstance(source, Path) else sha256_file(target) == sha256_bytes(source)
                        )
                        if identical:
                            continue
                        tail = b""
                        with target.open("rb") as existing:
                            for chunk in iter(lambda: existing.read(1024 * 1024), b""):
                                if b"sorry" in tail + chunk:
                                    break
                                tail = chunk[-4:]
                            else:
                                conflicts.append(rel)
                if conflicts:
                    results.append(
                        {
                            "job_id": job_id,
                            "status": "conflict",
                            "error": f"file already exists with different content: {conflicts[0]}",
                        }
                    )
                    continue

                try:
                    for rel, content in sorted(files.items()):
                        dst = work / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        if isinstance(content, Path):
                            shutil.copyfile(content, dst)
                        else:
                            dst.write_bytes(content)
                    # An extended bundle can exceed the system argument length limit.
                    pathspec = Path(tmp) / "paths"
                    pathspec.write_bytes(b"".join(path.encode("utf-8") + b"\0" for path in sorted(files)))
                    await self._run_git_async(
                        ["--literal-pathspecs", "add", f"--pathspec-from-file={pathspec}", "--pathspec-file-nul"],
                        cwd=work,
                    )
                    staged_diff = await self._run_git_async(["diff", "--cached", "--name-only"], cwd=work)
                    if not staged_diff.strip():
                        # Exact byte-identical files are already present on `main` (e.g. a previous
                        # Merge Train PR merged cleanly before a transient post-merge cleanup failure).
                        # Treat as already archived instead of failing `git commit` into a false conflict.
                        head_sha = (await self._run_git_async(["rev-parse", "HEAD"], cwd=work)).decode().strip()
                        LOG.info(
                            "Merge train job %s files already byte-identical on %s (%s); marking archived",
                            job_id,
                            branch,
                            head_sha[:12],
                        )
                        results.append(
                            {
                                "job_id": job_id,
                                "status": "archived",
                                "commit_sha": head_sha,
                                "pr_url": None,
                                "pr_number": None,
                            }
                        )
                        continue

                    submitter = (
                        SAFE_NAME_RE.sub("", str(job.get("submitter") or "contributor").strip())[:64] or "contributor"
                    )
                    uid = job.get("submitter_github_id")
                    if uid is None:
                        uid = await self.resolve_github_uid(submitter)
                    email = (
                        f"{uid}+{submitter}@users.noreply.github.com"
                        if uid
                        else f"{submitter}@users.noreply.github.com"
                    )
                    msg = self._build_commit_message(job, submitter, email)
                    env = {
                        "GIT_AUTHOR_NAME": submitter,
                        "GIT_AUTHOR_EMAIL": email,
                        "GIT_COMMITTER_NAME": "Goldbach CI",
                        "GIT_COMMITTER_EMAIL": "goldbach-ci@users.noreply.github.com",
                    }
                    await self._run_git_async(["commit", "-m", msg], cwd=work, env=env)
                    commit_sha = (await self._run_git_async(["rev-parse", "HEAD"], cwd=work)).decode().strip()
                    committed.append((job, commit_sha))
                except RuntimeError as exc:
                    await self._run_git_async(["reset", "--hard", "HEAD"], cwd=work)
                    results.append({"job_id": job_id, "status": "conflict", "error": str(exc)[:500]})

            if not committed:
                return results

            if self.cfg.dry_run:
                for job, csha in committed:
                    results.append(
                        {
                            "job_id": job["job_id"],
                            "status": "archived",
                            "commit_sha": csha,
                            "pr_url": f"dry-run://{batch_branch}",
                            "pr_number": 0,
                        }
                    )
                return results

            await self._run_git_async(["push", "origin", f"HEAD:refs/heads/{batch_branch}"], cwd=work, timeout=180)
            pr_url, pr_number, merged_sha = await self._open_and_merge_pr(committed, batch_branch, branch)
            for job, csha in committed:
                results.append(
                    {
                        "job_id": job["job_id"],
                        "status": "archived",
                        "commit_sha": merged_sha or csha,
                        "pr_url": pr_url,
                        "pr_number": pr_number,
                    }
                )
        return results

    def _build_commit_message(self, job: dict[str, Any], submitter: str, email: str) -> str:
        lines = [
            f"Verify {job['task_id']} ({job['module']})",
            "",
            f"CI-Job: {job['job_id']}",
            f"Kind: {job['kind']}",
            f"Contributor: @{submitter}",
        ]
        if job.get("model"):
            lines.append(f"Model: {job['model']}")
        if job.get("harness"):
            hv = f" ({job['harness_version']})" if job.get("harness_version") else ""
            lines.append(f"Harness: {job['harness']}{hv}")
        lines.append("")
        lines.append(f"Co-authored-by: {submitter} <{email}>")
        return "\n".join(lines) + "\n"

    async def _open_and_merge_pr(
        self,
        committed: list[tuple[dict[str, Any], str]],
        head_branch: str,
        base_branch: str,
    ) -> tuple[str | None, int | None, str | None]:
        tok = await asyncio.to_thread(self._get_auth_token)
        if not self.cfg.repo or not tok:
            return None, None, None
        headers = {
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "goldbach-ci-v4",
        }
        rows = [
            "## Goldbach CI v4 Automated Proof Merge Train",
            "",
            f"Batch branch `{head_branch}` ({len(committed)} verified proof(s)).",
            "",
            "| Task | Module | Kind | Contributor | Model | Harness |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for job, _ in committed:
            hv = f" {job['harness_version']}" if job.get("harness_version") else ""
            rows.append(
                f"| `{job['task_id']}` | `{job['module']}` | `{job['kind']}` "
                f"| @{job.get('submitter', '-')} | `{job.get('model') or '-'}` | `{(job.get('harness') or '-')}{hv}` |"
            )
        title = f"ci(merge-train): merge {len(committed)} verified proof(s)"
        async with httpx2.AsyncClient(timeout=45.0) as client:
            try:
                create = await client.post(
                    f"https://api.github.com/repos/{self.cfg.repo}/pulls",
                    headers=headers,
                    json={"title": title, "head": head_branch, "base": base_branch, "body": "\n".join(rows)},
                )
                create.raise_for_status()
            except Exception:
                await self._cleanup_remote_branch(client, headers, head_branch, pr_num=None)
                raise

            pr = create.json()
            pr_num = int(pr["number"])
            pr_url = str(pr["html_url"])
            merged_sha: str | None = None
            last_exc: Exception | None = None

            for attempt in range(len(_PR_MERGE_RETRY_DELAYS_S) + 1):
                try:
                    merge = await client.put(
                        f"https://api.github.com/repos/{self.cfg.repo}/pulls/{pr_num}/merge",
                        headers=headers,
                        json={"merge_method": "merge"},
                    )
                    merge.raise_for_status()
                    merged_sha = str(merge.json().get("sha") or "") or None
                    last_exc = None
                    break
                except httpx2.HTTPStatusError as exc:
                    last_exc = exc
                    status = exc.response.status_code if exc.response is not None else 0
                    recovered, recovered_sha = await self._check_pr_merged(client, headers, pr_num)
                    if recovered:
                        merged_sha = recovered_sha
                        last_exc = None
                        LOG.warning(
                            "GitHub returned HTTP %d merging PR #%d, but PR is already merged (sha=%s)",
                            status,
                            pr_num,
                            merged_sha or "unknown",
                        )
                        break
                    if status not in _PR_MERGE_RETRYABLE_STATUSES or attempt >= len(_PR_MERGE_RETRY_DELAYS_S):
                        break
                    delay = _PR_MERGE_RETRY_DELAYS_S[attempt]
                    LOG.warning(
                        "Transient HTTP %d merging PR #%d (attempt %d/%d); retrying in %.1fs",
                        status,
                        pr_num,
                        attempt + 1,
                        len(_PR_MERGE_RETRY_DELAYS_S) + 1,
                        delay,
                    )
                    await asyncio.sleep(delay)
                except httpx2.TransportError as exc:
                    last_exc = exc
                    recovered, recovered_sha = await self._check_pr_merged(client, headers, pr_num)
                    if recovered:
                        merged_sha = recovered_sha
                        last_exc = None
                        LOG.warning(
                            "Transport error (%s) merging PR #%d, but PR is already merged (sha=%s)",
                            exc,
                            pr_num,
                            merged_sha or "unknown",
                        )
                        break
                    if attempt >= len(_PR_MERGE_RETRY_DELAYS_S):
                        break
                    delay = _PR_MERGE_RETRY_DELAYS_S[attempt]
                    LOG.warning(
                        "Transient transport error merging PR #%d (attempt %d/%d): %s; retrying in %.1fs",
                        pr_num,
                        attempt + 1,
                        len(_PR_MERGE_RETRY_DELAYS_S) + 1,
                        exc,
                        delay,
                    )
                    await asyncio.sleep(delay)

            if last_exc is not None:
                await self._close_orphaned_pr(client, headers, pr_num, head_branch)
                raise last_exc

            # Best-effort cleanup of merged branch (must never fail an already-merged PR!)
            await self._cleanup_remote_branch(client, headers, head_branch, pr_num=pr_num)
            return pr_url, pr_num, merged_sha

    async def _check_pr_merged(
        self,
        client: httpx2.AsyncClient,
        headers: dict[str, str],
        pr_num: int,
    ) -> tuple[bool, str | None]:
        """Probe GitHub to verify whether a PR actually merged despite a 5xx/timeout response."""
        try:
            resp = await client.get(
                f"https://api.github.com/repos/{self.cfg.repo}/pulls/{pr_num}",
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            if data.get("merged"):
                return True, str(data.get("merge_commit_sha") or "") or None
        except Exception as exc:
            LOG.warning("Best-effort merge status probe for PR #%d failed: %s", pr_num, exc)
        return False, None

    async def _cleanup_remote_branch(
        self,
        client: httpx2.AsyncClient,
        headers: dict[str, str],
        head_branch: str,
        *,
        pr_num: int | None,
    ) -> None:
        try:
            await client.delete(
                f"https://api.github.com/repos/{self.cfg.repo}/git/refs/heads/{head_branch}",
                headers=headers,
            )
        except Exception as exc:
            suffix = f" (PR #{pr_num})" if pr_num is not None else ""
            LOG.warning("Best-effort cleanup of branch %s%s failed: %s", head_branch, suffix, exc)

    async def _close_orphaned_pr(
        self,
        client: httpx2.AsyncClient,
        headers: dict[str, str],
        pr_num: int,
        head_branch: str,
    ) -> None:
        """Close an unmerged merge-train PR and delete its remote branch so failed batches don't leak orphans."""
        try:
            await client.patch(
                f"https://api.github.com/repos/{self.cfg.repo}/pulls/{pr_num}",
                headers=headers,
                json={"state": "closed"},
            )
        except Exception as exc:
            LOG.warning("Best-effort close of orphaned PR #%d failed: %s", pr_num, exc)
        await self._cleanup_remote_branch(client, headers, head_branch, pr_num=pr_num)
