"""Regression drafts for strict reuse of trusted precompiled Worker artifacts."""

from __future__ import annotations

import asyncio
import io
import json
import os
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.shared.config import WorkerConfig
from goldbach_ci.shared.hashing import sha256_bytes
from goldbach_ci.shared.policy import validate_bundle
from goldbach_ci.shared.protocol import (
    ArtifactKind,
    BundleProfile,
    JobKind,
    ResourceLimits,
    Verdict,
    WorkerLeaseResponse,
)
from goldbach_ci.worker import agent as agent_mod
from goldbach_ci.worker import leck_runner as leck_mod
from goldbach_ci.worker.agent import WorkerAgent
from goldbach_ci.worker.leck_runner import LeckOutcome, LeckRunner
from goldbach_ci.worker.sandbox import ExecResult

MODULE = "Conjectures.Cuts.Precompiled"
SOURCE_PATH = "lean/Conjectures/Cuts/Precompiled.lean"
SOURCE = (
    b"import Mathlib\n"
    b"import Conjectures.Cuts.Precompiled.Helper\n"
    b"theorem Conjectures.Cuts.Precompiled : True := trivial\n"
)
HELPER_MODULE = "Conjectures.Cuts.Precompiled.Helper"
HELPER_PATH = "lean/Conjectures/Cuts/Precompiled/Helper.lean"
HELPER_SOURCE = b"import Mathlib\ndef helperValue : Nat := 1\n"
DEP_MODULE = "Conjectures.Cuts.OfficialDependency"
DEP_SOURCE = b"import Mathlib\ndef officialValue : Nat := 1\n"
LIMITS = ResourceLimits(
    cpus=2,
    memory_mb=2048,
    cache_fetch_timeout_s=30,
    dep_compile_timeout_s=30,
    compile_timeout_s=30,
    replay_timeout_s=30,
    job_timeout_s=120,
)


def _archive(files: dict[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return stream.getvalue()


def _proof_archive(*, include_artifacts: bool = True) -> bytes:
    files = {SOURCE_PATH: SOURCE, HELPER_PATH: HELPER_SOURCE}
    if include_artifacts:
        files.update(
            {
                "lean/Conjectures/Cuts/Precompiled.olean": b"uploaded-target",
                "lean/Conjectures/Cuts/Precompiled.olean.server": b"uploaded-server",
                "lean/Conjectures/Cuts/Precompiled.olean.private": b"uploaded-private",
                "lean/Conjectures/Cuts/Precompiled/Helper.olean": b"uploaded-helper",
            }
        )
    return _archive(files)


def _lease(archive: bytes, *, external_dag: dict[str, list[str]] | None = None) -> WorkerLeaseResponse:
    return WorkerLeaseResponse(
        job_id="job-precompiled-worker",
        attempt=1,
        kind=JobKind.VERIFY_PROOF,
        task_id="task-precompiled-worker",
        tier="standard",
        lease_token="lease-token",
        lease_expires_at=datetime.now(UTC) + timedelta(minutes=10),
        module=MODULE,
        entry_file=SOURCE_PATH,
        bundle_profile=BundleProfile.ADMIN,
        precompiled=True,
        frozen_statement="True",
        statement_sha256=sha256_bytes(b"True"),
        submission_dag={MODULE: [HELPER_MODULE], HELPER_MODULE: []},
        external_dag=external_dag or {},
        external_sources_sha256=({DEP_MODULE: sha256_bytes(DEP_SOURCE)} if external_dag else {}),
        bundle_get_url="https://unused.invalid/bundle",
        bundle_sha256=sha256_bytes(archive),
        target_main_sha="a" * 40,
        resource_limits=LIMITS,
        remote_cache_enabled=False,
    )


def _worker(tmp_path: Path, monkeypatch, client: httpx2.AsyncClient | None = None) -> WorkerAgent:
    cfg = WorkerConfig(
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        goal_env_dir=str(tmp_path / "goal"),
        sandbox="subprocess",
        mock_executor=True,
        max_parallel_modules=2,
    )
    worker = WorkerAgent(cfg, http_client=client)

    async def report_phase(*args, **kwargs) -> None:
        return None

    monkeypatch.setattr(worker, "_report_phase", report_phase)
    monkeypatch.setattr(worker, "_base_snapshot_id", "snapshot-id")
    return worker


@pytest.mark.asyncio
async def test_precompiled_worker_audits_then_replays_without_compiling(tmp_path: Path, monkeypatch) -> None:
    archive = _proof_archive()
    admission = validate_bundle(
        archive,
        expected_module=MODULE,
        expected_entry_file=SOURCE_PATH,
        main_community_graph={},
        bundle_profile=BundleProfile.ADMIN,
        precompiled=True,
    )
    assert admission.ok, admission.violations
    assert set(admission.files) == {SOURCE_PATH, HELPER_PATH}

    async def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as client:
        worker = _worker(tmp_path, monkeypatch, client)
        monkeypatch.setattr(worker, "_download_bytes", _async_return(archive))
        events: list[str] = []
        real_hash_olean_parts = agent_mod.hash_olean_parts

        def hash_after_audit(path: Path, **kwargs):
            assert "audit" in events and events[-1] in {"audit", "hash"}
            digests = real_hash_olean_parts(path, **kwargs)
            suffixes = {Path(part).suffix for part in digests}
            if path.name == "Precompiled.olean":
                assert {".olean", ".server", ".private"}.issubset(suffixes)
            if os.name == "posix":
                assert all(Path(part).stat().st_mode & 0o777 == 0o444 for part in digests)
            events.append("hash")
            return digests

        monkeypatch.setattr(agent_mod, "hash_olean_parts", hash_after_audit)

        async def audit(**kwargs) -> LeckOutcome:
            events.append("audit")
            assert kwargs["modules"] == [MODULE, HELPER_MODULE]
            assert kwargs["imports_by_module"][MODULE] == ["Mathlib", HELPER_MODULE]
            assert (kwargs["out_root"] / "Conjectures/Cuts/Precompiled.olean").read_bytes() == b"uploaded-target"
            return LeckOutcome(Verdict.ACCEPTED)

        async def verify(**kwargs) -> LeckOutcome:
            events.append("replay")
            assert events[-2] == "hash"
            assert kwargs["precompiled"] is True
            assert kwargs["files_sha256"][SOURCE_PATH] == sha256_bytes(SOURCE)
            assert (kwargs["entry_file"]).read_bytes() == SOURCE
            return LeckOutcome(Verdict.REJECTED, "goal_mismatch", "test replay rejection")

        monkeypatch.setattr(worker.leck, "audit_precompiled", audit)
        monkeypatch.setattr(worker.leck, "verify_submission", verify)
        monkeypatch.setattr(worker.compiler, "compile_dag", _unexpected_compile)
        job_tmp = tmp_path / "direct-job"
        job_tmp.mkdir()
        result, _artifacts = await worker._run_proof_job(
            _lease(archive), job_tmp, lambda _line: None, asyncio.Event()
        )
        await worker.close()

    assert events == ["audit", "hash", "hash", "replay"]
    assert result.verdict == Verdict.REJECTED
    assert result.error_code == "goal_mismatch"


def _async_return(value: bytes):
    async def return_value(*args, **kwargs) -> bytes:
        return value

    return return_value


async def _unexpected_compile(**kwargs):
    raise AssertionError("precompiled submission must never call compile_dag")


@pytest.mark.asyncio
async def test_precompiled_worker_returns_receipts_for_missing_and_bad_artifacts(tmp_path: Path, monkeypatch) -> None:
    archive = _proof_archive(include_artifacts=False)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_empty_response)) as client:
        worker = _worker(tmp_path, monkeypatch, client)
        monkeypatch.setattr(worker, "_download_bytes", _async_return(archive))
        monkeypatch.setattr(worker.compiler, "compile_dag", _unexpected_compile)
        audit_called = False

        async def audit(**kwargs):
            nonlocal audit_called
            audit_called = True
            return LeckOutcome(Verdict.ACCEPTED)

        monkeypatch.setattr(worker.leck, "audit_precompiled", audit)
        job_tmp = tmp_path / "missing-job"
        job_tmp.mkdir()
        missing, _ = await worker._run_proof_job(_lease(archive), job_tmp, lambda _line: None, asyncio.Event())
        assert missing.error_code == "bundle_unpack_error"
        assert "missing" in missing.diagnostic or "olean" in missing.diagnostic
        assert not audit_called
        await worker.close()


@pytest.mark.asyncio
async def test_precompiled_worker_passes_audit_failure_through_without_replay_or_compile(
    tmp_path: Path, monkeypatch
) -> None:
    archive = _proof_archive()
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_empty_response)) as client:
        worker = _worker(tmp_path, monkeypatch, client)
        monkeypatch.setattr(worker, "_download_bytes", _async_return(archive))
        monkeypatch.setattr(worker.compiler, "compile_dag", _unexpected_compile)
        replay_called = False

        async def audit(**kwargs):
            return LeckOutcome(Verdict.ERROR, "precompiled_cache_unusable", "corrupt uploaded artifact")

        async def verify(**kwargs):
            nonlocal replay_called
            replay_called = True
            raise AssertionError("audit failure must stop before replay")

        monkeypatch.setattr(worker.leck, "audit_precompiled", audit)
        monkeypatch.setattr(worker.leck, "verify_submission", verify)
        job_tmp = tmp_path / "bad-audit-job"
        job_tmp.mkdir()
        result, _ = await worker._run_proof_job(_lease(archive), job_tmp, lambda _line: None, asyncio.Event())
        await worker.close()

    assert result.verdict == Verdict.ERROR
    assert result.error_code == "precompiled_cache_unusable"
    assert result.diagnostic == "corrupt uploaded artifact"
    assert not replay_called


async def _empty_response(request: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json={})


@pytest.mark.asyncio
async def test_accepted_precompiled_sources_publish_a_reusable_split_cache(tmp_path: Path, monkeypatch) -> None:
    archive = _proof_archive()
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_empty_response)) as client:
        worker = _worker(tmp_path, monkeypatch, client)
        monkeypatch.setattr(worker, "_download_bytes", _async_return(archive))
        monkeypatch.setattr(worker.compiler, "compile_dag", _unexpected_compile)

        async def audit(**kwargs) -> LeckOutcome:
            return LeckOutcome(Verdict.ACCEPTED)

        async def verify(**kwargs) -> LeckOutcome:
            assert kwargs["entry_file"].is_file()
            return LeckOutcome(Verdict.ACCEPTED)

        monkeypatch.setattr(worker.leck, "audit_precompiled", audit)
        monkeypatch.setattr(worker.leck, "verify_submission", verify)
        job_tmp = tmp_path / "accepted-job"
        job_tmp.mkdir()
        result, artifact_paths = await worker._run_proof_job(
            _lease(archive), job_tmp, lambda _line: None, asyncio.Event()
        )
        keys = worker._compute_dag_cache_keys(
            {MODULE: [HELPER_MODULE], HELPER_MODULE: []},
            {MODULE: sha256_bytes(SOURCE), HELPER_MODULE: sha256_bytes(HELPER_SOURCE)},
            "snapshot-id",
            worker.cfg.expected_lean_version,
        )
        cached_entry = worker.cache.get(ArtifactKind.OLEAN, keys[MODULE])
        assert cached_entry is not None
        assert cached_entry.read_bytes() == b"uploaded-target"
        assert Path(str(cached_entry) + ".server").read_bytes() == b"uploaded-server"
        assert Path(str(cached_entry) + ".private").read_bytes() == b"uploaded-private"
        assert set(artifact_paths) == {(key, ArtifactKind.OLEAN) for key in keys.values()}
        assert {item.module for item in result.new_artifacts} == {MODULE, HELPER_MODULE}
        assert next(item for item in result.new_artifacts if item.module == MODULE).compression == "olean-split-v1"
        await worker.close()
    assert result.verdict == Verdict.ACCEPTED


@pytest.mark.asyncio
async def test_precompiled_official_dependency_cache_miss_fails_without_source_or_compile(
    tmp_path: Path, monkeypatch
) -> None:
    requests: list[dict] = []

    async def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/cache-get"):
            requests.append(request.read())
            return httpx2.Response(200, json={"grants": [], "missing_sources": []})
        return httpx2.Response(200, json={})

    archive = _proof_archive()
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as client:
        worker = _worker(tmp_path, monkeypatch, client)
        monkeypatch.setattr(worker, "_download_bytes", _async_return(archive))
        monkeypatch.setattr(worker.compiler, "compile_dag", _unexpected_compile)
        job_tmp = tmp_path / "missing-dependency-job"
        job_tmp.mkdir()
        result, _ = await worker._run_proof_job(
            _lease(archive, external_dag={DEP_MODULE: []}), job_tmp, lambda _line: None, asyncio.Event()
        )
        await worker.close()

    assert result.error_code == "precompiled_dependency_missing"
    assert DEP_MODULE in result.diagnostic
    assert requests
    assert not (job_tmp / "src" / "Conjectures/Cuts/OfficialDependency.lean").exists()


@pytest.mark.asyncio
async def test_cached_official_olean_without_leck_record_reaches_kernel_replay(tmp_path: Path, monkeypatch) -> None:
    archive = _proof_archive()
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_empty_response)) as client:
        worker = _worker(tmp_path, monkeypatch, client)
        ext_dag = {DEP_MODULE: []}
        ext_keys = worker._compute_dag_cache_keys(
            ext_dag,
            {DEP_MODULE: sha256_bytes(DEP_SOURCE)},
            "snapshot-id",
            worker.cfg.expected_lean_version,
        )
        worker.cache.put_bytes(ArtifactKind.OLEAN, ext_keys[DEP_MODULE], b"cached-official-olean")
        assert not worker.cache.check_leck_bundle_installed(ext_keys[DEP_MODULE])[0]
        monkeypatch.setattr(worker, "_download_bytes", _async_return(archive))
        replayed = False

        async def audit(**kwargs) -> LeckOutcome:
            return LeckOutcome(Verdict.ACCEPTED)

        async def verify(**kwargs) -> LeckOutcome:
            nonlocal replayed
            replayed = True
            assert DEP_MODULE in kwargs["compiled_modules"]
            assert kwargs["precompiled"] is True
            return LeckOutcome(Verdict.REJECTED, "goal_mismatch", "replayed")

        monkeypatch.setattr(worker.leck, "audit_precompiled", audit)
        monkeypatch.setattr(worker.leck, "verify_submission", verify)
        monkeypatch.setattr(worker.compiler, "compile_dag", _unexpected_compile)
        job_tmp = tmp_path / "cached-dependency-job"
        job_tmp.mkdir()
        result, _ = await worker._run_proof_job(
            _lease(archive, external_dag=ext_dag), job_tmp, lambda _line: None, asyncio.Event()
        )
        await worker.close()

    assert replayed
    assert result.error_code == "goal_mismatch"


class _AuditSandbox:
    def __init__(self, *, include_segments: bool = True) -> None:
        self.include_segments = include_segments
        self.readwrite_paths: list[Path] = []

    async def run(self, cmd, **kwargs) -> ExecResult:
        request_path = Path(cmd[-1])
        request = json.loads(request_path.read_text(encoding="utf-8"))
        clean_root = request_path.parent / "audited-artifacts"
        self.readwrite_paths = [Path(path) for path in kwargs["readwrite_paths"]]
        assert clean_root.stat().st_mode & 0o777 == 0o777
        assert request_path.parent in self.readwrite_paths
        for job in request["jobs"]:
            destination = Path(job["destination"])
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"sanitized-main")
            if self.include_segments:
                Path(str(destination) + ".server").write_bytes(b"sanitized-server")
                Path(str(destination) + ".private").write_bytes(b"sanitized-private")
        return ExecResult(
            returncode=0,
            stdout="\n".join(json.dumps({"module": job["module"], "ok": True}) for job in request["jobs"]),
            stderr="",
            wall_s=0.01,
            peak_mem_mb=10,
        )


@pytest.mark.asyncio
async def test_audit_directory_is_writable_and_installs_all_sanitized_split_parts(
    tmp_path: Path, monkeypatch
) -> None:
    work = tmp_path / "work"
    out = tmp_path / "out"
    base = tmp_path / "base"
    work.mkdir()
    out.mkdir()
    base.mkdir()
    source = out / "Conjectures/Cuts/Precompiled.olean"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"untrusted-main")
    Path(str(source) + ".server").write_bytes(b"untrusted-server")
    Path(str(source) + ".private").write_bytes(b"untrusted-private")
    runner_path = tmp_path / "runner" / "leck_runner.py"
    runner_path.parent.mkdir()
    (runner_path.parent / "PrecompiledAudit.lean").write_text("-- test fixture\n", encoding="utf-8")
    monkeypatch.setattr(leck_mod, "__file__", str(runner_path))
    sandbox = _AuditSandbox()
    runner = LeckRunner(sandbox=sandbox, lean_bin="lean", leck_bin="leck", leck_worker_bin="leck-worker")

    result = await runner.audit_precompiled(
        modules=[MODULE],
        imports_by_module={MODULE: ["Mathlib"]},
        out_root=out,
        work_dir=work,
        base_dir=base,
        limits=LIMITS,
        log_fn=lambda _line: None,
    )

    assert result.verdict == Verdict.ACCEPTED
    assert source.read_bytes() == b"sanitized-main"
    assert Path(str(source) + ".server").read_bytes() == b"sanitized-server"
    assert Path(str(source) + ".private").read_bytes() == b"sanitized-private"


@pytest.mark.asyncio
async def test_audit_missing_sanitized_parts_fails_without_installing_partial_output(
    tmp_path: Path, monkeypatch
) -> None:
    work = tmp_path / "work"
    out = tmp_path / "out"
    base = tmp_path / "base"
    work.mkdir()
    out.mkdir()
    base.mkdir()
    source = out / "Conjectures/Cuts/Precompiled.olean"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"untrusted-main")
    Path(str(source) + ".server").write_bytes(b"untrusted-server")
    Path(str(source) + ".private").write_bytes(b"untrusted-private")
    runner_path = tmp_path / "runner" / "leck_runner.py"
    runner_path.parent.mkdir()
    (runner_path.parent / "PrecompiledAudit.lean").write_text("-- test fixture\n", encoding="utf-8")
    monkeypatch.setattr(leck_mod, "__file__", str(runner_path))
    runner = LeckRunner(
        sandbox=_AuditSandbox(include_segments=False),
        lean_bin="lean",
        leck_bin="leck",
        leck_worker_bin="leck-worker",
    )

    result = await runner.audit_precompiled(
        modules=[MODULE],
        imports_by_module={MODULE: ["Mathlib"]},
        out_root=out,
        work_dir=work,
        base_dir=base,
        limits=LIMITS,
        log_fn=lambda _line: None,
    )

    assert result.verdict == Verdict.ERROR
    assert result.error_code == "precompiled_cache_unusable"
    assert source.read_bytes() == b"untrusted-main"


@pytest.mark.asyncio
async def test_precompiled_prepared_manifest_missing_module_fails_before_sandbox(
    tmp_path: Path, monkeypatch
) -> None:
    work = tmp_path / "work"
    out = tmp_path / "out"
    base = tmp_path / "base"
    store = tmp_path / "leck-store"
    for path in (work, out, base, store):
        path.mkdir()
    entry = work / "Entry.lean"
    entry.write_text("theorem Target : True := trivial\n", encoding="utf-8")

    class _NeverRun:
        async def run(self, cmd, **kwargs):
            raise AssertionError("missing prepared module must fail before replay sandbox")

    monkeypatch.setattr(leck_mod, "supports_leck_progress_jsonl", lambda _bin: False)
    runner = LeckRunner(sandbox=_NeverRun(), lean_bin="lean", leck_bin="leck", leck_worker_bin="leck-worker")
    result = await runner.verify_submission(
        kind="verify_proof",
        module=MODULE,
        entry_file=entry,
        statement_text="True",
        work_dir=work,
        out_root=out,
        base_dir=base,
        leck_store_dir=store,
        files_sha256={SOURCE_PATH: sha256_bytes(SOURCE)},
        limits=LIMITS,
        log_fn=lambda _line: None,
        compiled_modules=[HELPER_MODULE],
        precompiled=True,
    )

    assert result.verdict == Verdict.ERROR
    assert result.error_code == "precompiled_artifact_missing"
    assert HELPER_MODULE in result.diagnostic
