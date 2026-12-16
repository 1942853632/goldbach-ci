"""Tests for prompt cancellation during FETCHING_BUNDLE and FETCHING_CACHE stages."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import httpx2
import pytest

from goldbach_ci.shared.config import WorkerConfig
from goldbach_ci.shared.protocol import (
    ArtifactKind,
    CacheGetResponse,
    JobKind,
    JobMetrics,
    PresignedGrant,
    ResourceLimits,
    Verdict,
    WorkerLeaseResponse,
)
from goldbach_ci.worker.agent import WorkerAgent, _await_with_cancel, _JobCancelledError


def _make_agent(tmp_path: Path) -> WorkerAgent:
    cfg = WorkerConfig(
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        expected_lean_version="4.36.0",
    )
    return WorkerAgent(cfg)


def _make_lease(*, external_dag: dict[str, list[str]] | None = None) -> WorkerLeaseResponse:
    ext_dag = external_dag or {}
    return WorkerLeaseResponse(
        job_id="job_cancel_test_001",
        task_id="L-goldbach-cut-cancel-test",
        attempt=1,
        lease_token="lease_tok_001",
        lease_expires_at=time.time() + 600.0,
        kind=JobKind.VERIFY_PROOF,
        tier="grh",
        module="Conjectures.Cuts.TaskTest",
        entry_file="lean/Conjectures/Cuts/TaskTest.lean",
        frozen_statement="theorem test : True := trivial",
        statement_imports=["Mathlib"],
        submission_dag={"Conjectures.Cuts.TaskTest": []},
        external_dag=ext_dag,
        external_sources_sha256={m: "a" * 64 for m in ext_dag},
        bundle_get_url="https://example.invalid/bundle.tar.gz",
        bundle_sha256="b" * 64,
        remote_cache_enabled=True,
        resource_limits=ResourceLimits(
            cpus=4.0,
            memory_mb=4096,
            cache_fetch_timeout_s=300,
            compile_timeout_s=300,
            replay_timeout_s=300,
        ),
    )


@pytest.mark.asyncio
async def test_await_with_cancel_aborts_inflight_coroutine() -> None:
    cancel_event = asyncio.Event()
    started = asyncio.Event()
    cancelled_inside = False

    async def slow_work() -> str:
        nonlocal cancelled_inside
        started.set()
        try:
            await asyncio.sleep(30.0)
            return "done"
        except asyncio.CancelledError:
            cancelled_inside = True
            raise

    async def trigger_cancel() -> None:
        await started.wait()
        await asyncio.sleep(0.02)
        cancel_event.set()

    t0 = time.monotonic()
    trig = asyncio.create_task(trigger_cancel())
    with pytest.raises(_JobCancelledError):
        await _await_with_cancel(slow_work(), cancel_event=cancel_event, timeout=10.0)
    await trig
    assert cancelled_inside is True
    assert time.monotonic() - t0 < 1.0


@pytest.mark.asyncio
async def test_await_with_cancel_timeout() -> None:
    cancel_event = asyncio.Event()

    async def slow_work() -> str:
        await asyncio.sleep(10.0)
        return "done"

    with pytest.raises(TimeoutError):
        await _await_with_cancel(slow_work(), cancel_event=cancel_event, timeout=0.05)


@pytest.mark.asyncio
async def test_prepare_official_deps_aborts_immediately_on_cancel_during_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent = _make_agent(tmp_path)
    ext_mod = "Conjectures.Cuts.HeavyDep"
    lease = _make_lease(external_dag={ext_mod: []})

    cancel_event = asyncio.Event()
    download_started = asyncio.Event()
    download_cancelled = False
    logs: list[str] = []

    async def fake_report_phase(*args: Any, **kwargs: Any) -> None:
        return None

    class _FakeResp:
        status_code = 200

        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeClient:
        async def post(self, url: str, json: dict[str, Any], headers: dict[str, str]) -> _FakeResp:
            assert url.endswith("/cache-get")
            item = json["items"][0]
            cg = CacheGetResponse(
                grants=[
                    PresignedGrant(
                        cache_key=item["cache_key"],
                        kind=ArtifactKind.OLEAN,
                        method="GET",
                        url="https://example.invalid/huge.olean",
                        expires_at=time.time() + 600.0,
                        sha256="c" * 64,
                    )
                ],
                missing_sources=[],
            )
            return _FakeResp(cg.model_dump(mode="json"))

    async def slow_download(url: str, *, client: Any = None, category: str | None = None) -> bytes:
        nonlocal download_cancelled
        download_started.set()
        try:
            await asyncio.sleep(30.0)
            return b"never"
        except asyncio.CancelledError:
            download_cancelled = True
            raise

    agent._client = _FakeClient()  # type: ignore[assignment]
    monkeypatch.setattr(agent, "_report_phase", fake_report_phase)
    monkeypatch.setattr(agent, "_download_bytes", slow_download)

    async def trigger_cancel() -> None:
        await download_started.wait()
        await asyncio.sleep(0.02)
        cancel_event.set()

    src_root = tmp_path / "src"
    out_root = tmp_path / "out"
    src_root.mkdir()
    out_root.mkdir()

    t0 = time.monotonic()
    trig = asyncio.create_task(trigger_cancel())
    res = await agent._prepare_official_deps(
        lease=lease,
        src_root=src_root,
        out_root=out_root,
        base_olean_dirs=[],
        metrics=JobMetrics(),
        artifact_paths={},
        new_artifacts=[],
        log_line=logs.append,
        cancel_event=cancel_event,
        stage_budget=lambda s: float(s),
    )
    await trig

    assert res is not None
    assert res.verdict == Verdict.ERROR
    assert res.error_code == "cancelled"
    assert download_cancelled is True
    assert time.monotonic() - t0 < 1.5
    assert any("[CANCEL]" in line for line in logs)


@pytest.mark.asyncio
async def test_run_proof_job_aborts_immediately_on_cancel_during_bundle_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent = _make_agent(tmp_path)
    lease = _make_lease()
    cancel_event = asyncio.Event()
    download_started = asyncio.Event()
    logs: list[str] = []

    async def fake_report_phase(*args: Any, **kwargs: Any) -> None:
        return None

    async def slow_bundle(url: str, *, client: Any = None, category: str | None = None) -> bytes:
        download_started.set()
        await asyncio.sleep(30.0)
        return b"never"

    monkeypatch.setattr(agent, "_report_phase", fake_report_phase)
    monkeypatch.setattr(agent, "_download_bytes", slow_bundle)

    async def trigger_cancel() -> None:
        await download_started.wait()
        await asyncio.sleep(0.02)
        cancel_event.set()

    job_tmp = tmp_path / "job_tmp"
    job_tmp.mkdir()
    t0 = time.monotonic()
    trig = asyncio.create_task(trigger_cancel())
    res, _ = await agent._run_proof_job(lease, job_tmp, logs.append, cancel_event)
    await trig

    assert res.verdict == Verdict.ERROR
    assert res.error_code == "cancelled"
    assert time.monotonic() - t0 < 1.5
    assert any("[CANCEL]" in line for line in logs)


@pytest.mark.asyncio
async def test_execute_leased_job_ignores_403_result_when_already_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent = _make_agent(tmp_path)
    lease = _make_lease()
    result_calls: list[dict[str, Any]] = []

    class _FakeClient:
        async def post(self, url: str, json: dict[str, Any], headers: dict[str, str]) -> httpx2.Response:
            if url.endswith("/logs"):
                return httpx2.Response(200, json={"accepted_offset": 0, "truncated": False})
            if url.endswith("/result"):
                result_calls.append(json)
                return httpx2.Response(403, json={"detail": {"code": "invalid_lease"}})
            return httpx2.Response(200, json={})

    async def fake_run_proof_job(
        _lease: WorkerLeaseResponse,
        _job_tmp: Path,
        _log_line: Any,
        cancel_event: asyncio.Event,
    ) -> tuple[Any, dict[Any, Path]]:
        cancel_event.set()
        from goldbach_ci.shared.protocol import JobResultRequest

        return (
            JobResultRequest(
                lease_token=_lease.lease_token,
                verdict=Verdict.ERROR,
                error_code="cancelled",
                diagnostic="cancelled by master",
            ),
            {},
        )

    agent._client = _FakeClient()  # type: ignore[assignment]
    monkeypatch.setattr(agent, "_run_proof_job", fake_run_proof_job)

    await agent._execute_leased_job(lease)

    # Should submit /result exactly once and NOT fall back to a second worker_exception POST
    assert len(result_calls) == 1
    assert result_calls[0]["error_code"] == "cancelled"


@pytest.mark.asyncio
@pytest.mark.parametrize("verdict,enabled,expected", [
    (Verdict.ACCEPTED, True, True),
    (Verdict.ACCEPTED, False, False),
    (Verdict.REJECTED, True, False),
])
async def test_kernel_shadow_runs_only_after_accepted_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verdict: Verdict, enabled: bool, expected: bool,
) -> None:
    from goldbach_ci.shared.protocol import JobResultRequest
    from goldbach_ci.worker import agent as agent_module

    agent = _make_agent(tmp_path)
    agent.cfg.leck_kernel_shadow_dir = str(tmp_path / "release") if enabled else ""
    lease = _make_lease()
    events: list[str] = []

    class Client:
        async def post(self, url: str, json: dict[str, Any], headers: dict[str, str]) -> httpx2.Response:
            if url.endswith("/result"):
                events.append(json["verdict"])
                return httpx2.Response(
                    200, json={"recorded": True, "upload_grants": []}, request=httpx2.Request("POST", f"http://localhost{url}"),
                )
            return httpx2.Response(200, json={"accepted_offset": 0, "truncated": False})

    async def formal(*args: Any) -> tuple[JobResultRequest, dict]:
        return JobResultRequest(lease_token=lease.lease_token, verdict=verdict), {}

    async def shadow(**kwargs: Any) -> None:
        assert (kwargs["work_dir"] / "prepared.json").parent.is_dir()
        events.append("shadow")
        raise OSError("shadow launch failed")

    agent._client = Client()  # type: ignore[assignment]
    monkeypatch.setattr(agent, "_run_proof_job", formal)
    monkeypatch.setattr(agent_module, "observe_kernel_shadow", shadow, raising=False)
    await agent._execute_leased_job(lease)
    assert events == [verdict.value] + (["shadow"] if expected else [])
