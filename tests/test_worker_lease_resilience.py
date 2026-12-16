"""Unit tests for WorkerAgent lease polling resilience against transient HTTP errors."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest

from goldbach_ci.shared.config import WorkerConfig
from goldbach_ci.worker.agent import WorkerAgent


def _make_worker(tmp_path: Path, client: object) -> WorkerAgent:
    cfg = WorkerConfig(
        master_url="http://127.0.0.1:8780",
        worker_jwt="dummy.jwt.token",
        work_dir=str(tmp_path / "work"),
        cache_dir=str(tmp_path / "cache"),
        base_dir=str(tmp_path / "base"),
        goal_env_dir=str(tmp_path / "goal-env"),
        mock_executor=True,
        auto_restart_on_upgrade=False,
        heartbeat_interval_s=3600,
    )
    return WorkerAgent(cfg, http_client=client)  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [429, 500, 502, 503, 504])
async def test_run_one_job_retries_transient_http_status_without_crashing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    """Transient proxy/master 429/5xx on /jobs/lease must NOT raise or stop the worker."""
    req = httpx2.Request("POST", "http://127.0.0.1:8780/api/worker/v1/jobs/lease?wait=20")
    fake_resp = httpx2.Response(status_code, text="<html>502 Bad Gateway</html>", request=req)

    class _FakeClient:
        async def post(self, *args: object, **kwargs: object) -> httpx2.Response:
            return fake_resp

    worker = _make_worker(tmp_path, _FakeClient())
    slept: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(worker, "_sleep", _fake_sleep)

    processed = await worker.run_one_job(wait_s=20)
    assert processed is False
    assert not worker._stop.is_set()
    assert slept == [2.0]


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [401, 403])
async def test_run_one_job_stops_on_auth_rejection(tmp_path: Path, status_code: int) -> None:
    """Fatal 401/403 JWT rejection during lease must still stop the worker."""
    req = httpx2.Request("POST", "http://127.0.0.1:8780/api/worker/v1/jobs/lease?wait=20")
    fake_resp = httpx2.Response(status_code, text="unauthorized", request=req)

    class _FakeClient:
        async def post(self, *args: object, **kwargs: object) -> httpx2.Response:
            return fake_resp

    worker = _make_worker(tmp_path, _FakeClient())
    processed = await worker.run_one_job(wait_s=20)
    assert processed is False
    assert worker._stop.is_set()


@pytest.mark.asyncio
async def test_run_forever_survives_unexpected_poll_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unexpected exception in run_one_job must be logged and retried, not kill run_forever."""
    worker = _make_worker(tmp_path, SimpleNamespace())
    calls = 0

    async def _fake_heartbeat_loop() -> None:
        return None

    async def _fake_sleep(_seconds: float) -> None:
        return None

    async def _flaky_run_one_job(*, wait_s: int = 20) -> bool:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient unexpected gateway glitch")
        worker.request_graceful_stop()
        return False

    monkeypatch.setattr(worker, "_heartbeat_loop", _fake_heartbeat_loop)
    monkeypatch.setattr(worker, "_sleep", _fake_sleep)
    monkeypatch.setattr(worker, "run_one_job", _flaky_run_one_job)

    await worker.run_forever()
    assert calls == 2
