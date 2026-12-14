"""Tests for admin/web cancel reason propagation into diagnostic, job log, and webhook outbox."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.shared.config import MasterConfig, StorageConfig
from goldbach_ci.shared.protocol import JobKind


def _build_master_app(tmp_path: Path):
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        jwt_secret="j" * 40,
        admin_token="adm-secret",
        web_token="web-secret-token-1234",
        web_callback_base_url="https://web.example.invalid/api/v1/ci-v4",
        storage=StorageConfig(backend="local", local_dir=str(tmp_path / "storage")),
    )
    cfg.ensure_runtime_secrets()
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("abc12345", {})
    return create_app(cfg, repo=repo, start_loops=False)


@pytest.mark.asyncio
async def test_admin_cancel_persists_reason_to_diagnostic_log_and_web_outbox(tmp_path: Path) -> None:
    app = _build_master_app(tmp_path)
    store = app.state.store
    store.create_job(
        job_id="job_cancel_diag_01",
        task_id="L-erdos-p811-v2",
        kind=JobKind.VERIFY_PROOF,
        tier="standard",
        module="Conjectures.Erdos.P811V2",
        entry_file="lean/Conjectures/Erdos/P811V2.lean",
        frozen_statement="theorem Conjectures.Erdos.P811V2 : True := trivial",
        statement_sha256="a" * 64,
        statement_imports=["Mathlib"],
        submission_dag={"Conjectures.Erdos.P811V2": []},
        external_dag={},
        external_sources_sha256={},
        submitter="alice",
        submitter_github_id=1001,
        submitted_at=datetime.now(UTC),
        model="gpt-5",
        harness="codex",
        harness_version="1.0",
        callback_url="https://web.example.invalid/api/v1/ci-v4",
        bundle_key="bundles/test.tar.gz",
        bundle_sha256="b" * 64,
        file_count=1,
    )

    guidance = (
        "管理员取消：检测到 43 层串行依赖及 88 处非内核 decide，"
        "请改用 decide +kernel 并压缩依赖深度后重新提交。"
    )
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post(
            "/api/admin/v1/jobs/job_cancel_diag_01/cancel",
            headers={"Authorization": "Bearer adm-secret"},
            json={"reason": guidance},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["cancelled"] is True
        assert body["status"] == "cancelled"

        detail = (
            await client.get(
                "/api/admin/v1/jobs/job_cancel_diag_01",
                headers={"Authorization": "Bearer adm-secret"},
            )
        ).json()
        assert detail["diagnostic"] == guidance
        assert detail["phase_detail"] == guidance

        log_resp = (
            await client.get(
                "/api/admin/v1/jobs/job_cancel_diag_01/log",
                headers={"Authorization": "Bearer adm-secret"},
            )
        ).json()
        assert "[CANCEL]" in log_resp["content"]
        assert guidance in log_resp["content"]

    outbox_rows = store._conn.execute(
        "SELECT event_type, payload_json FROM web_outbox WHERE job_id = ?",
        ("job_cancel_diag_01",),
    ).fetchall()
    assert len(outbox_rows) == 1
    assert outbox_rows[0]["event_type"] == "cancelled"
    event_payload = json.loads(outbox_rows[0]["payload_json"])
    assert event_payload["diagnostic"] == guidance
    assert event_payload["phase_detail"] == guidance


@pytest.mark.asyncio
async def test_admin_cancel_accepts_empty_body_with_default_reason(tmp_path: Path) -> None:
    app = _build_master_app(tmp_path)
    store = app.state.store
    store.create_job(
        job_id="job_cancel_diag_02",
        task_id="L-goldbach-cut-0001",
        kind=JobKind.VERIFY_PROOF,
        tier="standard",
        module="Conjectures.Cuts.Task0001",
        entry_file="lean/Conjectures/Cuts/Task0001.lean",
        frozen_statement="theorem Conjectures.Cuts.Task0001 : True := trivial",
        statement_sha256="c" * 64,
        statement_imports=["Mathlib"],
        submission_dag={"Conjectures.Cuts.Task0001": []},
        external_dag={},
        external_sources_sha256={},
        submitter="bob",
        submitter_github_id=1002,
        submitted_at=datetime.now(UTC),
        model="gpt-5",
        harness="codex",
        harness_version="1.0",
        callback_url="https://web.example.invalid/api/v1/ci-v4",
        bundle_key="bundles/test2.tar.gz",
        bundle_sha256="d" * 64,
        file_count=1,
    )

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post(
            "/api/admin/v1/jobs/job_cancel_diag_02/cancel",
            headers={"Authorization": "Bearer adm-secret"},
        )
        assert resp.status_code == 200
        assert resp.json()["cancelled"] is True
        detail = (
            await client.get(
                "/api/admin/v1/jobs/job_cancel_diag_02",
                headers={"Authorization": "Bearer adm-secret"},
            )
        ).json()
        assert detail["diagnostic"] == "cancelled by admin"
