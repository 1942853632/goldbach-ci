from __future__ import annotations

import gzip
import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import pytest

from goldbach_ci.master.app import create_app
from goldbach_ci.master.db import MasterStore
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.master.jwt_auth import issue_worker_jwt
from goldbach_ci.master.storage import LocalStorage
from goldbach_ci.shared.config import MasterConfig
from goldbach_ci.shared.hashing import sha256_bytes, sha256_text
from goldbach_ci.shared.policy import (
    BUNDLE_LIMITS,
    MAX_BUNDLE_DECOMPRESSED_BYTES,
    extract_and_validate_tar_gz,
    parse_imports_fast,
    parse_imports_path,
    scan_lean_file,
    validate_bundle,
)
from goldbach_ci.shared.protocol import BundleProfile, ResourceLimits, TrustLevel


def make_targz(files: dict[str, bytes]) -> bytes:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, content in files.items():
            member = tarfile.TarInfo(name=name)
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))
    return archive.getvalue()


def test_publish_and_admin_profiles_use_large_bounded_limits() -> None:
    for profile in (BundleProfile.PUBLISH, BundleProfile.ADMIN):
        limits = BUNDLE_LIMITS[profile]
        assert limits.max_archive_bytes == 100 * 1024**2
        assert limits.max_source_bytes == 2 * 1024**3
        assert limits.max_decompressed_bytes == 2 * 1024**3

    assert BUNDLE_LIMITS[BundleProfile.PUBLISH].max_file_bytes == 128 * 1024
    assert BUNDLE_LIMITS[BundleProfile.ADMIN].max_file_bytes is None


def test_split_module_headers_keep_imports_in_the_dependency_graph() -> None:
    source = (
        "module\npublic import Mathlib\nimport Init\npublic section\n"
        "theorem splitProof : True := trivial\n"
    )
    imports, violations = scan_lean_file("lean/Conjectures/Cuts/Split.lean", source.encode())
    assert imports == ["Mathlib", "Init"]
    assert not violations
    assert parse_imports_fast(source) == imports

    _imports, violations = scan_lean_file(
        "lean/Conjectures/Cuts/Split.lean", (source + "public import Std\n").encode()
    )
    assert "body_import" in {item.code for item in violations}

    _imports, violations = scan_lean_file(
        "lean/Conjectures/Cuts/Split.lean", b"module\nmeta import Std\n"
    )
    assert "body_import" in {item.code for item in violations}


@pytest.mark.parametrize(
    "tail, expected_code",
    [
        (b"theorem checked : True := trivial\n", None),
        (b"macro forbidden := 0\n", "forbidden_token"),
        (b"public import Std\n", "body_import"),
        (b"\xf0\x9f", "invalid_utf8"),
    ],
)
def test_path_scanner_preserves_policy_across_utf8_windows(
    tmp_path: Path, monkeypatch, tail: bytes, expected_code: str | None,
) -> None:
    prefix = b"module\npublic import Mathlib\n/- "
    padding = b" " * (64 * 1024 - len(prefix) - 1)
    source = prefix + padding + "中".encode() + b" -/\ndef x : Nat := 1\n" + tail
    path = tmp_path / "window.lean"
    path.write_bytes(source)
    expected_imports, expected_violations = scan_lean_file("window.lean", source)

    def unexpected_whole_file_read(*args, **kwargs):
        raise AssertionError("source policy must use bounded reads")

    monkeypatch.setattr(Path, "read_bytes", unexpected_whole_file_read)
    monkeypatch.setattr(Path, "read_text", unexpected_whole_file_read)
    actual_imports, actual_violations = scan_lean_file("window.lean", path)
    assert actual_imports == expected_imports
    assert actual_violations == expected_violations
    if expected_code is None:
        assert not actual_violations
        assert parse_imports_path(path) == ["Mathlib"]
    else:
        assert expected_code in {item.code for item in actual_violations}


def test_precompiled_validation_returns_only_sources_and_stages_attachments(tmp_path: Path) -> None:
    source_path = "lean/Conjectures/Cuts/Precompiled.lean"
    source = b"theorem Conjectures.Cuts.Precompiled : True := trivial\n"
    archive = make_targz(
        {
            source_path: source,
            "lean/Conjectures/Cuts/Precompiled.olean": b"olean-bytes",
            "lean/Conjectures/Cuts/Precompiled.olean.server": b"server-bytes",
            "lean/Conjectures/Cuts/Precompiled.olean.private": b"private-bytes",
        }
    )
    artifact_root = tmp_path / "cache"

    files, violations = extract_and_validate_tar_gz(
        archive,
        bundle_profile=BundleProfile.ADMIN,
        precompiled=True,
        artifact_root=artifact_root,
    )

    assert not violations
    assert files == {source_path: source}
    assert (artifact_root / "Conjectures/Cuts/Precompiled.olean").read_bytes() == b"olean-bytes"
    assert (artifact_root / "Conjectures/Cuts/Precompiled.olean.server").read_bytes() == b"server-bytes"
    assert (artifact_root / "Conjectures/Cuts/Precompiled.olean.private").read_bytes() == b"private-bytes"

    guarded = validate_bundle(
        archive,
        expected_module="Conjectures.Cuts.Precompiled",
        expected_entry_file=source_path,
        main_community_graph={},
        bundle_profile=BundleProfile.ADMIN,
        precompiled=True,
    )
    assert guarded.ok, guarded.violations
    assert guarded.files == {source_path: source}


def test_precompiled_mode_and_attachment_pairs_are_required() -> None:
    source_path = "lean/Conjectures/Cuts/Pair.lean"
    source = b"theorem Conjectures.Cuts.Pair : True := trivial\n"
    attachment = "lean/Conjectures/Cuts/Pair.olean"

    files, violations = extract_and_validate_tar_gz(
        make_targz({source_path: source, attachment: b"compiled"}),
        bundle_profile=BundleProfile.ADMIN,
    )
    assert files == {source_path: source}
    assert "precompiled_mode_required" in {item.code for item in violations}

    _files, violations = extract_and_validate_tar_gz(
        make_targz({source_path: source, "lean/Conjectures/Cuts/Pair.olean.server": b"server"}),
        bundle_profile=BundleProfile.ADMIN,
        precompiled=True,
    )
    codes = {item.code for item in violations}
    assert {"missing_olean", "incomplete_split_pair"}.issubset(codes)

    _files, violations = extract_and_validate_tar_gz(
        make_targz({source_path: source}),
        bundle_profile=BundleProfile.ADMIN,
        precompiled=True,
    )
    assert "missing_precompiled_artifacts" in {item.code for item in violations}

    _files, violations = extract_and_validate_tar_gz(
        make_targz({source_path: source, attachment: b"compiled"}),
        bundle_profile=BundleProfile.PUBLISH,
        precompiled=True,
    )
    assert "precompiled_requires_admin" in {item.code for item in violations}


def test_source_staging_preserves_validation_and_dependency_graph(tmp_path: Path) -> None:
    entry = "lean/Conjectures/Cuts/Staged.lean"
    helper = "lean/Conjectures/Cuts/Staged/Helper.lean"
    sources = {
        entry: (
            b"import Conjectures.Cuts.Staged.Helper\n"
            b"theorem Conjectures.Cuts.Staged : True := helper\n"
        ),
        helper: b"theorem helper : True := trivial\n",
    }
    archive = make_targz(sources)
    arguments = dict(
        expected_module="Conjectures.Cuts.Staged",
        expected_entry_file=entry,
        main_community_graph={},
    )
    in_memory = validate_bundle(archive, **arguments)
    staged = validate_bundle(archive, source_root=tmp_path / "sources", **arguments)
    assert in_memory.ok and staged.ok
    assert staged.submission_dag == in_memory.submission_dag
    assert staged.external_dag == in_memory.external_dag
    assert staged.files is not None
    assert all(isinstance(path, Path) for path in staged.files.values())
    assert {name: path.read_bytes() for name, path in staged.files.items()} == sources

    invalid = make_targz({entry: sources[entry] + b"axiom forbidden : False\n", helper: sources[helper]})
    in_memory = validate_bundle(invalid, **arguments)
    staged = validate_bundle(invalid, source_root=tmp_path / "invalid", **arguments)
    assert not staged.ok
    assert staged.violations == in_memory.violations


def test_gzip_tail_and_concatenated_members_are_fully_checked() -> None:
    source_path = "lean/Conjectures/Cuts/Tail.lean"
    source = b"theorem Conjectures.Cuts.Tail : True := trivial\n"
    archive = make_targz({source_path: source})
    trailing_member = archive + gzip.compress(b"\0" * MAX_BUNDLE_DECOMPRESSED_BYTES)

    files, violations = extract_and_validate_tar_gz(trailing_member)
    assert not files
    assert "decompressed_payload_too_large" in {item.code for item in violations}

    damaged_gzip = bytearray(archive)
    damaged_gzip[-8] ^= 1
    files, violations = extract_and_validate_tar_gz(bytes(damaged_gzip))
    assert not files
    assert "invalid_targz" in {item.code for item in violations}


def build_test_master(tmp_path: Path):
    cfg = MasterConfig(
        public_url="http://testserver",
        db_path=str(tmp_path / "master.sqlite"),
        logs_dir=str(tmp_path / "logs"),
        web_callback_base_url="http://web-mock/web/ci-v2",
        jwt_secret="j" * 40,
        admin_token="admin-test-token",
        web_ingest_token="web-test-token",
        web_callback_secret="callback-test-secret",
        lease_timeout_s=60,
        tiers={
            "standard": ResourceLimits(
                cpus=1,
                memory_mb=1024,
                cache_fetch_timeout_s=30,
                dep_compile_timeout_s=45,
                compile_timeout_s=60,
                replay_timeout_s=60,
                job_timeout_s=240,
            )
        },
    )
    cfg.storage.backend = "local"
    cfg.storage.local_dir = str(tmp_path / "storage")
    store = MasterStore(Path(cfg.db_path), Path(cfg.logs_dir))
    storage = LocalStorage(Path(cfg.storage.local_dir), cfg.public_url, cfg.jwt_secret)
    repo = ProofRepoManager(cfg.github_sync)
    repo.set_static_snapshot("a" * 40, {})
    app = create_app(cfg, store=store, storage=storage, repo=repo, start_loops=False)
    return cfg, store, app


@pytest.mark.asyncio
async def test_master_enforces_precompiled_mode_and_worker_capability(tmp_path: Path) -> None:
    cfg, store, app = build_test_master(tmp_path)
    web_headers = {"Authorization": f"Bearer {cfg.web_ingest_token}"}
    old_worker = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="old-worker",
        tier="standard",
        trust=TrustLevel.TRUSTED,
    )
    capable_worker = issue_worker_jwt(
        secret=cfg.jwt_secret,
        worker_id="new-worker",
        tier="standard",
        trust=TrustLevel.TRUSTED,
    )
    source_path = "lean/Conjectures/Cuts/MasterPrecompiled.lean"
    source = b"theorem Conjectures.Cuts.MasterPrecompiled : True := trivial\n"
    archive = make_targz(
        {
            source_path: source,
            "lean/Conjectures/Cuts/MasterPrecompiled.olean": b"compiled",
        }
    )
    meta = {
        "job_id": "job-precompiled-master",
        "task_id": "L-precompiled-master",
        "kind": "verify_proof",
        "bundle_profile": "admin",
        "precompiled": True,
        "module": "Conjectures.Cuts.MasterPrecompiled",
        "entry_file": source_path,
        "frozen_statement": "True",
        "statement_sha256": sha256_text("True"),
        "bundle_sha256": sha256_bytes(archive),
        "submitter": "alice",
        "submitted_at": datetime.now(UTC).isoformat(),
    }
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://testserver") as client:
        denied_profile = dict(meta, job_id="job-precompiled-publish", bundle_profile="publish")
        rejected = await client.post("/ci/v4/jobs", headers=web_headers, data={"meta": json.dumps(denied_profile)})
        assert rejected.status_code == 422
        assert rejected.json()["code"] == "precompiled_requires_admin"

        without_artifact = make_targz({source_path: source})
        missing_meta = dict(meta, job_id="job-precompiled-missing", bundle_sha256=sha256_bytes(without_artifact))
        rejected = await client.post(
            "/ci/v4/jobs",
            headers=web_headers,
            data={"meta": json.dumps(missing_meta)},
            files={"bundle": ("proof.tar.gz", without_artifact, "application/gzip")},
        )
        assert rejected.status_code == 422
        assert any(item["code"] == "missing_precompiled_artifacts" for item in rejected.json()["details"])

        undeclared_meta = dict(meta, job_id="job-precompiled-undeclared", precompiled=False)
        rejected = await client.post(
            "/ci/v4/jobs",
            headers=web_headers,
            data={"meta": json.dumps(undeclared_meta)},
            files={"bundle": ("proof.tar.gz", archive, "application/gzip")},
        )
        assert rejected.status_code == 422
        assert any(item["code"] == "precompiled_mode_required" for item in rejected.json()["details"])

        statement_meta = dict(meta, job_id="job-precompiled-statement", kind="check_statement")
        rejected = await client.post(
            "/ci/v4/jobs",
            headers=web_headers,
            data={"meta": json.dumps(statement_meta)},
        )
        assert rejected.status_code == 422
        assert rejected.json()["code"] == "precompiled_not_supported"

        publish_bundle = make_targz({source_path: source})
        rejected = await client.post(
            "/ci/v4/jobs",
            headers=web_headers,
            data={"meta": json.dumps(meta)},
            files={"bundle": ("proof.tar.gz", archive, "application/gzip")},
        )
        assert rejected.status_code == 202, rejected.text
        assert store.get_job_row(meta["job_id"])["precompiled"] == 1

        old_lease = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {old_worker.jwt}"},
            json={},
        )
        assert old_lease.status_code == 204

        new_lease = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {capable_worker.jwt}"},
            json={"supports_precompiled": True},
        )
        assert new_lease.status_code == 200, new_lease.text
        assert new_lease.json()["precompiled"] is True
        assert new_lease.json()["bundle_profile"] == "admin"

        publish_meta = dict(
            meta,
            job_id="job-publish-capability",
            bundle_profile="publish",
            precompiled=False,
            bundle_sha256=sha256_bytes(publish_bundle),
        )
        accepted = await client.post(
            "/ci/v4/jobs",
            headers=web_headers,
            data={"meta": json.dumps(publish_meta)},
            files={"bundle": ("proof.tar.gz", publish_bundle, "application/gzip")},
        )
        assert accepted.status_code == 202, accepted.text

        old_publish_lease = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {old_worker.jwt}"},
            json={},
        )
        assert old_publish_lease.status_code == 204

        publish_lease = await client.post(
            "/api/worker/v1/jobs/lease?wait=0",
            headers={"Authorization": f"Bearer {capable_worker.jwt}"},
            json={"supports_precompiled": True},
        )
        assert publish_lease.status_code == 200, publish_lease.text
        assert publish_lease.json()["precompiled"] is False
        assert publish_lease.json()["bundle_profile"] == "publish"

    store.close()
