from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from goldbach_ci.shared.protocol import ResourceLimits, Verdict
from goldbach_ci.worker.cache import SharedLocalCache
from goldbach_ci.worker.leck_runner import LeckRunner, _format_failed_module_reasons
from goldbach_ci.worker.sandbox import ExecResult


def test_format_failed_module_reasons_skips_passing_and_prioritizes_root_cause():
    modules = [
        {"name": f"Conjectures.Ok{i}", "state": "reused"} for i in range(50)
    ] + [
        {"name": "Conjectures.ReplayedOk", "state": "replayed"},
        {
            "name": "Conjectures.Downstream",
            "state": "incomplete",
            "reason": "blocked by Conjectures.RootCauseA",
        },
        {
            "name": "Conjectures.RootCauseA",
            "state": "incomplete",
            "reason": "Permission denied (os error 13)",
        },
        {
            "name": "Conjectures.Entry",
            "state": "incomplete",
            "reason": "a required dependency failed",
        },
        {
            "name": "Conjectures.RootCauseB",
            "state": "rejected",
            "reason": "unknown constant Foo",
        },
    ]

    diag = _format_failed_module_reasons(modules)
    assert "None:" not in diag
    assert ": None" not in diag
    assert diag.startswith(
        "Conjectures.RootCauseA: Permission denied (os error 13); "
        "Conjectures.RootCauseB: unknown constant Foo; "
        "Conjectures.Downstream: blocked by Conjectures.RootCauseA; "
        "Conjectures.Entry: a required dependency failed"
    )


def test_format_failed_module_reasons_caps_cascading_noise_and_supports_legacy_schema():
    modules = [
        {"name": "Conjectures.Root", "state": "incomplete", "reason": "disk full"},
        *(
            {"name": f"Conjectures.Blocked{i}", "state": "incomplete", "reason": "blocked by Conjectures.Root"}
            for i in range(20)
        ),
    ]
    diag = _format_failed_module_reasons(modules, max_items=3)
    assert diag == (
        "Conjectures.Root: disk full; "
        "Conjectures.Blocked0: blocked by Conjectures.Root; "
        "Conjectures.Blocked1: blocked by Conjectures.Root (+18 more)"
    )

    legacy = [
        {"module": "Legacy.Ok", "outcome": "verified"},
        {"module": "Legacy.Bad", "outcome": "rejected", "code": "bad_proof"},
    ]
    assert _format_failed_module_reasons(legacy) == "Legacy.Bad: bad_proof"


@pytest.mark.asyncio
async def test_leck_verify_diagnostic_uses_module_name_and_skips_reused_modules(tmp_path: Path):
    base_dir = tmp_path / "base"
    (base_dir / "lean" / ".lake" / "build" / "lib" / "lean").mkdir(parents=True)
    work_dir = tmp_path / "work"
    out_dir = work_dir / "out"
    (out_dir / "Conjectures").mkdir(parents=True)
    entry_olean = out_dir / "Conjectures" / "Target.olean"
    entry_olean.write_bytes(b"fake-olean")
    entry_lean = work_dir / "Target.lean"
    entry_lean.write_text("theorem Conjectures.Target : True := trivial\n", encoding="utf-8")
    leck_store = tmp_path / "leck_store"

    report_payload = {
        "outcome": "incomplete",
        "module_outcome": "incomplete",
        "matches_goal": False,
        "code": "verification_failed",
        "modules": [
            {"name": f"Conjectures.Cached{i}", "state": "reused"} for i in range(25)
        ]
        + [
            {
                "name": "Conjectures.DepA",
                "state": "incomplete",
                "reason": "Permission denied (os error 13)",
            },
            {
                "name": "Conjectures.Target",
                "state": "incomplete",
                "reason": "blocked by Conjectures.DepA",
            },
        ],
    }

    class FakeSandbox:
        async def run(self, argv, **kwargs):
            return ExecResult(
                returncode=1,
                stdout=json.dumps(report_payload) + "\n",
                stderr="",
                wall_s=0.12,
                peak_mem_mb=128.0,
            )

    runner = LeckRunner(
        sandbox=FakeSandbox(),  # type: ignore[arg-type]
        leck_bin="leck",
        leck_worker_bin="leck-worker",
        lean_bin="lean",
    )
    logs: list[str] = []
    outcome = await runner.verify_submission(
        kind="verify_proof",
        module="Conjectures.Target",
        entry_file=entry_lean,
        statement_text="True",
        base_dir=base_dir,
        out_root=out_dir,
        work_dir=work_dir,
        leck_store_dir=leck_store,
        files_sha256={"Conjectures/Target.lean": "0" * 64},
        limits=ResourceLimits(cpus=1, memory_mb=2048, compile_timeout_s=60, replay_timeout_s=60, job_timeout_s=120),
        log_fn=logs.append,
        compiled_modules=["Conjectures.Target"],
    )

    assert outcome.verdict == Verdict.REJECTED
    assert outcome.error_code == "verification_failed"
    assert "None:" not in outcome.diagnostic
    assert outcome.diagnostic == (
        "Conjectures.DepA: Permission denied (os error 13); "
        "Conjectures.Target: blocked by Conjectures.DepA"
    )


def test_check_leck_bundle_installed_repairs_unreadable_mode_cross_platform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    cache = SharedLocalCache(tmp_path)
    rec = cache.leck_records_dir / ("a" * 64 + ".leck")
    obj = cache.leck_objects_dir / ("b" * 64)
    rec.write_bytes(b"{}")
    obj.write_bytes(b"obj")
    ckey = "c" * 64
    cache.mark_leck_bundle_installed(ckey, [f"records/{rec.name}", f"objects/{obj.name}"], bundle_bytes=123)

    chmod_calls: list[tuple[str, int]] = []
    orig_stat = Path.stat

    def fake_stat(self: Path, *args, **kwargs):
        st = orig_stat(self, *args, **kwargs)
        if self == rec:
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
        return st

    def fake_chmod(path, mode):
        chmod_calls.append((str(path), mode))

    monkeypatch.setattr("goldbach_ci.worker.cache.os.name", "posix")
    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr("goldbach_ci.worker.cache.os.chmod", fake_chmod)

    installed, size = cache.check_leck_bundle_installed(ckey)
    assert (installed, size) == (True, 123)
    assert (str(rec), 0o644) in chmod_calls


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits test")
def test_check_leck_bundle_installed_repairs_0600_file_on_posix(tmp_path: Path):
    cache = SharedLocalCache(tmp_path)
    rec = cache.leck_records_dir / ("d" * 64 + ".leck")
    rec.write_bytes(b"{}")
    os.chmod(rec, 0o600)
    ckey = "e" * 64
    cache.mark_leck_bundle_installed(ckey, [f"records/{rec.name}"], bundle_bytes=42)

    assert cache.check_leck_bundle_installed(ckey) == (True, 42)
    assert (rec.stat().st_mode & 0o777) == 0o644
