"""Tests for zero-reread precomputed `.olean` SHA-256 sidecars & compile-time hot hashing."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from goldbach_ci.shared.hashing import (
    OleanPartDigest,
    hash_olean_parts,
    sha256_and_md5_b64_file,
    sha256_bytes,
    sha256_file,
)
from goldbach_ci.shared.protocol import ArtifactKind, ResourceLimits, Verdict
from goldbach_ci.worker import leck_runner as leck_mod
from goldbach_ci.worker.cache import SharedLocalCache
from goldbach_ci.worker.leck_runner import LeckRunner
from goldbach_ci.worker.sandbox import ExecResult


def test_cache_olean_sha256_sidecar_lifecycle(tmp_path: Path) -> None:
    cache = SharedLocalCache(tmp_path / "cache", max_gb=1.0)
    data = b"fake-olean-payload-12345"
    ckey = "a" * 64
    sha = sha256_bytes(data)

    p = cache.put_bytes(ArtifactKind.OLEAN, ckey, data)
    cache.put_olean_sha256(ckey, sha, len(data))

    assert cache.get_olean_sha256(ckey, expected_size=len(data)) == sha
    assert cache.get_olean_sha256(ckey) == sha

    # Size mismatch self-heals by dropping the stale sidecar
    assert cache.get_olean_sha256(ckey, expected_size=len(data) + 1) is None
    assert not cache.olean_hash_path(ckey).exists()

    # Corrupted sidecar JSON also self-heals
    cache.olean_hash_path(ckey).write_text("{not-json", encoding="utf-8")
    assert cache.get_olean_sha256(ckey) is None
    assert not cache.olean_hash_path(ckey).exists()

    # evict_keys cleans up the sidecar too
    cache.put_olean_sha256(ckey, sha, len(data))
    assert cache.olean_hash_path(ckey).is_file()
    cache.evict_keys([ckey])
    assert not p.exists()
    assert not cache.olean_hash_path(ckey).exists()


def test_hash_olean_parts_and_stat_validation(tmp_path: Path) -> None:
    olean = tmp_path / "Foo.olean"
    srv = tmp_path / "Foo.olean.server"
    priv = tmp_path / "Foo.olean.private"
    olean.write_bytes(b"main-olean-bytes")
    srv.write_bytes(b"server-bytes")
    priv.write_bytes(b"private-bytes")

    digests = hash_olean_parts(olean, lock_readonly_posix=False, include_md5=True)
    assert set(digests.keys()) == {str(olean), str(srv), str(priv)}

    exp_sha, exp_md5 = sha256_and_md5_b64_file(olean)
    assert digests[str(olean)].sha256 == exp_sha
    assert digests[str(olean)].md5_b64 == exp_md5
    assert digests[str(srv)].sha256 == sha256_file(srv)
    assert digests[str(priv)].sha256 == sha256_file(priv)
    assert digests[str(olean)].matches_path(olean)

    # Mutating the file invalidates the stat-bound digest
    olean.write_bytes(b"mutated-olean-bytes-longer")
    assert not digests[str(olean)].matches_path(olean)


def test_verify_submission_reuses_precomputed_hashes_and_backfills_misses(
    tmp_path: Path, monkeypatch
) -> None:
    work_dir = tmp_path / "work"
    out_root = work_dir / "out"
    base_dir = tmp_path / "base"
    leck_store = tmp_path / "leck"
    work_dir.mkdir()
    (out_root / "Conjectures" / "Test").mkdir(parents=True)
    base_dir.mkdir()
    leck_store.mkdir()

    entry = work_dir / "Target.lean"
    entry.write_text("theorem Conjectures.Test.Target : True := trivial\n", encoding="utf-8")

    # Module 1: precomputed hot digest (should NOT trigger sha256_file)
    m1_olean = out_root / "Conjectures" / "Test" / "Target.olean"
    m1_olean.write_bytes(b"target-olean-bytes")
    m1_sha = sha256_file(m1_olean)
    m1_pre = OleanPartDigest.from_path(m1_olean, m1_sha)
    assert m1_pre is not None

    # Module 2: precomputed digest whose file was mutated (MUST fall back to sha256_file)
    m2_olean = out_root / "Conjectures" / "Test" / "Mutated.olean"
    m2_olean.write_bytes(b"old-bytes")
    m2_stale = OleanPartDigest.from_path(m2_olean, sha256_file(m2_olean))
    assert m2_stale is not None
    m2_olean.write_bytes(b"new-mutated-bytes-123456")
    m2_real_sha = sha256_file(m2_olean)

    # Module 3: external cached dep with no sidecar yet (MUST hash & call on_olean_hashed backfill)
    m3_olean = out_root / "Conjectures" / "Test" / "ExtCold.olean"
    m3_olean.write_bytes(b"external-dep-bytes")
    m3_real_sha = sha256_file(m3_olean)

    hashed_paths: list[Path] = []
    real_sha256_file = leck_mod.sha256_file

    def _spy_sha256_file(path: Path) -> str:
        hashed_paths.append(path)
        return real_sha256_file(path)

    monkeypatch.setattr(leck_mod, "sha256_file", _spy_sha256_file)

    class _FakeSandbox:
        async def run(self, cmd, **kwargs):
            return ExecResult(
                returncode=0,
                stdout=json.dumps(
                    {
                        "matches_goal": True,
                        "module_outcome": "verified",
                        "axioms": ["propext"],
                        "rests_on": [],
                    }
                ),
                stderr="",
                wall_s=0.05,
                peak_mem_mb=128.0,
            )

        def get_live_usage_detail(self):
            raise RuntimeError("unused")

    runner = LeckRunner(
        sandbox=_FakeSandbox(),  # type: ignore[arg-type]
        leck_bin="leck",
        leck_worker_bin="leck-worker",
        lean_bin="lean",
    )

    backfilled: list[tuple[str, str, int]] = []
    logs: list[str] = []
    out = asyncio.run(
        runner.verify_submission(
            kind="verify_proof",
            module="Conjectures.Test.Target",
            entry_file=entry,
            statement_text="True",
            work_dir=work_dir,
            out_root=out_root,
            base_dir=base_dir,
            leck_store_dir=leck_store,
            files_sha256={"lean/Conjectures/Test/Target.lean": sha256_file(entry)},
            limits=ResourceLimits(cpus=2.0, memory_mb=2048, compile_timeout_s=60, replay_timeout_s=60),
            log_fn=logs.append,
            compiled_modules=[
                "Conjectures.Test.ExtCold",
                "Conjectures.Test.Mutated",
                "Conjectures.Test.Target",
            ],
            precomputed_olean_digests={
                str(m1_olean): m1_pre,
                str(m2_olean): m2_stale,
            },
            cache_key_by_module={"Conjectures.Test.ExtCold": "c" * 64},
            on_olean_hashed=lambda ck, sha, sz: backfilled.append((ck, sha, sz)),
        )
    )

    assert out.verdict == Verdict.ACCEPTED
    # m1_olean was reused without calling sha256_file; m2_olean and m3_olean were hashed.
    assert m1_olean not in hashed_paths
    assert m2_olean in hashed_paths
    assert m3_olean in hashed_paths

    # prepared.json has exact right SHA-256 for all 3 modules
    prepared = json.loads((work_dir / "prepared.json").read_text(encoding="utf-8"))
    by_mod = {m["name"]: m["sha256"] for m in prepared["modules"]}
    assert by_mod["Conjectures.Test.Target"] == [m1_sha]
    assert by_mod["Conjectures.Test.Mutated"] == [m2_real_sha]
    assert by_mod["Conjectures.Test.ExtCold"] == [m3_real_sha]

    # Cold external dep sidecar was backfilled
    assert backfilled == [("c" * 64, m3_real_sha, len(b"external-dep-bytes"))]
    assert any("reused=1 hashed=2" in line for line in logs)
