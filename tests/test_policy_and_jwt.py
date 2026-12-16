"""Tests for Policy v4 static guardrails (128 KiB, DAG, external closure) and stateless JWT."""

from __future__ import annotations

import gzip
import io
import tarfile
import time
from dataclasses import replace

import jwt
import pytest

from goldbach_ci.master.jwt_auth import JwtAuthError, issue_worker_jwt, verify_worker_jwt
from goldbach_ci.shared.policy import (
    BUNDLE_LIMITS,
    EXTENDED_BUNDLE_DECOMPRESSED_BYTES,
    MAX_SINGLE_FILE_BYTES,
    extract_and_validate_tar_gz,
    validate_bundle,
    validate_statement_text,
)
from goldbach_ci.shared.protocol import BundleProfile, TrustLevel


def make_targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_valid_tree_bundle_builds_dag_and_external_closure() -> None:
    archive = make_targz(
        {
            "lean/Conjectures/Cuts/TaskDemo/M01Base.lean": (
                b"import Mathlib\nimport Conjectures.Goldbach.ExtA\n\ndef helper : Nat := 1\n"
            ),
            "lean/Conjectures/Cuts/TaskDemo/Stage1/M02Step.lean": (
                b"import Conjectures.Cuts.TaskDemo.M01Base\n\ndef stepVal : Nat := helper + 1\n"
            ),
            "lean/Conjectures/Cuts/TaskDemo.lean": (
                b"import Conjectures.Cuts.TaskDemo.Stage1.M02Step\n\ntheorem Conjectures.Cuts.TaskDemo : True := trivial\n"
            ),
        }
    )
    main_graph = {
        "Conjectures.Goldbach.ExtA": ["Conjectures.Goldbach.ExtB"],
        "Conjectures.Goldbach.ExtB": ["Mathlib"],
    }
    res = validate_bundle(
        archive,
        expected_module="Conjectures.Cuts.TaskDemo",
        expected_entry_file="lean/Conjectures/Cuts/TaskDemo.lean",
        main_community_graph=main_graph,
    )
    assert res.ok, res.violations
    assert res.submission_dag == {
        "Conjectures.Cuts.TaskDemo.M01Base": [],
        "Conjectures.Cuts.TaskDemo.Stage1.M02Step": ["Conjectures.Cuts.TaskDemo.M01Base"],
        "Conjectures.Cuts.TaskDemo": ["Conjectures.Cuts.TaskDemo.Stage1.M02Step"],
    }
    assert res.external_dag == {
        "Conjectures.Goldbach.ExtA": ["Conjectures.Goldbach.ExtB"],
        "Conjectures.Goldbach.ExtB": [],
    }


def test_rejects_file_over_128kib() -> None:
    oversized = b"import Init\n" + (b" " * (MAX_SINGLE_FILE_BYTES + 1))
    archive = make_targz({"lean/Conjectures/Cuts/TaskBig.lean": oversized})
    res = validate_bundle(
        archive,
        expected_module="Conjectures.Cuts.TaskBig",
        expected_entry_file=None,
        main_community_graph={},
    )
    assert not res.ok
    assert any(v.code == "file_too_large" for v in res.violations)
    files, violations = extract_and_validate_tar_gz(archive, bundle_profile=BundleProfile.EXTENDED)
    assert not files and [v.code for v in violations] == ["file_too_large"]
    files, violations = extract_and_validate_tar_gz(archive, bundle_profile=BundleProfile.ADMIN)
    assert files == {"lean/Conjectures/Cuts/TaskBig.lean": oversized}
    assert not violations


def test_allows_128_bundle_files_and_rejects_129() -> None:
    def _make_n_files(n: int) -> bytes:
        helpers = {
            f"lean/Conjectures/Cuts/TaskMany/P{i}.lean": f"def p{i} : Nat := {i}\n".encode()
            for i in range(1, n)
        }
        entry_imps = "".join(f"import Conjectures.Cuts.TaskMany.P{i}\n" for i in range(1, n))
        helpers["lean/Conjectures/Cuts/TaskMany.lean"] = (entry_imps + "theorem t : True := trivial\n").encode()
        return make_targz(helpers)

    res_ok = validate_bundle(
        _make_n_files(128),
        expected_module="Conjectures.Cuts.TaskMany",
        expected_entry_file=None,
        main_community_graph={},
    )
    assert res_ok.ok, res_ok.violations

    res_bad = validate_bundle(
        _make_n_files(129),
        expected_module="Conjectures.Cuts.TaskMany",
        expected_entry_file=None,
        main_community_graph={},
    )
    assert not res_bad.ok
    assert any(v.code == "too_many_files" for v in res_bad.violations)
    res_extended = validate_bundle(
        _make_n_files(129),
        expected_module="Conjectures.Cuts.TaskMany",
        expected_entry_file=None,
        main_community_graph={},
        bundle_profile=BundleProfile.EXTENDED,
    )
    assert res_extended.ok, res_extended.violations


def test_extended_tar_budget_counts_headers_padding_and_trailing_data(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = "lean/Conjectures/Cuts/TaskBig.lean"
    size = EXTENDED_BUNDLE_DECOMPRESSED_BYTES
    monkeypatch.setitem(
        BUNDLE_LIMITS,
        BundleProfile.ADMIN,
        replace(BUNDLE_LIMITS[BundleProfile.ADMIN], max_decompressed_bytes=size),
    )
    data = b" " * (size - 3 * tarfile.BLOCKSIZE)
    archive = make_targz({entry: data})
    assert len(gzip.decompress(archive)) == size
    files, violations = extract_and_validate_tar_gz(archive, bundle_profile=BundleProfile.ADMIN)
    assert not violations
    assert files == {entry: data}
    files, violations = extract_and_validate_tar_gz(archive + gzip.compress(b"\0"), bundle_profile=BundleProfile.ADMIN)
    assert not files and [v.code for v in violations] == ["decompressed_payload_too_large"]


def test_rejects_cycle_and_unreachable_island() -> None:
    cyclic = make_targz(
        {
            "lean/Conjectures/Cuts/TaskCyc.lean": b"import Conjectures.Cuts.TaskCyc.A\n",
            "lean/Conjectures/Cuts/TaskCyc/A.lean": b"import Conjectures.Cuts.TaskCyc.B\n",
            "lean/Conjectures/Cuts/TaskCyc/B.lean": b"import Conjectures.Cuts.TaskCyc.A\n",
        }
    )
    res = validate_bundle(
        cyclic, expected_module="Conjectures.Cuts.TaskCyc", expected_entry_file=None, main_community_graph={}
    )
    assert not res.ok
    assert any(v.code == "import_cycle" for v in res.violations)

    island = make_targz(
        {
            "lean/Conjectures/Cuts/TaskIsl.lean": b"theorem t : True := trivial\n",
            "lean/Conjectures/Cuts/TaskIsl/Unused.lean": b"def x : Nat := 0\n",
        }
    )
    res2 = validate_bundle(
        island, expected_module="Conjectures.Cuts.TaskIsl", expected_entry_file=None, main_community_graph={}
    )
    assert not res2.ok
    assert any(v.code == "unreachable_module" for v in res2.violations)


def test_rejects_forbidden_tokens_and_crlf_and_leading_add() -> None:
    bad = make_targz(
        {"lean/Conjectures/Cuts/TaskBad.lean": (b"import Init\r\ntheorem t : True := by\n  add_zero\n  sorry\n")}
    )
    res = validate_bundle(
        bad, expected_module="Conjectures.Cuts.TaskBad", expected_entry_file=None, main_community_graph={}
    )
    codes = {v.code for v in res.violations}
    assert {"crlf_line_ending", "forbidden_token", "leading_add_ident"}.issubset(codes)


def test_rejects_unmerged_external_import_and_oversized_closure() -> None:
    unmerged = make_targz(
        {"lean/Conjectures/Cuts/TaskExt.lean": b"import Conjectures.Goldbach.NotInMain\ntheorem t : True := trivial\n"}
    )
    res = validate_bundle(
        unmerged, expected_module="Conjectures.Cuts.TaskExt", expected_entry_file=None, main_community_graph={}
    )
    assert not res.ok
    assert any(v.code == "unknown_external_import" for v in res.violations)

    # Chain of 1024 external modules is accepted; 1025 exceeds MAX_EXTERNAL_CLOSURE (1024)
    chain_ok = {f"Conjectures.Goldbach.M{i}": ([f"Conjectures.Goldbach.M{i + 1}"] if i < 1024 else []) for i in range(1, 1025)}
    ok_arc = make_targz(
        {"lean/Conjectures/Cuts/TaskExt.lean": b"import Conjectures.Goldbach.M1\ntheorem t : True := trivial\n"}
    )
    res_ok = validate_bundle(
        ok_arc, expected_module="Conjectures.Cuts.TaskExt", expected_entry_file=None, main_community_graph=chain_ok
    )
    assert res_ok.ok, res_ok.violations
    assert len(res_ok.external_dag or {}) == 1024

    chain = {f"Conjectures.Goldbach.M{i}": ([f"Conjectures.Goldbach.M{i + 1}"] if i < 1025 else []) for i in range(1, 1026)}
    over = make_targz(
        {"lean/Conjectures/Cuts/TaskExt.lean": b"import Conjectures.Goldbach.M1\ntheorem t : True := trivial\n"}
    )
    res2 = validate_bundle(
        over, expected_module="Conjectures.Cuts.TaskExt", expected_entry_file=None, main_community_graph=chain
    )
    assert not res2.ok
    assert any(v.code == "external_closure_exceeded" for v in res2.violations)


def test_accepts_underscores_and_nested_entry_paths() -> None:
    archive = make_targz(
        {
            "lean/Conjectures/Goldbach/Track_A/Sub_Lemma/Helper_01.lean": b"def h : Nat := 1\n",
            "lean/Conjectures/Goldbach/Track_A/Sub_Lemma.lean": (
                b"import Conjectures.Goldbach.Track_A.Sub_Lemma.Helper_01\n"
                b"theorem Conjectures.Goldbach.Track_A.Sub_Lemma : True := trivial\n"
            ),
        }
    )
    res = validate_bundle(
        archive,
        expected_module="Conjectures.Goldbach.Track_A.Sub_Lemma",
        expected_entry_file="lean/Conjectures/Goldbach/Track_A/Sub_Lemma.lean",
        main_community_graph={},
    )
    assert res.ok, res.violations

    # Still rejects 7-segment entry paths (exceeds web policy {2,6})
    too_many = make_targz(
        {"lean/Conjectures/A/B/C/D/E/F/G.lean": b"theorem t : True := trivial\n"}
    )
    res_bad = validate_bundle(
        too_many,
        expected_module="Conjectures.A.B.C.D.E.F.G",
        expected_entry_file="lean/Conjectures/A/B/C/D/E/F/G.lean",
        main_community_graph={},
    )
    assert not res_bad.ok
    assert any(v.code == "invalid_entry_path" for v in res_bad.violations)


def test_rejects_bad_naming_and_deep_nesting() -> None:
    bad_name = make_targz(
        {
            "lean/Conjectures/Cuts/TaskN.lean": b"import Conjectures.Cuts.TaskN.bad_file\n",
            "lean/Conjectures/Cuts/TaskN/bad_file.lean": b"def a := 1\n",
        }
    )
    res = validate_bundle(
        bad_name, expected_module="Conjectures.Cuts.TaskN", expected_entry_file=None, main_community_graph={}
    )
    assert not res.ok
    assert any(v.code == "invalid_naming" for v in res.violations)

    too_deep = make_targz(
        {
            "lean/Conjectures/Cuts/TaskD.lean": b"import Conjectures.Cuts.TaskD.A.B.C.D.Leaf\n",
            "lean/Conjectures/Cuts/TaskD/A/B/C/D/Leaf.lean": b"def a := 1\n",
        }
    )
    res2 = validate_bundle(
        too_deep, expected_module="Conjectures.Cuts.TaskD", expected_entry_file=None, main_community_graph={}
    )
    assert not res2.ok
    assert any(v.code == "subdir_too_deep" for v in res2.violations)


def test_statement_guard() -> None:
    assert validate_statement_text("∀ n : Nat, n = n") == []
    assert any(v.code == "forbidden_statement_token" for v in validate_statement_text("sorry"))


def test_erdos_708_local_scopes() -> None:
    # Same term prologue as the frozen L-erdos-p708, with a small body.
    statement = (
        "(\nopen scoped Classical in\nletI := Classical.propDecidable;\n"
        "open Filter in\n(∀ᶠ n : ℕ in atTop, n = n)\n)"
    )
    assert validate_statement_text(statement) == []
    assert validate_statement_text(statement.replace("\n", "\r\n")) == []
    assert validate_statement_text("open Filter Real in\nopen scoped Topology in\nTrue") == []
    assert validate_statement_text("let p : Prop :=\n  open scoped Classical in\n  True;\np") == []


@pytest.mark.parametrize(
    "statement",
    [
        "open Filter\nTrue",
        "open scoped Classical\nTrue",
        "scoped Classical in\nTrue",
        "open Filter in\n  ",
        "open UnknownNamespace in\nTrue",
        "open Filter in True",
        "open scoped in\nTrue",
        "True\nopen Filter in\nTrue",
        "open Filter in -- trailing comment\nTrue",
        "open Filter in\nopen Real\nTrue",
        "open Filter in\nopen scoped Classical in\nsorry",
        "open Filter in\nimport Mathlib\nTrue",
        "open scoped Classical in\n#check True",
    ],
)
def test_statement_guard_still_rejects_commands_and_forbidden_bodies(statement: str) -> None:
    assert any(v.code == "forbidden_statement_token" for v in validate_statement_text(statement))


def test_local_scope_does_not_hide_other_statement_violations() -> None:
    assert validate_statement_text("open Filter in\nsorry")[0].message == "forbidden token in statement: 'sorry'"
    assert validate_statement_text("open Filter in\nTrue\u200b")[0].code == "invisible_char"
    assert validate_statement_text("open Filter in\n" + "x" * 8192)[0].code == "statement_too_large"


def test_stateless_jwt_issue_verify_and_trust_gate() -> None:
    secret = "s" * 48
    issued = issue_worker_jwt(secret=secret, worker_id="std-1", tier="standard", trust=TrustLevel.TRUSTED, days=30)
    claims = verify_worker_jwt(issued.jwt, secret)
    assert claims.sub == "std-1"
    assert claims.tier == "standard"
    assert claims.trust == TrustLevel.TRUSTED
    assert "CI_WORKER_JWT=" in issued.env_snippet

    with pytest.raises(JwtAuthError):
        verify_worker_jwt(issued.jwt, "wrong-secret" * 4)

    # Untrusted tokens are rejected in v1
    untrusted = issue_worker_jwt(secret=secret, worker_id="ext-1", tier="standard", trust=TrustLevel.UNTRUSTED, days=1)
    with pytest.raises(JwtAuthError, match="untrusted"):
        verify_worker_jwt(untrusted.jwt, secret)

    # Expired token rejected
    expired = jwt.encode(
        {"sub": "std-1", "trust": "trusted", "tier": "standard", "jti": "x", "iat": 1, "exp": int(time.time()) - 10},
        secret,
        algorithm="HS256",
    )
    with pytest.raises(JwtAuthError, match="expired"):
        verify_worker_jwt(expired, secret)
