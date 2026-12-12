"""Unit tests for zero-FP set_option numeric bounds and proof-bomb tactic guards."""

from __future__ import annotations

from goldbach_ci.shared.policy import scan_lean_file


def _codes(src: str) -> list[str]:
    _, violations = scan_lean_file("lean/Conjectures/Goldbach/Test.lean", src.encode("utf-8"))
    return [v.code for v in violations]


def test_set_option_bounds_preserve_valid_and_block_extremes() -> None:
    # maxHeartbeats 0 and up to 1e9 are allowed (1,914 accepted main files use 0)
    assert _codes("import Mathlib\nset_option maxHeartbeats 0 in\ntheorem t : True := trivial\n") == []
    assert _codes("import Mathlib\nset_option maxHeartbeats 1000000000 in\ntheorem t : True := trivial\n") == []
    assert "set_option_out_of_range" in _codes(
        "import Mathlib\nset_option maxHeartbeats 1000000001 in\ntheorem t : True := trivial\n"
    )

    # maxRecDepth: 1..2_000_000 (0 forbidden)
    assert _codes("import Mathlib\nset_option maxRecDepth 2000000 in\ntheorem t : True := trivial\n") == []
    assert "set_option_out_of_range" in _codes(
        "import Mathlib\nset_option maxRecDepth 0 in\ntheorem t : True := trivial\n"
    )
    assert "set_option_out_of_range" in _codes(
        "import Mathlib\nset_option maxRecDepth 2000001 in\ntheorem t : True := trivial\n"
    )

    # synthInstance bounds
    assert _codes("import Mathlib\nset_option synthInstance.maxHeartbeats 500000 in\ntheorem t : True := trivial\n") == []
    assert "set_option_out_of_range" in _codes(
        "import Mathlib\nset_option synthInstance.maxHeartbeats 0 in\ntheorem t : True := trivial\n"
    )
    assert "set_option_out_of_range" in _codes(
        "import Mathlib\nset_option synthInstance.maxHeartbeats 500001 in\ntheorem t : True := trivial\n"
    )
    assert _codes("import Mathlib\nset_option synthInstance.maxSize 2048 in\ntheorem t : True := trivial\n") == []
    assert "set_option_out_of_range" in _codes(
        "import Mathlib\nset_option synthInstance.maxSize 0 in\ntheorem t : True := trivial\n"
    )
    assert "set_option_out_of_range" in _codes(
        "import Mathlib\nset_option synthInstance.maxSize 2049 in\ntheorem t : True := trivial\n"
    )


def test_max_heartbeats_occurrence_cap_for_standard_file() -> None:
    lines = ["import Mathlib"] + ["set_option maxHeartbeats 400000 in\ntheorem t : True := trivial"] * 1001
    src = "\n".join(lines) + "\n"
    assert len(src.encode("utf-8")) <= 128 * 1024
    assert "too_many_max_heartbeats_options" in _codes(src)


def test_tactic_bomb_blocks_unguarded_try_decide_only() -> None:
    bomb = (
        "import Mathlib\n"
        "theorem t (n : Nat) (h : n < 5) : n < 5 := by\n"
        "  interval_cases n <;> try decide\n"
    )
    assert "tactic_bomb" in _codes(bomb)

    bomb_fin = (
        "import Mathlib\n"
        "theorem t (n : Fin 5) : True := by\n"
        "  fin_cases n <;>\n"
        "    try decide\n"
    )
    assert "tactic_bomb" in _codes(bomb_fin)

    # Allowed: decide +kernel
    safe_kernel = (
        "import Mathlib\n"
        "theorem t (n : Nat) (h : n < 5) : n < 5 := by\n"
        "  interval_cases n <;> try decide +kernel\n"
    )
    assert _codes(safe_kernel) == []

    # Allowed: mentioned only in Lean comments
    safe_comment = (
        "import Mathlib\n"
        "-- Do not use interval_cases n <;> try decide here\n"
        "/- nested /- interval_cases n <;> try decide -/ comment -/\n"
        "theorem t : True := trivial\n"
    )
    assert _codes(safe_comment) == []
