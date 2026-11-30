from pathlib import Path

from crs.src.playbooks import retrieve
from crs.src.symbolic import BranchSolver


def test_direct_boundaries_and_decimal_with_leading_zero():
    solver = BranchSolver()
    assert solver.propose_boundary_values("length < 08") == [7, 8, 9]
    assert solver.propose_boundary_values("length <= 0x10") == [15, 16, 17]
    assert solver.propose_boundary_values("not a comparison") == []


def test_cmplog_operands_are_bounded_and_symlink_safe(tmp_path: Path):
    path = tmp_path / "cmplog"
    path.write_text("compare 08 with 0x10\n")
    solver = BranchSolver()
    assert {7, 8, 9, 15, 16, 17} <= set(solver.cmplog_operands(path))
    link = tmp_path / "link"
    link.symlink_to(path)
    assert solver.cmplog_operands(link) == []


def test_symbolic_result_is_only_a_proposal():
    result = BranchSolver().propose_mutations({"unsatisfied_conditions": ["size >= 12"]})
    assert {11, 12, 13} <= set(result["values"])
    assert result["conditions"][0]["condition"] == "size >= 12"


def test_playbooks_are_selected_by_hypothesis_and_capped():
    result = retrieve({"kind": "area", "signals": ["integer overflow", "signed conversion", "ownership"]})
    assert [item["kind"] for item in result] == ["integer-overflow", "signed-unsigned"]
    assert retrieve({"kind": "area", "signals": ["unrelated"]}) == []


def test_every_playbook_has_a_seed_generation_section():
    """Each playbook must include a '## Seed' section so the agent knows what to generate."""
    playbook_dir = Path(__file__).resolve().parent.parent / "crs" / "playbooks"
    for md in sorted(playbook_dir.glob("*.md")):
        text = md.read_text()
        assert "## Seed" in text, f"{md.name} is missing a seed generation section"


def test_new_bug_classes_are_reachable():
    """Bug classes added for the finals (null-deref, off-by-one, timeout, etc.) must match."""
    cases = [
        ({"kind": "a", "signals": ["null pointer"], "functions": []}, "null-deref"),
        ({"kind": "a", "signals": ["timeout"], "functions": []}, "resource-exhaustion"),
        ({"kind": "a", "signals": ["off-by-one"], "functions": []}, "off-by-one"),
        ({"kind": "a", "signals": ["type confusion"], "functions": []}, "type-confusion"),
        ({"kind": "a", "signals": ["abort"], "functions": []}, "assertion-abort"),
        ({"kind": "a", "signals": ["format string"], "functions": []}, "format-string"),
        ({"kind": "a", "signals": ["divide by zero"], "functions": []}, "divide-by-zero"),
        ({"kind": "a", "signals": ["uninitialized"], "functions": []}, "uninitialized-read"),
    ]
    for area, expected_kind in cases:
        result = retrieve(area)
        assert result, f"no playbook matched for signal {area['signals']}"
        assert result[0]["kind"] == expected_kind


def test_z3_can_solve_concrete_integer_condition():
    result = BranchSolver().solve_length_constraints("size >= 12")
    try:
        import z3  # noqa: F401
        assert result["solver"] == "z3"
    except ImportError:
        assert result["solver"] == "direct"
    assert 12 in result["values"]
