"""Unit tests for schema validation and round-trip persistence.

Verifies that new optional fields (vuln_score, submission_boost) pass
schema validation and survive persist → reload cycles.
"""

from crs.src.discovery_state import DiscoveryState
from crs.src.schemas import SchemaError, validate_record

import pytest


def area(area_id, filename, function, priority, **extra):
    base = {
        "id": area_id,
        "kind": "source-file",
        "harness": "fuzz",
        "files": [filename],
        "functions": [function],
        "priority": priority,
        "signals": [],
        "status": "open",
    }
    base.update(extra)
    return base


def test_vuln_score_accepted_by_schema():
    record = area("a", "file.c", "fn", 50.0, vuln_score=35.0)
    validated = validate_record("Area", record)
    assert validated["vuln_score"] == 35.0


def test_submission_boost_accepted_by_schema():
    record = area("a", "file.c", "fn", 50.0, submission_boost=10.0)
    validated = validate_record("Area", record)
    assert validated["submission_boost"] == 10.0


def test_vuln_score_round_trip(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "file.c", "fn", 50.0)]
    state.apply_vuln_scores({"file.c": 35.0})
    state.persist()

    state2 = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    assert state2.areas[0].get("vuln_score") == 35.0


def test_submission_boost_round_trip(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "file.c", "fn", 50.0)]
    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
    })
    state.persist()

    state2 = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    assert state2.areas[0].get("submission_boost") == 2.0


def test_coverage_priority_round_trip(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "file.c", "fn", 50.0)]
    state.apply_coverage({
        "id": "cov1",
        "frontier": [{"file": "/src/file.c", "missed": 100, "percent": 20.0}],
    })
    state.persist()

    state2 = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    assert state2.areas[0].get("coverage_priority") is not None
    assert float(state2.areas[0]["coverage_priority"]) > 0


def test_all_signals_combine_in_sort(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [
        area("low_base", "a.c", "fn_a", 30.0),
        area("high_base", "b.c", "fn_b", 80.0),
    ]
    state.areas[0]["vuln_score"] = 40.0
    state.areas[0]["coverage_priority"] = 30.0
    assert state.open_areas()[0]["id"] == "low_base"


def test_unknown_fields_preserved():
    record = area("a", "file.c", "fn", 50.0, custom_field="preserved")
    validated = validate_record("Area", record)
    assert validated.get("custom_field") == "preserved"


def test_invalid_status_rejected():
    record = area("a", "file.c", "fn", 50.0, status="invalid")
    with pytest.raises(SchemaError):
        validate_record("Area", record)


def test_inf_priority_rejected():
    record = area("a", "file.c", "fn", float("inf"))
    with pytest.raises(SchemaError):
        validate_record("Area", record)


def test_nan_vuln_score_rejected():
    record = area("a", "file.c", "fn", 50.0, vuln_score=float("nan"))
    with pytest.raises(SchemaError):
        validate_record("Area", record)


def test_found_families_round_trip(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "a.c", "fn", 50.0)]

    for i in range(5):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {
                "source_area": "/a.c",
                "top_function": "fn",
                "reconciliation_status": "consistent",
            },
        })

    state.persist()
    state2 = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    assert len(state2.found_families) == 5
    assert all(f"fam-{i}" in state2.found_families for i in range(5))
