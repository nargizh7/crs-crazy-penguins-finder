import json

import pytest

from crs.src.requirement_coverage import RequirementCoverage
from crs.src.schemas import SchemaError, load_json, validate_record


def test_requirement_coverage_is_atomic_deduplicated_and_resumes(tmp_path):
    coverage = RequirementCoverage(tmp_path)
    coverage.record("R-20", "fuzzers.start", "crs.src.fuzz_supervisor")
    coverage.record("R-20", "fuzzers.start", "crs.src.fuzz_supervisor")
    coverage.record("R-57", "stopping_record", "crs.src.supervised_workflow", tmp_path / "stop.json")
    path = tmp_path / "architecture_requirement_coverage.json"
    payload = load_json(path, schema="ArchitectureRequirementCoverage")
    assert payload["version"] == 1
    assert len(payload["requirements"]["R-20"]) == 1
    assert payload["requirements"]["R-57"][0]["evidence_path"] == str(tmp_path / "stop.json")
    assert not list(tmp_path.glob("*.partial"))

    resumed = RequirementCoverage(tmp_path)
    resumed.record("R-20", "fuzzers.stop", "crs.src.fuzz_supervisor")
    assert len(load_json(path, schema="ArchitectureRequirementCoverage")["requirements"]["R-20"]) == 2


@pytest.mark.parametrize("requirement_id,event", [
    ("bad", {"event": "start", "module": "crs.src.fuzz_supervisor", "timestamp": 1.0, "evidence_path": None}),
    ("R-20", {"event": "start", "module": "", "timestamp": 1.0, "evidence_path": None}),
    ("R-20", {"event": "start", "module": "crs.src.fuzz_supervisor", "timestamp": float("nan"), "evidence_path": None}),
    ("R-20", {"event": "start", "module": "crs.src.fuzz_supervisor", "timestamp": 1.0, "evidence_path": "relative/path"}),
])
def test_requirement_coverage_rejects_bad_nested_evidence(requirement_id, event):
    with pytest.raises(SchemaError):
        validate_record("ArchitectureRequirementCoverage", {
            "version": 1, "generated_at": 1.0,
            "requirements": {requirement_id: [event]},
        })


def test_corrupt_previous_coverage_is_quarantined(tmp_path):
    path = tmp_path / "architecture_requirement_coverage.json"
    path.write_text("{broken")
    coverage = RequirementCoverage(tmp_path)
    coverage.record_controller_step("fuzzers.start")
    assert json.loads(path.read_text())["requirements"]["R-20"][0]["event"] == "fuzzers.start"
    assert len(list(tmp_path.glob("architecture_requirement_coverage.json.invalid-*"))) == 1
